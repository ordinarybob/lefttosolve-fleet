"""Zero-dependency JSON-RPC 2.0 Model Context Protocol (MCP) server for LeftToSolve Fleet.

Exposes the audited `lts_fleet` engine identically to Antigravity, Claude Code, Codex,
Gemini CLI, Grok Build, and any generic MCP client over:
  - Stdio transport (`run_mcp_stdio`): newline-delimited JSON-RPC 2.0 (with automatic
    tolerance for `Content-Length:` LSP-style header framing on input).
  - Optional loopback-only HTTP transport (`run_mcp_http`): `POST /mcp` and `GET /health`
    bound strictly to `127.0.0.1` / `localhost` / `::1` with strict Host/Origin/Content-Type
    validation, mandatory `X-LTS-Token` / `Authorization: Bearer` authentication
    (auto-generated CSPRNG token when omitted), bounded 4 MiB request bodies, and
    `SO_EXCLUSIVEADDRUSE` on Windows.
"""
from __future__ import annotations

import contextlib
import copy
import ctypes
import importlib
import inspect
import io
import json
import math
import os
import queue
import re
import secrets
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from . import __version__
from .claims import (
    RC_ALREADY_CLAIMED,
    RC_PAUSED,
    RC_SKIP_LISTED,
    add_fleet_skip,
    block_external,
    claim_problem,
    clear_worker_cooldown,
    find_fleet_skip,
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
    DEFAULT_MAX_PROOF_BYTES,
    SERVER_LEASE_CAP,
    FleetConfig,
    atomic_write_bytes,
    atomic_write_text,
    ensure_contained_path,
    is_link_or_junction,
    is_reserved_worker_id,
    is_unc_or_network_path,
    normalize_worker_id,
    redact_mapping,
    redact_text_secrets,
    redact_url_userinfo,
    validate_problem_id,
)
from .discover import next_targets
from .events import (
    ack_inbox,
    post_inbox_message,
    publish_bus_event,
    read_bus_events,
    read_inbox,
    surface_unread_notices,
    utc_now_iso,
)
from .inliner import DEFAULT_MAX_INLINED_BYTES, inline_root_proof
from .lean_ops import (
    compile_lean_file,
    effective_proof_limit_bytes,
    run_upstream_lint,
    stage_target,
)
from .overseer import run_audit, run_spot_check
from .reaper import reap_fleet_telemetry
from .rescue import create_rescue_bundle, list_rescue_bundles
from .resources import (
    hidden_subprocess_kwargs,
    is_protected_pid,
    process_start_id,
    terminate_process_tree,
)
from .setup_init import _resolve_bundled_asset_root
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
_MAX_DRAIN_BYTES = 16 * 1024 * 1024  # Max rejected framed body bytes drained for stream recovery
_MAX_CONTENT_LENGTH_DIGITS = 10
_MAX_HEADER_COUNT = 32
_MAX_HEADER_LINE_BYTES = 8 * 1024
_MAX_HEADER_BYTES = 16 * 1024
_MAX_BATCH_SIZE = 32
_MAX_STDIO_WORKERS = 8
_MAX_CANCELLED_IDS = 1024
_MAX_ERROR_BYTES = 16 * 1024
_MAX_CAPTURED_STDIO_BYTES = 32 * 1024
_MAX_BUS_SUMMARY_BYTES = 1024
_MAX_BUS_PAYLOAD_BYTES = 12 * 1024
_MAX_BUS_META_BYTES = 64
_MAX_BLOCK_REASON_BYTES = 512
_DEFAULT_MAX_PROOF_BYTES = DEFAULT_MAX_PROOF_BYTES
_MAX_HTTP_CONNECTIONS = 32
_HTTP_HANDLER_TIMEOUT_SEC = 30.0
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
VALID_MCP_ROLES: frozenset[str] = frozenset({"all", "solver", "overseer"})
_SOLVER_DENIED_TOOLS: frozenset[str] = frozenset(
    {"fleet_block_external", "fleet_unblock_external", "fleet_overseer_strategy_set"}
)
_NON_LLM_COOLDOWN_REASON_RE = re.compile(
    r"(?i)(?:github|lefttosolve|git[\s_-]?fetch|ls-remote|curl\s*22|rpc\s+failed|upstream|fetch_file|search_prs|site[\s_-]?api|remote[\s_-]?backend|compile[\s_-]?worker|scheduler|lean)"
)
_FORBIDDEN_INLINE_PATH_PARTS: frozenset[str] = frozenset(
    {"claims", ".git", ".lake", "tools", "plugins"}
)
_SLOW_STDIO_TOOLS: frozenset[str] = frozenset(
    {
        "fleet_compile",
        "fleet_stage",
        "fleet_atomic_submit",
        "fleet_overseer_spot_check",
        "fleet_hygiene_snapshot",
        "fleet_next_targets",
        "fleet_exec_search",
        "fleet_lsp_query",
    }
)

_HEADER_START_RE = re.compile(r"^(?:content-length|content-type)\s*:", re.I)
_SAFE_PROMPT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,95}$")
_SECRET_KEY_RE = re.compile(
    r"(?:^|[_-])(?:secret|token|password|passwd|passphrase|ssh_?pass|proxy_?pass|pwd|"
    r"api_?key|apikey|access_?key|client_?key|signing_?key|encryption_?key|"
    r"private(?:_?key)?|auth(?:_?header|orization|_?token|_?key)?|cookie|credential|"
    r"ssh_?key|ssh_?identity|identity_?file|ssh_?options|ssh_?args|webhook_?url|"
    r"dsn|key_?file|cert_?file|jwt|bearer)(?:$|[_-])",
    re.I,
)
_SECRET_KEY_CAMEL_RE = re.compile(
    r"(?:apiKey|accessKey|clientKey|signingKey|encryptionKey|privateKey|sshPass|proxyPass|"
    r"sshKey|sshIdentity|identityFile|sshOptions|sshArgs|webhookUrl|keyFile|certFile|authToken|authHeader)",
)
_URL_SECRET_QUERY_RE = re.compile(
    r"(?i)([?&](?:api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|"
    r"token|sig|signature|auth|secret|password|passwd|jwt|credential|client[_-]?secret|key)=)"
    r"([^&#\s\"'<>]+)"
)
_BARE_BEARER_RE = re.compile(
    r"(?i)(\bbearer[ \t]+)(?!(?:token|auth|header|scheme|realm)\b)([A-Za-z0-9._~+/=-]{3,})"
)
_CLI_EXTRA_SECRET_FLAG_RE = re.compile(
    r"(?i)(--(?:api[-_]key|password|passwd|secret|auth[-_]token|token)(?:=|[ \t]+))"
    r"(?:\"[^\n\"]*\"|'[^\n']*'|[^\s\"',}\]]+)"
)


class _ThreadLocalTextMux:
    """Multiplex stdout/stderr captures per thread without holding a global lock across tool runs."""

    def __init__(self, fallback: Any, tls: threading.local, attr: str):
        self._fallback = fallback
        self._tls = tls
        self._attr = attr

    def _target(self) -> Any:
        buf = getattr(self._tls, self._attr, None)
        return buf if buf is not None else self._fallback

    def write(self, s: str) -> int:
        return self._target().write(s)

    def writelines(self, lines: Any) -> None:
        self._target().writelines(lines)

    def flush(self) -> None:
        t = self._target()
        flush_fn = getattr(t, "flush", None)
        if callable(flush_fn):
            flush_fn()

    def isatty(self) -> bool:
        return False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._target(), name)


# Reference-counted per-thread stdout/stderr multiplexing so slow calls never block fast ones.
_STDIO_CAPTURE_LOCK = threading.Lock()
_STDIO_CAPTURE_REFCOUNT = 0
_STDIO_ORIG_OUT: Any = None
_STDIO_ORIG_ERR: Any = None
_STDIO_CAPTURE_TLS = threading.local()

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


_validate_problem_id = validate_problem_id
_redact_url_userinfo = redact_url_userinfo
_redact_mapping = redact_mapping


def _truncate_utf8_bytes(text: str, max_bytes: int, suffix: str = "...[truncated]") -> str:
    """Truncate UTF-8 text cleanly on character boundaries to fit within `max_bytes`."""
    if max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    suf_b = suffix.encode("utf-8")
    if len(suf_b) >= max_bytes:
        return suf_b[:max_bytes].decode("utf-8", errors="ignore")
    budget = max_bytes - len(suf_b)
    head = encoded[:budget].decode("utf-8", errors="ignore")
    return head + suffix


def _is_secret_key_name(key: str) -> bool:
    low = key.lower()
    if low.startswith("has_") or low.endswith("_configured"):
        return False
    if low in ("author", "authors", "authoritative"):
        return False
    return bool(_SECRET_KEY_RE.search(key) or _SECRET_KEY_CAMEL_RE.search(key))


def _redact_text_mcp(text: str, *, max_bytes: int | None = None) -> str:
    """Redact credentials, URL query tokens, bearer values, and CLI secret flags; optionally cap UTF-8 bytes."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    if not text:
        return ""
    out = redact_text_secrets(text)
    out = _URL_SECRET_QUERY_RE.sub(r"\1[REDACTED]", out)
    out = _BARE_BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _CLI_EXTRA_SECRET_FLAG_RE.sub(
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
    if max_bytes is not None:
        out = _truncate_utf8_bytes(out, max_bytes)
    return out


def _redact_mapping_mcp(obj: Any) -> Any:
    """Recursively redact sensitive keys and string values across mappings and sequences."""
    base = redact_mapping(obj)

    def _walk(val: Any) -> Any:
        if isinstance(val, dict):
            out: dict[str, Any] = {}
            for k, v in val.items():
                ks = str(k)
                if _is_secret_key_name(ks):
                    non_empty = bool(v.strip()) if isinstance(v, str) else bool(v)
                    out[ks] = "[REDACTED]" if non_empty else ""
                else:
                    out[ks] = _walk(v)
            return out
        if isinstance(val, list):
            return [_walk(item) for item in val]
        if isinstance(val, tuple):
            return tuple(_walk(item) for item in val)
        if isinstance(val, str):
            return _redact_text_mcp(val)
        return val

    return _walk(base)


def _effective_proof_limit_bytes(cfg: FleetConfig, oma_dir: Path, dst_path: Path) -> int:
    """Compute proof byte limit honoring `overseer.max_proof_bytes` and exact `tools/large_proofs.txt` paths."""
    return effective_proof_limit_bytes(
        dst_path,
        _DEFAULT_MAX_PROOF_BYTES,
        oma_dir=oma_dir,
        cfg=cfg,
    )


def _check_claim_lock_owner(
    cfg: FleetConfig,
    problem_id: str,
    caller_worker: str,
) -> tuple[bool, str, bool]:
    """Inspect `claims/<problem_id>.lock` returning `(is_foreign_or_bad, owner_or_error, caller_owns)`."""
    lock_path = cfg.paths.claims_dir / f"{problem_id}.lock"
    if is_link_or_junction(lock_path):
        return True, f"SYMLINK_ERROR: refusing symlink/junction lock {lock_path}", False
    if not lock_path.is_file():
        return False, "", False
    try:
        meta = read_lock_meta(lock_path)
    except FileNotFoundError:
        return False, "", False
    except (OSError, ValueError) as exc:
        return True, f"LOCK_READ_ERROR: could not read claim lock for {problem_id}: {exc}", False
    if not isinstance(meta, dict):
        return True, f"corrupt lock metadata for {problem_id}", False
    owner_raw = str(meta.get("solver", "")).strip()
    if not owner_raw:
        return False, "", False
    try:
        owner = normalize_worker_id(owner_raw)
    except ValueError:
        return True, f"corrupt lock owner {owner_raw!r}", False
    if owner == caller_worker:
        return False, owner, True
    return True, owner, False


def _normalize_mcp_role(role: str) -> str:
    if not isinstance(role, str):
        raise ValueError(
            f"Invalid MCP role {role!r}: expected one of 'all', 'solver', 'overseer'."
        )
    clean = role.strip().lower()
    if clean not in VALID_MCP_ROLES:
        raise ValueError(
            f"Invalid MCP role {role!r}: expected one of 'all', 'solver', 'overseer'."
        )
    return clean


def _validate_worker(
    cfg: FleetConfig,
    raw_worker: str,
    *,
    allow_fleet: bool = False,
    allow_overseer: bool = False,
) -> str:
    """Normalize and validate a worker ID against configured workers and reserved IDs."""
    w = normalize_worker_id(raw_worker, allow_empty=False)
    if w == "fleet" and allow_fleet:
        return w
    if w == "overseer" and allow_overseer:
        return w
    if w == "submitter" or w.startswith("submitter-") or is_reserved_worker_id(w):
        raise ValueError(f"Reserved worker ID {w!r} is not allowed.")
    configured = cfg.worker_names
    if w not in configured:
        raise ValueError(
            f"Unknown worker ID {w!r} (configured workers: {', '.join(configured)})."
        )
    return w


def _is_lean_filename(path: Path) -> bool:
    return path.name.lower().endswith(".lean") and path.suffix.lower() == ".lean"


def _allowed_inline_roots(cfg: FleetConfig, *, for_write: bool, worker: str = "") -> list[Path]:
    roots: list[Path] = []
    worker_list = [worker] if worker else cfg.worker_names
    for w in worker_list:
        w_base = cfg.paths.worker_base(w).resolve()
        w_oma = cfg.paths.worker_oma(w).resolve()
        w_scratch = cfg.paths.worker_scratch(w).resolve()
        roots.extend(
            [
                w_oma / "proofs",
                w_oma / "reductions",
                w_base / "proofs",
                w_base / "reductions",
                w_scratch,
            ]
        )
        if not for_write:
            roots.append(w_oma / "statements")
    if not for_write:
        oma_root = cfg.paths.oma_root.resolve()
        roots.extend(
            [
                oma_root / "proofs",
                oma_root / "reductions",
                oma_root / "statements",
            ]
        )
    return roots


def _validate_inline_path(
    cfg: FleetConfig,
    resolved: Path,
    *,
    raw_path: str,
    for_write: bool,
    worker: str = "",
) -> None:
    if not _is_lean_filename(resolved):
        raise ValueError(f"fleet_inline requires a .lean file path: {raw_path!r}")
    ws_root = cfg.paths.root.resolve()
    try:
        rel_parts = resolved.relative_to(ws_root).parts
    except ValueError as exc:
        raise ValueError(f"Path escapes fleet workspace root: {raw_path!r}") from exc
    for part in rel_parts:
        if part.lower() in _FORBIDDEN_INLINE_PATH_PARTS:
            raise ValueError(
                f"fleet_inline rejects path inside forbidden directory {part!r}: {raw_path!r}"
            )
    allowed_roots = _allowed_inline_roots(cfg, for_write=for_write, worker=worker)
    if not any(resolved.is_relative_to(root) and resolved != root for root in allowed_roots):
        kind = "out_path" if for_write else "input path"
        scope_desc = f"worker '{worker}'" if worker else "a configured worker"
        allowed_desc = (
            "open-math-agents/{proofs,reductions} or scratch/"
            if for_write
            else "{proofs,reductions,scratch} or open-math-agents/{proofs,reductions,statements}"
        )
        raise ValueError(
            f"fleet_inline {kind} must be a .lean file under {scope_desc}'s "
            f"{allowed_desc} directory: {raw_path!r}"
        )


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
    if not isinstance(raw_path, str):
        raise ValueError(f"Invalid path: {raw_path!r}")
    s = raw_path.strip()
    if not s or "\x00" in s:
        raise ValueError(f"Invalid path: {raw_path!r}")
    if is_unc_or_network_path(raw_path) or is_unc_or_network_path(s):
        raise ValueError(f"UNC/network paths are not allowed in MCP file paths: {raw_path!r}")
    if base_dir is not None and is_unc_or_network_path(base_dir):
        raise ValueError(f"UNC/network base_dir is not allowed in MCP file paths: {base_dir!r}")
    if is_unc_or_network_path(cfg.paths.root):
        raise ValueError(f"UNC/network workspace root is not allowed in MCP file paths: {cfg.paths.root!r}")
    raw_p = Path(s).expanduser()
    if is_unc_or_network_path(raw_p) or raw_p.drive.startswith("\\\\"):
        raise ValueError(f"UNC/network paths are not allowed in MCP file paths: {raw_path!r}")

    # Reject Windows drive-relative (C:foo) and root-relative (\foo) non-absolute paths.
    if not raw_p.is_absolute() and (raw_p.drive or raw_p.root):
        raise ValueError(f"Path escapes fleet workspace root: {raw_path!r}")

    ws_root_abs = Path(os.path.abspath(str(cfg.paths.root)))
    ws_root = cfg.paths.root.resolve()

    if raw_p.is_absolute():
        cand = raw_p
    elif base_dir is not None:
        anchor = Path(base_dir).expanduser()
        if is_unc_or_network_path(anchor) or anchor.drive.startswith("\\\\"):
            raise ValueError(f"UNC/network base_dir is not allowed in MCP file paths: {base_dir!r}")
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
            norm_joined = Path(os.path.normpath(str(joined)))
            if not (norm_joined.is_relative_to(ws_root) or norm_joined.is_relative_to(ws_root_abs)):
                continue
            if joined.exists() or is_link_or_junction(joined) or _has_any_link_from(base, raw_p):
                cand_found = joined
                break
        cand = cand_found if cand_found is not None else (ws_root / raw_p)

    # Check lexical containment before calling lstat() or resolve() so external/network paths are never touched.
    norm_cand = Path(os.path.normpath(str(cand)))
    if not (norm_cand.is_relative_to(ws_root) or norm_cand.is_relative_to(ws_root_abs)):
        raise ValueError(f"Path escapes fleet workspace root: {raw_path!r}")

    # Walk un-resolved components AND lexically-normalized components so neither `link/..`
    # nor `nonexistent/../link` can bypass symlink/junction detection.
    _check_no_links_in_path(cand, ws_root, raw_path)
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


def _node_has_auth(node: dict[str, Any]) -> bool:
    for k, v in node.items():
        if not v:
            continue
        if _is_secret_key_name(str(k)):
            return True
        if isinstance(v, str) and _redact_text_mcp(v) != v:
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
                "effort": str(p.get("effort") or "default"),
                "workers": int(p.get("workers") or len(p.get("worker_names", []))),
                "worker_names": list(p.get("worker_names", [])),
                "tier": str(p.get("tier") or "any"),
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
    safe_overseer = _redact_mapping_mcp(raw_overseer)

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
            "options": _redact_mapping_mcp(be.get("options") if isinstance(be.get("options"), dict) else {}),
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
        "discovery": _redact_mapping_mcp(disc),
        "hygiene": _redact_mapping_mcp(hyg),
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


def _redact_hygiene_snapshot_cmdlines(snap: dict[str, Any]) -> dict[str, Any]:
    """Redact credentials in any orphan-guard process command lines exposed via hygiene snapshots."""
    hyg = snap.get("hygiene")
    if isinstance(hyg, dict):
        og = hyg.get("orphan_guard")
        if isinstance(og, dict):
            og_copy = dict(og)
            for key in ("flagged", "reaped"):
                entries = og_copy.get(key)
                if isinstance(entries, list):
                    cleaned_entries: list[Any] = []
                    for item in entries:
                        if isinstance(item, dict) and isinstance(item.get("cmdline"), str):
                            ic = dict(item)
                            ic["cmdline"] = _redact_text_mcp(ic["cmdline"], max_bytes=240)
                            cleaned_entries.append(ic)
                        else:
                            cleaned_entries.append(item)
                    og_copy[key] = cleaned_entries
            hyg_copy = dict(hyg)
            hyg_copy["orphan_guard"] = og_copy
            out = dict(snap)
            out["hygiene"] = hyg_copy
            return out
    return snap


def _read_hygiene_snapshot_safe(
    cfg: FleetConfig,
    *,
    max_age_sec: float | None = None,
    refresh: bool = False,
) -> dict[str, Any]:
    """Read hygiene snapshot via `lts_fleet.hygiene` when present, else snapshot file or read-only audit fallback."""
    hygiene_mod = _load_hygiene_module()
    halt = halt_state(cfg)

    def _read_existing() -> dict[str, Any] | None:
        if hygiene_mod is not None:
            read_fn = getattr(hygiene_mod, "read_hygiene_snapshot", None)
            if callable(read_fn):
                call_kwargs: dict[str, Any] = {}
                if max_age_sec is not None:
                    call_kwargs["max_age_sec"] = max_age_sec
                snap = _call_with_supported_kwargs(read_fn, cfg, **call_kwargs)
                if isinstance(snap, dict):
                    out = _redact_hygiene_snapshot_cmdlines(dict(snap))
                    out.setdefault("ok", True)
                    return out
                return None
        snap_file = cfg.paths.hygiene_snapshot_file
        if not is_link_or_junction(snap_file) and snap_file.is_file():
            try:
                parsed = json.loads(
                    snap_file.read_text(encoding="utf-8"),
                    parse_constant=_reject_json_constant,
                )
                if isinstance(parsed, dict):
                    now = time.time()
                    ts_raw = parsed.get("ts_epoch")
                    ts_ep = (
                        float(ts_raw)
                        if isinstance(ts_raw, (int, float))
                        and not isinstance(ts_raw, bool)
                        and math.isfinite(float(ts_raw))
                        else snap_file.stat().st_mtime
                    )
                    if ts_ep - now <= 60.0:
                        age_sec = max(0.0, now - ts_ep)
                        if max_age_sec is None or age_sec <= max_age_sec:
                            out = _redact_hygiene_snapshot_cmdlines(dict(parsed))
                            out.setdefault("ok", True)
                            out.setdefault("source", "snapshot_file")
                            out["age_sec"] = round(age_sec, 1)
                            return out
            except (OSError, ValueError, json.JSONDecodeError):
                pass
        return None

    def _live_audit_fallback(source: str, **extra: Any) -> dict[str, Any]:
        audit = run_audit(cfg, read_only=True)
        return {
            "ok": True,
            "ts": utc_now_iso(),
            "ts_epoch": round(time.time(), 2),
            "source": source,
            "halt_state": halt,
            "cooldowns": get_active_cooldowns(cfg),
            "systematization": summarize_ledger(cfg),
            "open_rescues": len(list_rescue_bundles(cfg, include_claimed=False)),
            "audit": audit,
            **extra,
        }

    if not refresh:
        existing = _read_existing()
        if existing is not None:
            return existing
        return _live_audit_fallback("live_audit_fallback")

    # Avoid side-effecting maintenance or nudges while the fleet is paused.
    if halt.get("paused"):
        return _live_audit_fallback("live_audit_paused_readonly", busy=False, paused=True)

    if hygiene_mod is not None:
        refresh_fn = getattr(hygiene_mod, "refresh_hygiene_snapshot", None)
        if callable(refresh_fn):
            refreshed = _call_with_supported_kwargs(refresh_fn, cfg)
            if isinstance(refreshed, dict):
                out = _redact_hygiene_snapshot_cmdlines(dict(refreshed))
                out.setdefault("ok", True)
                return out

        tick_fn = getattr(hygiene_mod, "run_hygiene_tick", None)
        if callable(tick_fn):
            # Delegate singleton locking and canonical .hygiene_state.json persistence to hygiene.py.
            tick_snap = _call_with_supported_kwargs(tick_fn, cfg, state=None)
            if isinstance(tick_snap, dict):
                out = _redact_hygiene_snapshot_cmdlines(dict(tick_snap))
                out.setdefault("ok", True)
                return out

            existing = _read_existing()
            if existing is not None:
                return existing

    return _live_audit_fallback("live_audit_fallback")


def _read_doc_resource(cfg: FleetConfig, filename: str) -> str | None:
    candidates: list[Path] = [cfg.paths.root / "docs" / filename]
    bundled = _resolve_bundled_asset_root()
    if bundled is not None:
        candidates.append(bundled / "docs" / filename)
    text: str | None = None
    for cand in candidates:
        if is_link_or_junction(cand) or not cand.is_file():
            continue
        try:
            text = cand.read_text(encoding="utf-8", errors="replace")
            break
        except OSError:
            continue
    if text is None:
        return None
    companion_map = {
        "LEAN4_PATTERNS.md": "LOCAL_PATTERNS.md",
        "FLEET_SOP.md": "LOCAL_SOP_NOTES.md",
    }
    comp_name = companion_map.get(filename)
    if comp_name:
        comp_path = cfg.paths.root / "docs" / comp_name
        if not is_link_or_junction(comp_path) and comp_path.is_file():
            try:
                local_text = comp_path.read_text(encoding="utf-8", errors="replace")
                from .deliver_cargo import _split_markdown_sections

                if _split_markdown_sections(local_text):
                    text = f"{text.rstrip()}\n\n---\n\n{local_text.strip()}\n"
            except OSError:
                pass
    return text


def _build_tool_definitions() -> list[dict[str, Any]]:
    """Return complete JSON Schema tool definitions for all 23 typed MCP tools."""
    return [
        # --- Solver Tools (12) ---
        {
            "name": "fleet_next_targets",
            "description": (
                "Return uncontested, sharded next targets for a solver worker. Check 'tree' "
                "(nearly-finished trees and open rescues) first, then 'root' as fallback."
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
                        "description": (
                            "Target queue kind: check 'tree' (nearly-finished trees & open rescues) first, "
                            "then 'root' fallback; also accepts 'all' or 'rescue' (default 'tree')."
                        ),
                    },
                    "tier": {
                        "type": "string",
                        "description": (
                            "Optional tier filter (default 'all'). For 'tree', prefix-matches tiers such as "
                            "'P0_own_partial', 'P1_curated_catalog', 'P2_fresh_sweep', 'P3_untouched_gems' "
                            "(or prefixes 'P1', 'P2', 'P3'), or 'rescue'. For 'root', exact-matches root pool "
                            "names such as 'known' or 'community'."
                        ),
                    },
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
                "into one standalone <=1,600 KiB proof file, rejecting soundness/namespace collisions."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {
                        "type": "string",
                        "description": (
                            "Optional solver worker ID for resolving worker-relative paths and scoping "
                            "out_path inside that worker directory; when omitted, relative paths resolve "
                            "against the workspace root."
                        ),
                    },
                    "root_id": {"type": "string", "description": "Root problem ID."},
                    "root_reduction_path": {
                        "type": "string",
                        "description": (
                            "Path to the root reduction or combining .lean file (absolute, relative to the "
                            "worker directory when 'worker' is provided, or relative to the workspace root)."
                        ),
                    },
                    "helper_proof_paths": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Ordered list of verified helper proof .lean file paths (absolute, relative to "
                            "the worker directory when 'worker' is provided, or relative to the workspace root)."
                        ),
                    },
                    "out_path": {
                        "type": "string",
                        "description": (
                            "Optional destination .lean path to write the assembled proof atomically "
                            "(absolute, relative to the worker directory when 'worker' is provided, or "
                            "relative to the workspace root)."
                        ),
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
                "Set, clear, or inspect neutral AI-provider quota cooldown records for a worker or pool. "
                "Strictly for LLM/AI model provider usage quota exhaustion (OpenAI/Anthropic/Google) — "
                "NEVER use for GitHub, git, or lefttosolve.com HTTP 429 rate limits."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {
                        "type": "string",
                        "description": "Worker ID (mutually exclusive with pool for 'set' and 'clear').",
                    },
                    "pool": {
                        "type": "string",
                        "description": "Pool name (mutually exclusive with worker for 'set' and 'clear').",
                    },
                    "action": {
                        "type": "string",
                        "enum": ["set", "clear", "status"],
                        "description": "Cooldown operation: 'set', 'clear', or 'status'.",
                    },
                    "clear_all": {
                        "type": "boolean",
                        "description": (
                            "Explicit opt-in required to clear all worker and pool cooldowns fleet-wide "
                            "when action='clear' and neither 'worker' nor 'pool' is specified (default false)."
                        ),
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
            "name": "fleet_overseer_strategy_get",
            "description": "Read the active Overseer-governed fleet targeting strategy (claims/strategy.json).",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "fleet_overseer_strategy_set",
            "description": (
                "Update the active Overseer-governed fleet targeting strategy (claims/strategy.json) "
                "to dynamically steer discovery based on empirical conversion telemetry."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "primary_mode": {"type": "string", "enum": ["tree", "root", "both"]},
                    "max_depth": {"type": "integer", "minimum": 1, "maximum": 10},
                    "allow_deep_closers": {"type": "boolean"},
                    "deep_closer_max_open": {"type": "integer", "minimum": 1, "maximum": 4},
                    "deep_closer_max_depth": {"type": "integer", "minimum": 1, "maximum": 10},
                    "prefer_fast_wins": {"type": "boolean"},
                    "prefer_untouched_gems": {"type": "boolean"},
                    "avoid_h4_leftovers": {"type": "boolean"},
                    "include_rescues": {"type": "boolean"},
                    "boost_families": {"type": "array", "items": {"type": "string"}},
                    "suppress_families": {"type": "array", "items": {"type": "string"}},
                    "worker_overrides": {"type": "object"},
                    "clear_worker_overrides": {"type": "boolean"},
                    "rationale": {"type": "string"},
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
                        "description": "Advisory severity level (default 'warn'; 'warning' is accepted as 'warn').",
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
                    "worker": {"type": "string", "description": "Optional worker ID that received the nudge (may be empty)."},
                    "summary": {"type": "string", "description": "Optional concise description of the recurring friction."},
                },
                "required": ["category"],
            },
        },
        {
            "name": "fleet_sys_fix",
            "description": (
                "Record a Rung 2/3/4 systematization fix closing a failure category (requires non-empty "
                "files; Rung 3/4 also requires non-empty smoke_test verification evidence)."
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
                        "minItems": 1,
                        "description": "Non-empty list of modified file paths implementing the fix.",
                    },
                    "smoke_test": {
                        "type": "string",
                        "description": "Smoke-test command and verified result (required for rung 3/4; optional for rung 2).",
                    },
                    "kind": {
                        "type": "string",
                        "enum": ["guardrail", "cache_fix", "skip_fix", "filter_fix"],
                        "description": "Fix kind (default 'guardrail').",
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
                "required": ["category", "rung", "files"],
                "allOf": [
                    {
                        "if": {"properties": {"rung": {"enum": [3, 4]}}},
                        "then": {"required": ["smoke_test"]},
                    }
                ],
            },
        },
        {
            "name": "fleet_sys_harvest",
            "description": (
                "Record a harvested top-worker proof technique or tooling breakthrough codified at Rung 2/3/4 "
                "(requires non-empty files; Rung 3/4 also requires non-empty smoke_test evidence)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_worker": {
                        "type": "string",
                        "description": "Optional worker ID whose breakthrough was harvested (may be empty).",
                    },
                    "pattern": {"type": "string", "description": "Name or short label of the harvested pattern."},
                    "rung": {
                        "type": "integer",
                        "enum": [2, 3, 4],
                        "description": "Systematization ladder rung (2, 3, or 4).",
                    },
                    "files": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "description": "Non-empty list of files updated to codify and propagate the pattern.",
                    },
                    "smoke_test": {
                        "type": "string",
                        "description": "Smoke-test verification evidence (required for rung 3/4; optional for rung 2).",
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
                "required": ["pattern", "rung", "files"],
                "allOf": [
                    {
                        "if": {"properties": {"rung": {"enum": [3, 4]}}},
                        "then": {"required": ["smoke_test"]},
                    }
                ],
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
            "name": "fleet_reap_insights",
            "description": (
                "Read-only mine of fleet events, skips, races, submitter results, and worker scratch patterns "
                "to surface empirical family solve rates, failure clusters, systematization candidates, and "
                "reusable scratch harvest candidates."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "write_weights": {
                        "type": "boolean",
                        "description": "When true, update claims/telemetry_weights.json atomically (default false).",
                    },
                    "max_lines": {
                        "type": "integer",
                        "minimum": 100,
                        "maximum": 50000,
                        "description": "Maximum tail lines to scan per log file (default 20000).",
                    },
                },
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
                        "description": "Originating harness name (e.g. 'antigravity', 'claude-code', 'codex'; max 64 bytes).",
                    },
                    "event_type": {
                        "type": "string",
                        "description": "Uppercase event category (e.g. 'STRUCTURAL_OBSTRUCTION', 'HARVEST', 'ADVISORY'; max 64 bytes).",
                    },
                    "summary": {
                        "type": "string",
                        "description": "Optional concise human- and machine-readable advisory summary (max 1024 bytes).",
                    },
                    "payload": {
                        "type": "object",
                        "description": "Optional structured JSON metadata payload (max 12 KiB serialized).",
                    },
                },
                "required": ["source_harness", "event_type"],
            },
        },
        # --- Armada / Node Agent Tools (5) ---
        {
            "name": "fleet_armada_status",
            "description": (
                "Return Armada coordinator topology, non-revoked nodes (scrubbed of token hashes), "
                "active claims count, desk leases, quota groups, waves summary, and sync sequence."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {},
            },
        },
        {
            "name": "fleet_exec_search",
            "description": (
                "Execute an allowlisted auxiliary search runtime under ExecGuard sandbox and resource caps. "
                "Requires both config node_agent.enable_exec_search=true and LTS_ENABLE_EXEC_SEARCH=1."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "executable": {
                        "type": "string",
                        "description": "Allowlisted search runtime name (e.g. 'python3', 'z3').",
                    },
                    "args": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Command-line arguments passed to the runtime (shell=False).",
                    },
                    "files": {
                        "type": "object",
                        "description": "Optional map of relative workspace paths to UTF-8 text contents.",
                    },
                    "timeout_sec": {
                        "type": "number",
                        "minimum": 1,
                        "description": "Optional execution timeout cap in seconds.",
                    },
                    "stdin_text": {
                        "type": "string",
                        "description": "Optional UTF-8 stdin text passed to the runtime.",
                    },
                },
                "required": ["executable"],
            },
        },
        {
            "name": "fleet_lsp_query",
            "description": (
                "Query the Lean 4 LSP pool ('hover', 'diagnostics', or 'check'). "
                "Requires node_agent.lsp_pool_size > 0 and sufficient free RAM."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "method": {
                        "type": "string",
                        "enum": ["hover", "diagnostics", "check"],
                        "description": "LSP query method.",
                    },
                    "params": {
                        "type": "object",
                        "description": "Method-specific LSP parameters (e.g. file/path/uri/text/line/character).",
                    },
                    "timeout_sec": {
                        "type": "number",
                        "minimum": 1,
                        "maximum": 300,
                        "description": "Query timeout in seconds (1..300, default 30).",
                    },
                },
                "required": ["method"],
            },
        },
        {
            "name": "fleet_findings_list",
            "description": "List structured Armada findings optionally filtered by root_id and state.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root_id": {
                        "type": "string",
                        "description": "Optional root problem ID filter.",
                    },
                    "state": {
                        "type": "string",
                        "enum": ["active", "invalidated", "reopened"],
                        "description": "Optional finding state filter.",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Maximum number of findings to return (default 200).",
                    },
                },
            },
        },
        {
            "name": "fleet_findings_report",
            "description": "Record a new structured finding in the Armada findings ledger with optional dependency links.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root_id": {
                        "type": "string",
                        "description": "Root problem ID the finding applies to.",
                    },
                    "problem_id": {
                        "type": "string",
                        "description": "Optional specific problem/sublemma ID.",
                    },
                    "kind": {
                        "type": "string",
                        "enum": ["proof_win", "obstruction", "misstated", "dead_branch", "lint_trap"],
                        "description": "Finding classification.",
                    },
                    "summary": {
                        "type": "string",
                        "description": "Concise factual finding summary.",
                    },
                    "evidence_sha256": {
                        "type": "string",
                        "description": "Optional 64-hex SHA-256 evidence digest.",
                    },
                    "author_node_id": {
                        "type": "string",
                        "description": "Optional author node ID (defaults to armada.node_id or 'local').",
                    },
                    "author_harness": {
                        "type": "string",
                        "description": "Optional author harness name.",
                    },
                    "depends_on": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional list of parent finding IDs.",
                    },
                },
                "required": ["root_id", "kind", "summary"],
            },
        },
    ]


class FleetMcpDispatcher:
    """Stateless JSON-RPC 2.0 MCP request dispatcher backed directly by `lts_fleet` engine modules."""

    def __init__(
        self,
        cfg: FleetConfig,
        *,
        capture_stdio: bool = True,
        role: str = "all",
    ):
        self.cfg = cfg
        self.capture_stdio = bool(capture_stdio)
        self.role = _normalize_mcp_role(role)
        self._cfg_lock = threading.Lock()
        self._tls = threading.local()
        self._cancel_lock = threading.Lock()
        self._in_flight: dict[tuple[type, Any], threading.Event] = {}
        self._cancelled_ids: dict[tuple[type, Any], float] = {}
        self._lsp_lock = threading.Lock()
        self._lsp_pool: Any = None
        self._lsp_pool_cfg_key: tuple[int, float, str] | None = None
        self._lsp_closed = False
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
            "fleet_overseer_strategy_get": self._tool_overseer_strategy_get,
            "fleet_overseer_strategy_set": self._tool_overseer_strategy_set,
            "fleet_overseer_post_advisory": self._tool_overseer_post_advisory,
            "fleet_sys_nudge": self._tool_sys_nudge,
            "fleet_sys_fix": self._tool_sys_fix,
            "fleet_sys_harvest": self._tool_sys_harvest,
            "fleet_sys_status": self._tool_sys_status,
            "fleet_reap_insights": self._tool_reap_insights,
            "fleet_block_external": self._tool_block_external,
            "fleet_unblock_external": self._tool_unblock_external,
            "fleet_bus_read": self._tool_bus_read,
            "fleet_bus_publish": self._tool_bus_publish,
            "fleet_armada_status": self._tool_armada_status,
            "fleet_exec_search": self._tool_exec_search,
            "fleet_lsp_query": self._tool_lsp_query,
            "fleet_findings_list": self._tool_findings_list,
            "fleet_findings_report": self._tool_findings_report,
        }

    def _get_lsp_pool(self, *, pool_size: int, min_free_gb: float, fc_dir: Path) -> Any:
        from .lsp_pool import LeanLspPool

        key = (int(pool_size), float(min_free_gb), str(fc_dir))
        old_pool: Any = None
        with self._lsp_lock:
            if self._lsp_closed:
                return None
            if self._lsp_pool is not None and self._lsp_pool_cfg_key == key:
                return self._lsp_pool
            new_pool = LeanLspPool(
                pool_size=int(pool_size),
                min_free_gb=float(min_free_gb),
                fc_dir=fc_dir,
            )
            old_pool = self._lsp_pool
            self._lsp_pool = new_pool
            self._lsp_pool_cfg_key = key
        if old_pool is not None:
            try:
                old_pool.shutdown()
            except Exception:
                pass
        return new_pool

    def close(self) -> None:
        """Shut down shared resources (such as the lazy Lean LSP pool) owned by this dispatcher."""
        with self._lsp_lock:
            self._lsp_closed = True
            pool = self._lsp_pool
            self._lsp_pool = None
            self._lsp_pool_cfg_key = None
        if pool is not None:
            try:
                pool.shutdown()
            except Exception:
                pass

    def _reload_cfg(self) -> None:
        reload_fn = getattr(self.cfg, "reload_if_changed", None)
        if not callable(reload_fn):
            return
        with self._cfg_lock:
            try:
                reload_fn()
            except Exception:
                pass

    def _snapshot_cfg(self, *, reload: bool = False) -> FleetConfig:
        """Return an isolated FleetConfig copy so concurrent requests and overrides never share mutable state."""
        with self._cfg_lock:
            if reload:
                reload_fn = getattr(self.cfg, "reload_if_changed", None)
                if callable(reload_fn):
                    try:
                        reload_fn()
                    except Exception:
                        pass
            data_copy = copy.deepcopy(self.cfg.data)
            cfg_path = self.cfg.config_path
        return FleetConfig(data_copy, cfg_path)

    def _active_cfg(self) -> FleetConfig:
        cur = getattr(self._tls, "cfg", None)
        return cur if cur is not None else self._snapshot_cfg()

    @contextlib.contextmanager
    def _with_cfg_snapshot(self, *, reload: bool = True) -> Any:
        prev = getattr(self._tls, "cfg", None)
        local_cfg = self._snapshot_cfg(reload=reload)
        self._tls.cfg = local_cfg
        try:
            yield local_cfg
        finally:
            self._tls.cfg = prev

    def _cancel_key(self, req_id: Any) -> tuple[type, Any]:
        return (type(req_id), req_id)

    def register_in_flight(self, req_id: Any) -> threading.Event:
        """Track an active request ID so `notifications/cancelled` can suppress or abort it."""
        key = self._cancel_key(req_id)
        ev = threading.Event()
        with self._cancel_lock:
            if key in self._cancelled_ids:
                ev.set()
            self._in_flight[key] = ev
        return ev

    def finish_in_flight(self, req_id: Any) -> bool:
        """Remove an active request ID and return True if it was cancelled while running."""
        key = self._cancel_key(req_id)
        with self._cancel_lock:
            ev = self._in_flight.pop(key, None)
            cancelled = bool(ev.is_set()) if ev is not None else (key in self._cancelled_ids)
            if key in self._cancelled_ids:
                self._cancelled_ids.pop(key, None)
        return cancelled

    def cancel_request(self, req_id: Any) -> bool:
        """Record cancellation for `req_id` and signal any active in-flight event."""
        if not _is_valid_rpc_id(req_id) or req_id is None:
            return False
        key = self._cancel_key(req_id)
        with self._cancel_lock:
            self._cancelled_ids[key] = time.monotonic()
            while len(self._cancelled_ids) > _MAX_CANCELLED_IDS:
                oldest = next(iter(self._cancelled_ids))
                self._cancelled_ids.pop(oldest, None)
            ev = self._in_flight.get(key)
            if ev is not None:
                ev.set()
                return True
        return False

    def cancel_all_in_flight(self) -> int:
        with self._cancel_lock:
            count = 0
            for ev in self._in_flight.values():
                if not ev.is_set():
                    ev.set()
                    count += 1
            return count

    @contextlib.contextmanager
    def _maybe_capture_stdio(self) -> Any:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        if self.capture_stdio:
            global _STDIO_CAPTURE_REFCOUNT, _STDIO_ORIG_OUT, _STDIO_ORIG_ERR
            with _STDIO_CAPTURE_LOCK:
                if _STDIO_CAPTURE_REFCOUNT == 0:
                    _STDIO_ORIG_OUT = sys.stdout
                    _STDIO_ORIG_ERR = sys.stderr
                    sys.stdout = _ThreadLocalTextMux(_STDIO_ORIG_OUT, _STDIO_CAPTURE_TLS, "out")  # type: ignore[assignment]
                    sys.stderr = _ThreadLocalTextMux(_STDIO_ORIG_ERR, _STDIO_CAPTURE_TLS, "err")  # type: ignore[assignment]
                _STDIO_CAPTURE_REFCOUNT += 1
            prev_out = getattr(_STDIO_CAPTURE_TLS, "out", None)
            prev_err = getattr(_STDIO_CAPTURE_TLS, "err", None)
            _STDIO_CAPTURE_TLS.out = out_buf
            _STDIO_CAPTURE_TLS.err = err_buf
            try:
                yield out_buf, err_buf
            finally:
                _STDIO_CAPTURE_TLS.out = prev_out
                _STDIO_CAPTURE_TLS.err = prev_err
                with _STDIO_CAPTURE_LOCK:
                    _STDIO_CAPTURE_REFCOUNT = max(0, _STDIO_CAPTURE_REFCOUNT - 1)
                    if _STDIO_CAPTURE_REFCOUNT == 0:
                        sys.stdout = _STDIO_ORIG_OUT
                        sys.stderr = _STDIO_ORIG_ERR
                        _STDIO_ORIG_OUT = None
                        _STDIO_ORIG_ERR = None
        else:
            yield out_buf, err_buf

    def tool_definitions(self) -> list[dict[str, Any]]:
        if self.role == "solver":
            return [
                copy.deepcopy(t)
                for t in self._tool_defs
                if t["name"] not in _SOLVER_DENIED_TOOLS
            ]
        return copy.deepcopy(self._tool_defs)

    def prompt_definitions(self, cfg: FleetConfig | None = None) -> list[dict[str, Any]]:
        local_cfg = cfg if cfg is not None else self._snapshot_cfg(reload=True)
        prompts: list[dict[str, Any]] = [
            {
                "name": "overseer",
                "description": (
                    f"Built-in Active Fleet Overseer prompt (workers: {', '.join(local_cfg.worker_names)})."
                ),
                "arguments": [],
            }
        ]
        for harness in local_cfg.active_harnesses():
            prompts.append(
                {
                    "name": f"overseer-{harness}",
                    "description": f"Harness-local Active Overseer prompt for '{harness}' (provider-isolated).",
                    "arguments": [],
                }
            )
        for w in local_cfg.worker_names:
            pool = local_cfg.worker_pool(w) or {}
            pool_name = str(pool.get("name") or "default")
            harness = str(pool.get("harness") or local_cfg.worker_harness(w))
            tier = str(pool.get("tier") or local_cfg.worker_tier(w))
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
        """Handle a parsed JSON-RPC 2.0 single request object or bounded batch array."""
        if isinstance(payload, list):
            if not payload:
                return _rpc_error(None, ERR_INVALID_REQUEST, "Invalid Request: empty JSON-RPC batch.")
            if len(payload) > _MAX_BATCH_SIZE:
                return _rpc_error(
                    None,
                    ERR_INVALID_REQUEST,
                    f"Invalid Request: batch size {len(payload)} exceeds limit ({_MAX_BATCH_SIZE}).",
                )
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

        if method == "notifications/cancelled":
            self.cancel_request(params.get("requestId"))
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
            safe_msg = _redact_text_mcp(f"Internal error: {exc}", max_bytes=_MAX_ERROR_BYTES)
            return _rpc_error(req_id, ERR_INTERNAL, safe_msg)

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

        is_error = False
        result: dict[str, Any]

        with self._with_cfg_snapshot(reload=True), self._maybe_capture_stdio() as (out_buf, err_buf):
            try:
                if self.role == "solver" and tool_name in _SOLVER_DENIED_TOOLS:
                    raise ValueError(
                        f"Tool '{tool_name}' is not permitted when MCP server runs with role='solver'."
                    )
                result = handler(arguments)
                is_error = not bool(result.get("ok", True))
            except (ValueError, TypeError, KeyError, OSError, FileNotFoundError) as exc:
                result = {"ok": False, "error": _redact_text_mcp(str(exc), max_bytes=_MAX_ERROR_BYTES)}
                is_error = True
            except Exception as exc:
                result = {
                    "ok": False,
                    "error": _redact_text_mcp(f"{type(exc).__name__}: {exc}", max_bytes=_MAX_ERROR_BYTES),
                }
                is_error = True

        if isinstance(result.get("error"), str):
            result = dict(result)
            result["error"] = _redact_text_mcp(result["error"], max_bytes=_MAX_ERROR_BYTES)
        if isinstance(result.get("stdout"), str):
            result = dict(result)
            result["stdout"] = _redact_text_mcp(result["stdout"], max_bytes=_MAX_CAPTURED_STDIO_BYTES)
        if isinstance(result.get("stderr"), str):
            result = dict(result)
            result["stderr"] = _redact_text_mcp(result["stderr"], max_bytes=_MAX_CAPTURED_STDIO_BYTES)

        captured_out = out_buf.getvalue().strip()
        captured_err = err_buf.getvalue().strip()
        if captured_out and "output" not in result and "stdout" not in result:
            result["stdout"] = _redact_text_mcp(captured_out, max_bytes=_MAX_CAPTURED_STDIO_BYTES)
        if captured_err and "stderr" not in result:
            result["stderr"] = _redact_text_mcp(captured_err, max_bytes=_MAX_CAPTURED_STDIO_BYTES)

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

    def _fallback_prompt_text(self, name: str, cfg: FleetConfig | None = None) -> str:
        local_cfg = cfg if cfg is not None else self._active_cfg()
        workers = ", ".join(local_cfg.worker_names)
        harnesses = ", ".join(local_cfg.active_harnesses())
        if name == "overseer":
            return (
                "# LeftToSolve Fleet Overseer Prompt\n\n"
                f"> Workspace: `{local_cfg.paths.root}` | Workers: `{workers}` | "
                f"Harnesses: `{harnesses}` | Mode: `{local_cfg.aggressiveness}`\n\n"
                "Operate as the Built-In Active Fleet Overseer using attached `lts-fleet` MCP tools "
                "(`fleet_hygiene_snapshot`, `fleet_overseer_spot_check`, `fleet_overseer_post_advisory`, "
                "`fleet_sys_status`, `fleet_sys_nudge`, `fleet_sys_fix`, `fleet_sys_harvest`, `fleet_bus_read`, "
                "`fleet_bus_publish`).\n"
            )
        if name.startswith("overseer-"):
            harness = name[len("overseer-") :]
            h_workers = [
                w
                for p in local_cfg.pools
                if str(p.get("harness") or "").strip().lower() == harness
                for w in p.get("worker_names", [])
            ]
            return (
                f"# LeftToSolve Fleet Harness Overseer (`{harness}`)\n\n"
                f"> Workspace: `{local_cfg.paths.root}` | Harness: `{harness}` | "
                f"Owned Workers: `{', '.join(h_workers)}` | Mode: `{local_cfg.aggressiveness}`\n\n"
                f"Operate strictly inside the `{harness}` provider boundary. Direct advisories apply only to "
                f"`{harness}` workers via neutral Maildir (`fleet_overseer_post_advisory`); coordinate across "
                "harnesses exclusively through `fleet_bus_publish` / `fleet_bus_read` and shared `claims/` state.\n"
            )
        worker_id = name[len("solver-") :]
        pool = local_cfg.worker_pool(worker_id) or {}
        ov_cfg = local_cfg.data.get("overseer") if isinstance(local_cfg.data.get("overseer"), dict) else {}
        claim_warn = ov_cfg.get("claim_warn_minutes", 20)
        return (
            f"# LeftToSolve Solver Agent Prompt (`{worker_id}`)\n\n"
            f"> Worker: `{worker_id}` | Pool: `{pool.get('name', 'default')}` | "
            f"Harness: `{pool.get('harness', local_cfg.worker_harness(worker_id))}` | "
            f"Model: `{pool.get('model', 'default')}` | Tier: `{pool.get('tier', local_cfg.worker_tier(worker_id))}` | "
            f"Claim warn: `{claim_warn}m` | Workspace: `{local_cfg.paths.root}`\n\n"
            "Use attached `lts-fleet` MCP tools (`fleet_inbox_read`, `fleet_next_targets` "
            "(check `kind='tree'` for nearly-finished trees & open rescues first, then `kind='root'` fallback), "
            "`fleet_claim`, `fleet_stage`, `fleet_compile`, `fleet_inline`, `fleet_handoff`, "
            "`fleet_atomic_submit`, `fleet_release`) and respect pause/external-blocker flags.\n"
        )

    @staticmethod
    def _insert_after_h1_inline(template: str, header: str) -> str:
        if template.startswith("# "):
            first_nl = template.find("\n")
            if first_nl != -1:
                return template[: first_nl + 1] + "\n" + header + template[first_nl + 1 :].lstrip("\n")
            return template + "\n\n" + header
        return header + "\n" + template

    def _render_prompt_template_inline(self, name: str, local_cfg: FleetConfig) -> str | None:
        local_prompts = local_cfg.paths.root / "prompts"
        bundled_root = _resolve_bundled_asset_root()
        bundled_prompts = (bundled_root / "prompts") if bundled_root is not None else None

        def _load_tpl(filename: str) -> str:
            for base in (local_prompts, bundled_prompts):
                if base is not None:
                    cand = base / filename
                    if not is_link_or_junction(cand) and cand.is_file():
                        return cand.read_text(encoding="utf-8", errors="replace")
            raise FileNotFoundError(filename)

        workers = list(local_cfg.worker_names)
        active_harnesses = list(local_cfg.active_harnesses())
        pools = list(local_cfg.pools)
        if name.startswith("solver-"):
            w = name[len("solver-") :]
            if w not in workers:
                return None
            solver_tpl = _load_tpl("SOLVER_PROMPT.md")
            pool = local_cfg.worker_pool(w) or {}
            pool_name = str(pool.get("name") or "default")
            harness = str(pool.get("harness") or local_cfg.worker_harness(w) or "generic-mcp")
            model = str(pool.get("model") or "default")
            tier = str(pool.get("tier") or local_cfg.worker_tier(w) or "any")
            ov_cfg = local_cfg.data.get("overseer") if isinstance(local_cfg.data.get("overseer"), dict) else {}
            claim_warn = ov_cfg.get("claim_warn_minutes", 20)
            lease_note = (
                f"\n> **Fleet note ({len(workers)} configured workers):** LeftToSolve.com caps active server desk "
                f"leases at {SERVER_LEASE_CAP} per GitHub handle. If `--lease` reports lease-cap contention, "
                "proceed lease-free — your local `lts-fleet claim` lock and live race checks still protect your work "
                "and `/api/submit` awards full realized points.\n"
                if len(workers) > SERVER_LEASE_CAP
                else ""
            )
            rendered = solver_tpl.replace(
                " (replace `<WORKER_ID>` with your assigned letter, e.g. `a`, `b`, `c`, `d`)",
                "",
            ).replace("<WORKER_ID>", w)
            header = (
                f"<!-- Generated by `lts-fleet prompts` for worker `{w}` (pool `{pool_name}`, harness `{harness}`) -->\n"
                f"> **Ready-to-paste prompt for Solver `{w}`** | Workspace: `{local_cfg.paths.root}` | "
                f"Mode: `{local_cfg.aggressiveness}` | Fleet: `{len(workers)}` worker(s)\n"
                f"> **Pool Assignment:** Pool `{pool_name}` | Harness: `{harness}` | Model: `{model}` | "
                f"Tier: `{tier}` | Claim warn: `{claim_warn}m`\n"
                f"> **MCP Workflow:** Prefer attached `lts-fleet` MCP tools (`lts-fleet mcp`: "
                f"`fleet_next_targets` (check `kind='tree'` for nearly-finished trees & open rescues first, "
                f"then `kind='root'` fallback), `fleet_claim`, `fleet_stage`, `fleet_compile`, `fleet_handoff`, "
                f"`fleet_release` (with `rescue=True`), `fleet_inline`) in `{harness}` when available, or run the equivalent "
                f"`lts-fleet` CLI commands directly."
                f"{lease_note}\n"
            )
            return self._insert_after_h1_inline(rendered, header)

        if name == "overseer":
            overseer_tpl = _load_tpl("OVERSEER_PROMPT.md")
            pools_summary = ", ".join(
                f"`{p.get('name', 'default')}` ({p.get('harness', 'generic-mcp')}/{p.get('model', 'default')}, "
                f"tier=`{p.get('tier', 'any')}`, workers=`{','.join(p.get('worker_names', []))}`)"
                for p in pools
            )
            header = (
                "<!-- Generated by `lts-fleet prompts` for the required Built-In Active Overseer -->\n"
                f"> **Ready-to-paste prompt for the Built-In Active Overseer (Core Pillar)** | "
                f"Workspace: `{local_cfg.paths.root}` | Workers (`{len(workers)}`): `{', '.join(workers)}` | "
                f"Submitters: `{', '.join(local_cfg.submitter_names)}` | Mode: `{local_cfg.aggressiveness}`\n"
                f"> **Pools & Harnesses ({len(active_harnesses)}):** {pools_summary}\n"
                f"> **Per-Harness Prompts:** {', '.join(f'`overseer-{h}.md`' for h in active_harnesses)} "
                "(use one overseer per configured harness for strict provider-boundary isolation).\n\n"
            )
            return self._insert_after_h1_inline(overseer_tpl, header)

        if name.startswith("overseer-"):
            harness = name[len("overseer-") :]
            if harness not in active_harnesses:
                return None
            overseer_tpl = _load_tpl("OVERSEER_PROMPT.md")
            h_pools = [p for p in pools if str(p.get("harness") or "generic-mcp").strip().lower() == harness]
            h_workers = [w for p in h_pools for w in p.get("worker_names", [])]
            other_harnesses = [oh for oh in active_harnesses if oh != harness]
            h_pools_desc = ", ".join(
                f"`{p.get('name', 'default')}` (model=`{p.get('model', 'default')}`, "
                f"tier=`{p.get('tier', 'any')}`, workers=`{','.join(p.get('worker_names', []))}`)"
                for p in h_pools
            )
            other_clause = f" (other active harnesses: `{', '.join(other_harnesses)}`)" if other_harnesses else ""
            header = (
                f"<!-- Generated by `lts-fleet prompts` for Harness Overseer `{harness}` -->\n"
                f"> **Harness Overseer (`{harness}` — Core Pillar)** | Workspace: `{local_cfg.paths.root}` | "
                f"Mode: `{local_cfg.aggressiveness}` | Submitters: `{', '.join(local_cfg.submitter_names)}`\n"
                f"> **Owned Pools & Workers (`{len(h_workers)}`):** {h_pools_desc}\n"
                f"> **Harness-Local Standing Authority:** You hold full standing authority across all phases to audit, "
                f"spot-check primary `.lean` artifacts, systematize recurring friction (`claims/systematization_ledger.jsonl`, "
                f"`docs/LOCAL_PATTERNS.md`, `docs/LOCAL_SOP_NOTES.md`, `claims/skip_targets.jsonl`; keep `docs/FLEET_SOP.md` and `docs/LEAN4_PATTERNS.md` Cargo-Pack-managed), and directly nudge or redirect workers in your `{harness}` "
                f"pools (`{', '.join(h_workers)}`) without stopping to ask permission.\n"
                f"> **Strict Provider-Boundary Isolation:** Operate strictly inside the `{harness}` provider boundary"
                f"{other_clause}. Direct nudges, session interventions, and worker lifecycle actions apply ONLY to "
                f"`{harness}` workers (`{', '.join(h_workers)}`). NEVER directly nudge, command, spawn, kill, or modify "
                f"sessions belonging to another harness. Coordinate cross-harness exclusively via shared filesystem state "
                f"(`claims/`, `claims/armada_bus.jsonl`, `claims/rescue/`, `claims/skip_targets.jsonl`, "
                f"`claims/raced_cache.jsonl`, `claims/pool_state.json`).\n"
                f"> **MCP & Blocker Discipline:** Prefer attached `lts-fleet` MCP overseer tools (`lts-fleet mcp`) scoped to "
                f"harness `{harness}` when available, and spot-verify `claims/BLOCKED_EXTERNAL.flag` alongside "
                f"`claims/PAUSED.flag` / `claims/PROJECT_PAUSED.flag` before accepting any external halt.\n\n"
            )
            return self._insert_after_h1_inline(overseer_tpl, header)
        return None

    def _render_prompt_in_memory(self, name: str, cfg: FleetConfig | None = None) -> str:
        local_cfg = cfg if cfg is not None else self._active_cfg()
        # 1. Read pre-generated prompts/ready/<name>.md if present and safe.
        ready_path = local_cfg.paths.ready_prompts_dir / f"{name}.md"
        if not is_link_or_junction(ready_path) and ready_path.is_file():
            try:
                return ready_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass

        # 2. Prefer pure in-memory renderer from setup_init when available (zero temp dirs / fsyncs).
        try:
            from . import setup_init as _setup_init

            render_fn = getattr(_setup_init, "render_prompt_text", None)
            if callable(render_fn):
                rendered = render_fn(local_cfg, name)
                if isinstance(rendered, str) and rendered:
                    return rendered
        except Exception:
            pass

        # 3. Direct in-memory template render (zero temp dirs / fsyncs).
        try:
            rendered = self._render_prompt_template_inline(name, local_cfg)
            if isinstance(rendered, str) and rendered:
                return rendered
        except Exception:
            pass

        # 4. Deterministic inline hydrated fallback.
        return self._fallback_prompt_text(name, local_cfg)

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

        with self._with_cfg_snapshot(reload=True) as local_cfg:
            prompts_by_name = {p["name"]: p for p in self.prompt_definitions(local_cfg)}
            meta = prompts_by_name.get(clean_name)
            if meta is None:
                return _rpc_error(req_id, ERR_INVALID_PARAMS, f"Unknown prompt: {clean_name}")
            prompt_text = self._render_prompt_in_memory(clean_name, local_cfg)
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

        with self._with_cfg_snapshot(reload=True) as local_cfg, self._maybe_capture_stdio():
            if clean_uri in _DOC_RESOURCES:
                fname, _, _ = _DOC_RESOURCES[clean_uri]
                text = _read_doc_resource(local_cfg, fname)
                if text is None:
                    return _rpc_error(req_id, ERR_RESOURCE_NOT_FOUND, f"Document not found for {clean_uri}: docs/{fname}")
                mime = "text/markdown"
            elif clean_uri == "lts://state/hygiene-snapshot":
                snap = _read_hygiene_snapshot_safe(local_cfg, refresh=False)
                text = _json_dumps(snap, indent=2)
                mime = "application/json"
            elif clean_uri == "lts://state/config-summary":
                text = _json_dumps(_sanitized_config_summary(local_cfg), indent=2)
                mime = "application/json"
            elif clean_uri == "lts://state/rescue-queue":
                bundles = list_rescue_bundles(local_cfg, include_claimed=False)
                payload = {"ts": utc_now_iso(), "count": len(bundles), "bundles": bundles}
                text = _json_dumps(payload, indent=2)
                mime = "application/json"
            elif clean_uri == "lts://state/bus":
                events = read_bus_events(local_cfg, limit=50)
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

    def _collect_extra_roots_for_all(
        self,
        cfg: FleetConfig,
        worker: str,
        *,
        tier: str,
        limit: int,
        exclude_ids: set[str],
        unsharded: bool,
        live_pending_check: bool,
    ) -> list[dict[str, Any]]:
        """Pull eligible direct root targets from `root_queue` without re-calling `next_targets` or duplicating notices."""
        if limit <= 0:
            return []
        from . import claims as _claims
        from . import discover as _discover

        root_data = _discover._read_queue_json_if_present(cfg.paths.root_queue)
        if not root_data or not isinstance(root_data.get("items"), list):
            return []
        active_locks = {a["problem"] for a in _claims.list_active_locks(cfg)}
        twins_map = _claims.load_twins_map(cfg.paths.oma_root)
        skip_idx = _claims.load_skip_index(cfg)
        raced_idx = _claims.load_raced_index(cfg)
        batch_idx = _claims.load_sibling_batch_index(cfg)
        cd_info = _claims.get_active_cooldowns(cfg)
        cooling_ids = {
            normalize_worker_id(str(wid))
            for wid in cd_info.get("cooling_worker_ids", [])
            if str(wid).strip()
        }
        active_queue_workers = _discover._active_shard_workers(
            cfg, exclude_rescue_only=True, cooling_ids=cooling_ids
        )
        audit_cache: dict[str, dict[str, Any] | None] = {}
        cands: list[dict[str, Any]] = []
        max_scan = max(limit * 4, 20)
        for item in root_data.get("items", []):
            if not isinstance(item, dict):
                continue
            if tier != "all" and item.get("pool") != tier:
                continue
            tid = str(item.get("id", "")).strip()
            if not tid or tid in exclude_ids or tid in active_locks:
                continue
            if not unsharded and worker and not _discover._worker_shard_match(tid, worker, active_queue_workers):
                continue
            if _discover.is_famous_or_filtered_target(tid):
                continue
            if _claims.is_problem_skipped(cfg, tid, skip_index=skip_idx, twins_map=twins_map):
                continue
            if _claims.find_raced_cache(cfg, tid, raced_index=raced_idx, twins_map=twins_map):
                continue
            if _claims.find_sibling_batch_hit(cfg, tid, batch_index=batch_idx, twins_map=twins_map):
                continue
            audit_res = _discover._audit_statement_for_root(cfg, tid, audit_cache=audit_cache)
            if _discover._is_audit_blocked(audit_res):
                continue
            cands.append(
                {
                    "target": tid,
                    "tier": f"ROOT_{str(item.get('pool', 'known')).upper()}",
                    "depth": 0,
                    "open_leaves": 1,
                    "total_leaves": 1,
                    "kind": item.get("kind"),
                    "source": "root",
                    "root_family": item.get("root_family") or _discover.extract_root_family(tid),
                    "tractability_score": float(item.get("tractability_score") or 0.0),
                }
            )
            if len(cands) >= max_scan:
                break

        if live_pending_check and cands:
            filtered: list[dict[str, Any]] = []
            chunk_sz = max(limit * 2, 15)
            for offset in range(0, len(cands), chunk_sz):
                chunk = cands[offset : offset + chunk_sz]
                raced_map, api_ok, _ = _claims.check_live_race_status(
                    cfg,
                    [c["target"] for c in chunk],
                    timeout=6,
                    include_desk_taken=False,
                    update_cache=True,
                )
                for c in chunk:
                    if c["target"] in raced_map:
                        continue
                    filtered.append(c)
                    if len(filtered) >= limit:
                        break
                if len(filtered) >= limit or not api_ok:
                    break
            return filtered
        return cands[:limit]

    def _tool_next_targets(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        w = _validate_worker(cfg, _req_str(args, "worker"))
        limit = _opt_int(args, "limit", 10, min_val=1, max_val=100)
        kind = _opt_str(args, "kind", "tree").strip().lower() or "tree"
        if kind not in ("tree", "root", "all", "rescue"):
            raise ValueError(f"Invalid kind {kind!r}: expected 'tree', 'root', 'all', or 'rescue'.")
        tier = _opt_str(args, "tier", "all").strip() or "all"
        unsharded = _opt_bool(args, "unsharded", False)
        live_pending_check = _opt_bool(args, "live_pending_check", True)

        pool_tier = cfg.worker_tier(w)
        halt = halt_state(cfg)
        if halt["paused"] or halt["blocked_external"]:
            return {
                "ok": True,
                "worker": w,
                "kind": kind,
                "pool_tier": pool_tier,
                **halt,
                "cooling_down": False,
                "count": 0,
                "targets": [],
            }

        cd = is_worker_cooling_down(cfg, w)
        if cd:
            surface_unread_notices(cfg, w)
            return {
                "ok": True,
                "worker": w,
                "kind": kind,
                "pool_tier": pool_tier,
                **halt,
                "cooling_down": True,
                "cooldown": cd,
                "count": 0,
                "targets": [],
            }

        if kind == "rescue":
            raw_targets = _call_with_supported_kwargs(
                next_targets,
                cfg,
                worker=w,
                mode="tree",
                tier="rescue",
                top=limit,
                live_pending_check=live_pending_check,
                unsharded=unsharded,
            )
            targets = [
                t
                for t in raw_targets
                if isinstance(t, dict)
                and (t.get("source") == "rescue" or str(t.get("tier", "")).upper() == "RESCUE")
            ][:limit]
        elif kind == "all":
            targets = list(
                _call_with_supported_kwargs(
                    next_targets,
                    cfg,
                    worker=w,
                    mode="tree",
                    tier=tier,
                    top=limit,
                    live_pending_check=live_pending_check,
                    unsharded=unsharded,
                )
            )
            if pool_tier == "any" and not tier.lower().startswith("rescue") and len(targets) < limit:
                seen = {str(item.get("target") or "") for item in targets if isinstance(item, dict)}
                extra_roots = self._collect_extra_roots_for_all(
                    cfg,
                    w,
                    tier=tier,
                    limit=limit - len(targets),
                    exclude_ids=seen,
                    unsharded=unsharded,
                    live_pending_check=live_pending_check,
                )
                targets.extend(extra_roots)
            targets = targets[:limit]
        else:
            targets = list(
                _call_with_supported_kwargs(
                    next_targets,
                    cfg,
                    worker=w,
                    mode=kind,
                    tier=tier,
                    top=limit,
                    live_pending_check=live_pending_check,
                    unsharded=unsharded,
                )
            )[:limit]

        return {
            "ok": True,
            "worker": w,
            "kind": kind,
            "pool_tier": pool_tier,
            **halt,
            "cooling_down": False,
            "count": len(targets),
            "targets": targets,
        }

    def _tool_claim(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        w = _validate_worker(cfg, _req_str(args, "worker"))
        pid = _validate_problem_id(_req_str(args, "problem_id"))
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
        res = _call_with_supported_kwargs(claim_problem, cfg, w, pid, **call_kwargs)
        return {
            "ok": bool(res.ok),
            "exit_code": int(res.exit_code),
            "message": str(res.message),
            "worker": w,
            "problem_id": pid,
            "lock_path": str(res.lock_path) if res.lock_path else "",
        }

    def _tool_stage(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        w = _validate_worker(cfg, _req_str(args, "worker"))
        pid = _validate_problem_id(_req_str(args, "problem_id"))
        lease = _opt_bool(args, "lease", False)
        ignore_race = _opt_bool(args, "ignore_race", False)
        compile_oleans = _opt_bool(args, "compile_oleans", True)
        fetch_brief = _opt_bool(args, "fetch_brief", True)

        is_foreign, owner_info, owns_lock = _check_claim_lock_owner(cfg, pid, w)
        if is_foreign:
            return {
                "ok": False,
                "exit_code": RC_ALREADY_CLAIMED,
                "worker": w,
                "problem_id": pid,
                "error": f"CLAIMED_BY_OTHER: refusing to stage {pid} ({owner_info}).",
            }

        pause_msg = is_paused(cfg)
        if pause_msg:
            return {
                "ok": False,
                "exit_code": RC_PAUSED,
                "worker": w,
                "problem_id": pid,
                "error": f"PAUSED: {pause_msg}. Refusing to stage target while halted.",
            }

        cd = is_worker_cooling_down(cfg, w)
        if cd:
            return {
                "ok": False,
                "exit_code": RC_PAUSED,
                "worker": w,
                "problem_id": pid,
                "cooldown": cd,
                "error": f"COOLDOWN: worker '{w}' is currently cooling down; refusing to stage {pid}.",
            }

        skip_hit = find_fleet_skip(cfg, pid)
        if skip_hit:
            return {
                "ok": False,
                "exit_code": RC_SKIP_LISTED,
                "worker": w,
                "problem_id": pid,
                "error": f"SKIP_LISTED: {pid} is in skip_targets.jsonl ({skip_hit.get('reason', '')}).",
            }

        if lease and not owns_lock:
            return {
                "ok": False,
                "exit_code": RC_ALREADY_CLAIMED,
                "worker": w,
                "problem_id": pid,
                "error": f"CLAIM_REQUIRED: claim {pid} for worker '{w}' via fleet_claim before requesting lease=true.",
            }

        if not ignore_race:
            cached = find_raced_cache(cfg, pid)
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
                cfg,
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
        local_cfg = self._active_cfg()
        w = _validate_worker(local_cfg, _req_str(args, "worker"))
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

        resolved_file = _resolve_workspace_path(local_cfg, file_path_raw, worker=w)
        if not _is_lean_filename(resolved_file):
            raise ValueError(f"fleet_compile requires a .lean file path: {file_path_raw!r}")
        worker_root = local_cfg.paths.worker_base(w).resolve()
        if not resolved_file.is_relative_to(worker_root) or resolved_file == worker_root:
            raise ValueError(
                f"fleet_compile file_path must reside under worker '{w}' directory: {file_path_raw!r}"
            )
        ensure_contained_path(resolved_file, worker_root, allow_missing=True)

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
        cfg = self._active_cfg()
        raw_worker = _opt_str(args, "worker", "").strip()
        if self.role == "solver" and not raw_worker:
            raise ValueError(
                "Argument 'worker' is required on fleet_inline when MCP server runs with role='solver'."
            )
        w = _validate_worker(cfg, raw_worker) if raw_worker else ""
        root_id = _validate_problem_id(_req_str(args, "root_id"))
        root_red_raw = _req_str(args, "root_reduction_path")
        helper_raws = _opt_str_list(args, "helper_proof_paths", required=True)
        out_raw = _opt_str(args, "out_path", "").strip()
        max_bytes = _opt_int(
            args, "max_bytes", DEFAULT_MAX_INLINED_BYTES, min_val=1, max_val=_MAX_MESSAGE_BYTES
        )
        required_import = _opt_str(args, "required_import", "")

        root_red_path = _resolve_workspace_path(cfg, root_red_raw, worker=w)
        _validate_inline_path(cfg, root_red_path, raw_path=root_red_raw, for_write=False, worker=w)

        helper_paths: list[Path] = []
        for hp in helper_raws:
            resolved_hp = _resolve_workspace_path(cfg, hp, worker=w)
            _validate_inline_path(cfg, resolved_hp, raw_path=hp, for_write=False, worker=w)
            helper_paths.append(resolved_hp)

        out_path: Path | None = None
        if out_raw:
            out_p_in = Path(out_raw).expanduser()
            if w and not out_p_in.is_absolute() and not out_p_in.drive and not out_p_in.root:
                out_path = _resolve_workspace_path(cfg, out_raw, base_dir=cfg.paths.worker_oma(w), worker=w, for_write=True)
            else:
                out_path = _resolve_workspace_path(cfg, out_raw, for_write=True)
            _validate_inline_path(cfg, out_path, raw_path=out_raw, for_write=True, worker=w)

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
        cfg = self._active_cfg()
        w = _validate_worker(cfg, _req_str(args, "worker"))
        pid = _validate_problem_id(_req_str(args, "problem_id"))
        proof_raw = _opt_str(args, "proof_path", "").strip()
        allow_shorter = _opt_bool(args, "allow_shorter", False)

        # Pre-check foreign claim conflict before reading or copying any bytes.
        is_foreign, owner_info, _ = _check_claim_lock_owner(cfg, pid, w)
        if is_foreign:
            return {
                "ok": False,
                "exit_code": RC_ALREADY_CLAIMED,
                "worker": w,
                "problem_id": pid,
                "error": f"CLAIMED_BY_OTHER: refusing handoff for {pid} ({owner_info}).",
            }

        if proof_raw:
            src = _resolve_workspace_path(cfg, proof_raw, worker=w)
            w_base = cfg.paths.worker_base(w)
            if not _is_lean_filename(src):
                raise ValueError(f"fleet_handoff proof_path must be a .lean file: {proof_raw!r}")
            src = ensure_contained_path(src, w_base, require_file=True)
            w_oma = cfg.paths.worker_oma(w)
            if not w_oma.is_dir():
                raise FileNotFoundError(f"Worker '{w}' worktree missing ({w_oma}).")
            proofs_dir = ensure_contained_path(w_oma / "proofs", w_oma, allow_missing=True)
            dst = ensure_contained_path(proofs_dir / f"{pid}.lean", proofs_dir, allow_missing=True)
            if is_link_or_junction(dst):
                raise ValueError(f"Refusing to overwrite symlink/junction destination: {dst}")

            limit_bytes = _effective_proof_limit_bytes(cfg, w_oma, dst)
            st_size = src.stat().st_size
            if st_size > limit_bytes:
                return {
                    "ok": False,
                    "exit_code": 2,
                    "worker": w,
                    "problem_id": pid,
                    "error": (
                        f"HANDOFF_REFUSED: {pid} — OVER_MAX_BYTES "
                        f"({st_size / 1024:.1f} KiB > {limit_bytes / 1024:.0f} KiB)."
                    ),
                }

            # Run lint pre-check before copying bytes so failing drafts never clobber dst.
            lrc, lout = run_upstream_lint(cfg, w_oma, src)
            if lrc != 0:
                return {
                    "ok": False,
                    "exit_code": int(lrc),
                    "worker": w,
                    "problem_id": pid,
                    "error": _redact_text_mcp(
                        f"HANDOFF_REFUSED: tools/lint.py failed for {pid} (exit {lrc}). {lout}".strip(),
                        max_bytes=_MAX_ERROR_BYTES,
                    ),
                }

            if src != dst:
                with src.open("rb") as f:
                    raw_bytes = f.read(limit_bytes + 1)
                if len(raw_bytes) > limit_bytes:
                    return {
                        "ok": False,
                        "exit_code": 2,
                        "worker": w,
                        "problem_id": pid,
                        "error": (
                            f"HANDOFF_REFUSED: {pid} — OVER_MAX_BYTES "
                            f"(exceeds {limit_bytes / 1024:.0f} KiB)."
                        ),
                    }
                atomic_write_bytes(dst, raw_bytes)

        rc = int(
            _call_with_supported_kwargs(
                handoff_proof,
                cfg,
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
        cfg = self._active_cfg()
        w = _validate_worker(cfg, _req_str(args, "worker"))
        raw_items = _opt_str_list(args, "items", required=True, non_empty=True)
        items = [_validate_problem_id(item) for item in raw_items]
        verify_only = _opt_bool(args, "verify_only", False)

        rc = int(run_atomic_submit(cfg, w, items, verify_only=verify_only))
        return {
            "ok": rc == 0,
            "exit_code": rc,
            "worker": w,
            "items": items,
            "verify_only": verify_only,
        }

    def _tool_release(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        w = _validate_worker(cfg, _req_str(args, "worker"))
        pid = _validate_problem_id(_req_str(args, "problem_id"))
        reason = _opt_str(args, "reason", "").strip()
        rescue = _opt_bool(args, "rescue", False)
        proof_raw = _opt_str(args, "proof_path", "").strip()
        attempted_notes = _opt_str(args, "attempted_notes", "")
        allow_transient = _opt_bool(args, "allow_transient", False)
        force = _opt_bool(args, "force", False)

        if force and self.role == "solver":
            raise ValueError(
                "Argument 'force=true' on fleet_release is not permitted when MCP server runs with role='solver'."
            )

        raw_diag = args.get("diagnostics")
        if raw_diag is None:
            diagnostics: list[str] | str = ""
        elif isinstance(raw_diag, str):
            diagnostics = raw_diag
        elif isinstance(raw_diag, list) and all(isinstance(x, str) for x in raw_diag):
            diagnostics = raw_diag
        else:
            raise ValueError("Argument 'diagnostics' must be a string or an array of strings.")

        resolved_proof_arg: Path | None = None
        if proof_raw:
            cand_proof = _resolve_workspace_path(cfg, proof_raw, worker=w)
            if not _is_lean_filename(cand_proof):
                raise ValueError(f"fleet_release proof_path must be a .lean file: {proof_raw!r}")
            resolved_proof_arg = ensure_contained_path(
                cand_proof,
                cfg.paths.worker_base(w),
                allow_missing=not rescue,
                require_file=rescue,
            )

        # Pre-check lock symlink and ownership before creating a rescue bundle or recording a skip entry.
        lock_path = cfg.paths.claims_dir / f"{pid}.lock"
        if is_link_or_junction(lock_path):
            return {
                "ok": False,
                "exit_code": RC_ALREADY_CLAIMED,
                "worker": w,
                "problem_id": pid,
                "released": False,
                "message": f"SYMLINK_ERROR: refusing symlink/junction lock {lock_path}.",
            }
        if not force:
            is_foreign, owner_info, _ = _check_claim_lock_owner(cfg, pid, w)
            if is_foreign:
                return {
                    "ok": False,
                    "exit_code": RC_ALREADY_CLAIMED,
                    "worker": w,
                    "problem_id": pid,
                    "released": False,
                    "message": (
                        f"OWNERSHIP_ERROR: refusing to release {pid} ({owner_info}; "
                        f"caller='{w}'; pass force=true to override)."
                    ),
                }

        rescue_res: dict[str, Any] | None = None
        if rescue:
            if resolved_proof_arg is not None:
                proof_file = resolved_proof_arg
            else:
                area = "reductions" if re.search(r"\.R\d+$", pid) else "proofs"
                proof_file = ensure_contained_path(
                    _resolve_workspace_path(
                        cfg,
                        str(cfg.paths.worker_oma(w) / area / f"{pid}.lean"),
                        worker=w,
                    ),
                    cfg.paths.worker_base(w),
                    allow_missing=True,
                )
            rescue_res = create_rescue_bundle(
                cfg,
                w,
                pid,
                proof_file,
                diagnostics=diagnostics,
                attempted_notes=attempted_notes,
                reason=reason or "timeout",
                force=force,
            )
            if not rescue_res.get("ok"):
                err_reason = str(rescue_res.get("reason") or "rescue_failed")
                detail = f"caller reason: {reason}" if reason else ""
                err_msg = f"Rescue deposit failed ({err_reason}); claim lock preserved."
                if detail:
                    err_msg = f"{err_msg} ({detail})"
                return {
                    "ok": False,
                    "exit_code": RC_ALREADY_CLAIMED,
                    "worker": w,
                    "problem_id": pid,
                    "reason": reason,
                    "released": False,
                    "rescue": rescue_res,
                    "error": err_msg,
                }
            # Release without adding to skip_targets.jsonl so rescue pools can claim it.
            rel = release_problem(cfg, w, pid, reason="", force=force)
            return {
                "ok": bool(rel.ok and rescue_res.get("ok")),
                "exit_code": 0 if (rel.ok and rescue_res.get("ok")) else (int(rel.exit_code) or RC_ALREADY_CLAIMED),
                "worker": w,
                "problem_id": pid,
                "released": bool(rel.ok),
                "message": str(rel.message),
                "rescue": rescue_res,
            }

        skip_added: bool | None = None
        if allow_transient and reason:
            rel_params = inspect.signature(release_problem).parameters
            if "allow_transient" in rel_params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in rel_params.values()
            ):
                rel = release_problem(cfg, w, pid, reason=reason, force=force, allow_transient=True)
            else:
                # Release first so a failed ownership check cannot poison skip_targets.jsonl.
                rel = release_problem(cfg, w, pid, reason="", force=force)
                if rel.ok:
                    skip_added = add_fleet_skip(cfg, pid, w, reason, allow_transient=True)
        else:
            rel = release_problem(cfg, w, pid, reason=reason, force=force)

        out: dict[str, Any] = {
            "ok": bool(rel.ok),
            "exit_code": int(rel.exit_code),
            "worker": w,
            "problem_id": pid,
            "released": bool(rel.ok),
            "message": str(rel.message),
        }
        if reason:
            out["reason"] = reason
        if skip_added is not None:
            out["skip_added"] = skip_added
        return out

    def _tool_inbox_read(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        w = _validate_worker(cfg, _req_str(args, "worker"))
        unread_only = _opt_bool(args, "unread_only", True)
        msgs = read_inbox(cfg, w, unread_only=unread_only)
        return {
            "ok": True,
            "worker": w,
            "unread_only": unread_only,
            "count": len(msgs),
            "messages": msgs,
        }

    def _tool_inbox_ack(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        w = _validate_worker(cfg, _req_str(args, "worker"))
        msg_ids = _opt_str_list(args, "message_ids") if args.get("message_ids") is not None else None
        acked = ack_inbox(cfg, w, msg_ids=msg_ids)
        return {
            "ok": True,
            "worker": w,
            "acked": int(acked),
        }

    def _tool_worker_cooldown(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        action = _req_str(args, "action").strip().lower()
        if action not in ("set", "clear", "status"):
            raise ValueError(f"Invalid action {action!r}: expected 'set', 'clear', or 'status'.")
        raw_worker = _opt_str(args, "worker", "").strip()
        worker = _validate_worker(cfg, raw_worker) if raw_worker else ""
        pool = _opt_str(args, "pool", "").strip()
        clear_all = _opt_bool(args, "clear_all", False)

        if action == "set":
            if clear_all:
                raise ValueError("Argument 'clear_all' is only valid for action='clear'.")
            if bool(worker) == bool(pool):
                raise ValueError("Specify exactly one of 'worker' or 'pool' for action='set'.")
            seconds = _opt_int(args, "seconds", 3600, min_val=1, max_val=604800)
            until_utc = _opt_str(args, "until_utc", "").strip()
            reason = _opt_str(args, "reason", "quota").strip() or "quota"
            if _NON_LLM_COOLDOWN_REASON_RE.search(reason):
                raise ValueError(
                    "Refusing worker cooldown for upstream GitHub/git/site rate limit. "
                    "Worker cooldowns are strictly for AI model provider quota exhaustion; "
                    "continue solving using local files and queues."
                )
            release_locks = _opt_bool(args, "release_locks", True)
            rec = set_worker_cooldown(
                cfg,
                worker=worker,
                pool=pool,
                seconds=seconds,
                until_utc=until_utc,
                reason=reason,
                release_locks=release_locks,
            )
            return {"ok": True, "action": "set", "cooldown": rec}

        if action == "clear":
            if worker and pool:
                raise ValueError("Specify only one of 'worker' or 'pool' for action='clear'.")
            if clear_all and (worker or pool):
                raise ValueError("Cannot combine 'clear_all=true' with 'worker' or 'pool'.")
            if not worker and not pool and not clear_all:
                raise ValueError(
                    "Refusing fleet-wide cooldown clear without 'worker', 'pool', or explicit clear_all=true."
                )
            cleared = clear_worker_cooldown(cfg, worker=worker, pool=pool)
            return {"ok": True, "action": "clear", "clear_all": bool(clear_all), "cleared": int(cleared)}

        if clear_all:
            raise ValueError("Argument 'clear_all' is only valid for action='clear'.")
        prune_expired = _opt_bool(args, "prune_expired", False)
        status = get_active_cooldowns(cfg, prune_expired=prune_expired)
        out: dict[str, Any] = {"ok": True, "action": "status", **status}
        if worker:
            out["worker_cooldown"] = is_worker_cooling_down(cfg, worker)
        if pool:
            out["pool_cooldown"] = status["pools"].get(pool.lower())
        return out

    def _tool_rescue_list(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        include_claimed = _opt_bool(args, "include_claimed", False)
        include_closed = _opt_bool(args, "include_closed", False)
        bundles = list_rescue_bundles(
            cfg,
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
        cfg = self._active_cfg()
        max_age_sec = (
            _opt_float(args, "max_age_sec", 0.0, min_val=0.0)
            if args.get("max_age_sec") is not None
            else None
        )
        refresh = _opt_bool(args, "refresh", False)
        return _read_hygiene_snapshot_safe(cfg, max_age_sec=max_age_sec, refresh=refresh)

    def _tool_overseer_spot_check(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        raw_worker = _opt_str(args, "worker", "").strip()
        w = _validate_worker(cfg, raw_worker) if raw_worker else ""
        recent_minutes = _opt_int(args, "recent_minutes", 45, min_val=1, max_val=10080)
        report = run_spot_check(cfg, recent_minutes=recent_minutes, worker=w)
        return {"ok": True, **report}

    def _tool_overseer_strategy_get(self, args: dict[str, Any]) -> dict[str, Any]:
        from .discover import load_fleet_strategy

        cfg = self._active_cfg()
        return {"ok": True, "strategy": load_fleet_strategy(cfg)}

    def _tool_overseer_strategy_set(self, args: dict[str, Any]) -> dict[str, Any]:
        from .discover import save_fleet_strategy

        cfg = self._active_cfg()
        patch = {
            k: args[k]
            for k in (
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
                "clear_worker_overrides",
                "rationale",
            )
            if k in args
        }
        updated = save_fleet_strategy(cfg, patch, updated_by="overseer")
        return {"ok": True, "strategy": updated}

    def _tool_overseer_post_advisory(self, args: dict[str, Any]) -> dict[str, Any]:
        local_cfg = self._active_cfg()
        w = _validate_worker(local_cfg, _req_str(args, "worker"))
        message = _req_str(args, "message").strip()
        severity = _opt_str(args, "severity", "warn").strip().lower() or "warn"
        if severity == "warning":
            severity = "warn"
        if severity not in ("info", "warn", "urgent"):
            raise ValueError(f"Invalid severity {severity!r}: expected 'info', 'warn', or 'urgent'.")
        # Strictly write to neutral Maildir inbox — never invoke external wake hooks across provider walls.
        ov = local_cfg.data.get("overseer")
        if not isinstance(ov, dict):
            ov = {}
            local_cfg.data["overseer"] = ov
        ov["nudge_command_argv"] = []
        ov.pop("nudge_command_template", None)
        rec = post_inbox_message(local_cfg, w, message, sender="overseer", severity=severity)
        return {"ok": True, "advisory": rec}

    def _tool_sys_nudge(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        category = _req_str(args, "category")
        raw_worker = _opt_str(args, "worker", "").strip()
        worker = (
            _validate_worker(cfg, raw_worker, allow_fleet=True, allow_overseer=True)
            if raw_worker
            else ""
        )
        summary = _opt_str(args, "summary", "")
        rec = log_sys_nudge(cfg, category, worker, summary)
        return {"ok": True, "entry": rec}

    def _tool_sys_fix(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        category = _req_str(args, "category")
        rung = _req_int(args, "rung", min_val=2, max_val=4)
        files = _opt_str_list(args, "files", required=True, non_empty=True)
        smoke_test = _req_str(args, "smoke_test", allow_empty=True) if rung < 3 else _req_str(args, "smoke_test")
        kind = _opt_str(args, "kind", "guardrail").strip() or "guardrail"
        purged = _opt_bool(args, "purged_poisoned_state", False)
        propagated = _opt_bool(args, "propagated", False)
        summary = _opt_str(args, "summary", "")
        rec = log_sys_fix(
            cfg,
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
        cfg = self._active_cfg()
        raw_source_worker = _opt_str(args, "source_worker", "").strip()
        source_worker = (
            _validate_worker(cfg, raw_source_worker, allow_fleet=True, allow_overseer=True)
            if raw_source_worker
            else ""
        )
        pattern = _req_str(args, "pattern")
        rung = _req_int(args, "rung", min_val=2, max_val=4)
        files = _opt_str_list(args, "files", required=True, non_empty=True)
        smoke_test = _opt_str(args, "smoke_test", "")
        if rung >= 3 and not smoke_test.strip():
            raise ValueError(
                "Rung 3/4 systematization harvests require a non-empty smoke_test verification command/result."
            )
        propagated = _opt_bool(args, "propagated", False)
        impact = _opt_str(args, "impact_solves_per_hr", "")
        summary = _opt_str(args, "summary", "")
        rec = log_sys_harvest(
            cfg,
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
        cfg = self._active_cfg()
        return {"ok": True, **summarize_ledger(cfg)}

    def _tool_reap_insights(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        write_weights = _opt_bool(args, "write_weights", False)
        max_lines = _opt_int(args, "max_lines", 20000, min_val=100, max_val=50000)
        return {"ok": True, **reap_fleet_telemetry(cfg, write_weights=write_weights, max_lines=max_lines)}

    def _tool_block_external(self, args: dict[str, Any]) -> dict[str, Any]:
        if self.role == "solver":
            raise ValueError(
                "Tool 'fleet_block_external' is not permitted when MCP server runs with role='solver'."
            )
        cfg = self._active_cfg()
        raw_reason = _req_str(args, "reason")
        clean_reason = " ".join(raw_reason.splitlines()).strip()
        if not clean_reason:
            raise ValueError("Argument 'reason' cannot be empty.")
        clean_reason_bytes = len(clean_reason.encode("utf-8"))
        if clean_reason_bytes > _MAX_BLOCK_REASON_BYTES:
            raise ValueError(
                f"Argument 'reason' exceeds {_MAX_BLOCK_REASON_BYTES} byte limit ({clean_reason_bytes} bytes)."
            )
        safe_reason = _redact_text_mcp(clean_reason, max_bytes=_MAX_BLOCK_REASON_BYTES)
        raw_worker = _opt_str(args, "worker", "fleet").strip() or "fleet"
        w = _validate_worker(cfg, raw_worker, allow_fleet=True, allow_overseer=True)
        flag_path = block_external(cfg, safe_reason, worker=w)
        return {
            "ok": True,
            "flag_path": str(flag_path),
            "halt_state": halt_state(cfg),
        }

    def _tool_unblock_external(self, args: dict[str, Any]) -> dict[str, Any]:
        if self.role == "solver":
            raise ValueError(
                "Tool 'fleet_unblock_external' is not permitted when MCP server runs with role='solver'."
            )
        cfg = self._active_cfg()
        raw_worker = _opt_str(args, "worker", "fleet").strip() or "fleet"
        w = _validate_worker(cfg, raw_worker, allow_fleet=True, allow_overseer=True)
        removed = unblock_external(cfg, worker=w)
        return {
            "ok": True,
            "removed": bool(removed),
            "halt_state": halt_state(cfg),
        }

    def _tool_bus_read(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        since_epoch = _opt_float(args, "since_epoch", 0.0, min_val=0.0)
        limit = _opt_int(args, "limit", 50, min_val=1, max_val=500)
        raw_types = _opt_str_list(args, "event_types") if args.get("event_types") is not None else []
        event_types = {t.upper() for t in raw_types} if raw_types else None
        events = read_bus_events(
            cfg,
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
        cfg = self._active_cfg()
        source_harness = _req_str(args, "source_harness").strip().lower()
        event_type = _req_str(args, "event_type").strip().upper()
        summary = _opt_str(args, "summary", "").strip()
        if len(source_harness.encode("utf-8")) > _MAX_BUS_META_BYTES:
            raise ValueError(f"Argument 'source_harness' exceeds {_MAX_BUS_META_BYTES} byte limit.")
        if len(event_type.encode("utf-8")) > _MAX_BUS_META_BYTES:
            raise ValueError(f"Argument 'event_type' exceeds {_MAX_BUS_META_BYTES} byte limit.")
        if len(summary.encode("utf-8")) > _MAX_BUS_SUMMARY_BYTES:
            raise ValueError(f"Argument 'summary' exceeds {_MAX_BUS_SUMMARY_BYTES} byte limit.")
        raw_payload = args.get("payload")
        if raw_payload is None:
            payload: dict[str, Any] | None = None
        elif isinstance(raw_payload, dict):
            try:
                encoded_raw = _json_dumps(raw_payload).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Argument 'payload' must be valid finite JSON: {exc}") from exc
            if len(encoded_raw) > _MAX_BUS_PAYLOAD_BYTES:
                raise ValueError(
                    f"Argument 'payload' exceeds {_MAX_BUS_PAYLOAD_BYTES} byte limit ({len(encoded_raw)} bytes)."
                )
            payload = _redact_mapping_mcp(raw_payload)
        else:
            raise ValueError("Argument 'payload' must be a JSON object.")
        safe_source = _redact_text_mcp(source_harness, max_bytes=_MAX_BUS_META_BYTES)
        safe_type = _redact_text_mcp(event_type, max_bytes=_MAX_BUS_META_BYTES)
        safe_summary = _redact_text_mcp(summary, max_bytes=_MAX_BUS_SUMMARY_BYTES)
        rec = publish_bus_event(
            cfg,
            safe_source,
            safe_type,
            summary=safe_summary,
            payload=payload,
        )
        return {"ok": True, "event": rec}

    def _tool_armada_status(self, _args: dict[str, Any]) -> dict[str, Any]:
        from .armada.contracts import SERVER_DESK_LEASE_CAP
        from .armada.provider_pool import ProviderPoolManager
        from .armada.store import ArmadaStore
        from .armada.waves import WaveMergeWatcher

        cfg = self._active_cfg()
        armada_cfg = cfg.armada_config
        role = str(armada_cfg.get("role") or "standalone").strip().lower() or "standalone"
        node_id = str(armada_cfg.get("node_id") or "local").strip() or "local"
        cfg_enabled = bool(armada_cfg.get("enabled", False))
        db_path = cfg.paths.armada_db_file
        has_db = (
            not is_link_or_junction(db_path.parent)
            and not is_link_or_junction(db_path)
            and db_path.is_file()
        )
        if not has_db and not cfg_enabled and role == "standalone":
            return {
                "ok": False,
                "error": "armada_disabled",
                "message": "Armada coordinator is not enabled or initialized in this workspace.",
                "active": False,
                "role": role,
                "node_id": node_id,
            }

        nodes: list[dict[str, Any]] = []
        quota_groups: list[dict[str, Any]] = []
        active_claims_count = 0
        desk_leases_active = 0
        waves_summary: dict[str, Any] = {"total": 0, "by_stage": {}}
        sync_seq = 0
        if has_db:
            with ArmadaStore(db_path) as store:
                for node in store.list_nodes(include_revoked=False):
                    clean = dict(node)
                    clean.pop("token_hash", None)
                    nodes.append(clean)
                quota_groups = ProviderPoolManager(store).list_quota_groups(expire_elapsed=True)
                with store.transaction(immediate=False) as conn:
                    r_cl = conn.execute("SELECT COUNT(*) AS cnt FROM claims WHERE status = 'active'").fetchone()
                    active_claims_count = int(r_cl["cnt"]) if r_cl is not None else 0
                    r_dl = conn.execute("SELECT COUNT(*) AS cnt FROM desk_leases WHERE state = 'active'").fetchone()
                    desk_leases_active = int(r_dl["cnt"]) if r_dl is not None else 0
                    r_sq = conn.execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM bus_events").fetchone()
                    sync_seq = int(r_sq["max_seq"]) if r_sq is not None else 0
                waves = WaveMergeWatcher(store).list_waves()
                by_stage: dict[str, int] = {}
                for w in waves:
                    st = str(w.get("stage") or "unknown")
                    by_stage[st] = by_stage.get(st, 0) + 1
                waves_summary = {"total": len(waves), "by_stage": by_stage}
        active = bool(cfg_enabled or role != "standalone" or len(nodes) >= 2)
        return {
            "ok": True,
            "active": active,
            "role": role,
            "node_id": node_id,
            "nodes": nodes,
            "active_claims_count": active_claims_count,
            "desk_leases": {"active": desk_leases_active, "cap": SERVER_DESK_LEASE_CAP},
            "quota_groups": quota_groups,
            "waves_summary": waves_summary,
            "sync_seq": sync_seq,
        }

    def _tool_exec_search(self, args: dict[str, Any]) -> dict[str, Any]:
        from .armada.contracts import ArmadaError
        from .exec_guard import ExecGuard

        cfg = self._active_cfg()
        na_cfg = cfg.node_agent_config
        config_enabled = bool(na_cfg.get("enable_exec_search", False))
        env_opt_in = os.environ.get("LTS_ENABLE_EXEC_SEARCH", "").strip().lower() in ("1", "true", "yes")
        guard = ExecGuard(
            config_enabled=config_enabled,
            cli_enabled=env_opt_in,
            max_ram_mb=int(na_cfg.get("exec_search_max_ram_mb", 16384) or 16384),
            max_sec=int(na_cfg.get("exec_search_max_sec", 300) or 300),
            allow_unsandboxed=False,
        )
        executable = _req_str(args, "executable")
        cmd_args = _opt_str_list(args, "args") if args.get("args") is not None else []
        raw_files = args.get("files")
        if raw_files is not None and not isinstance(raw_files, dict):
            raise ValueError("Argument 'files' must be a JSON object.")
        timeout_sec = (
            _opt_float(args, "timeout_sec", float(guard.max_sec), min_val=1.0)
            if args.get("timeout_sec") is not None
            else None
        )
        stdin_text = args.get("stdin_text")
        if stdin_text is not None and not isinstance(stdin_text, str):
            raise ValueError("Argument 'stdin_text' must be a string.")
        try:
            return guard.run(
                executable,
                cmd_args,
                files=raw_files,
                timeout_sec=timeout_sec,
                stdin_text=stdin_text,
            )
        except ArmadaError as exc:
            return exc.to_dict()

    def _tool_lsp_query(self, args: dict[str, Any]) -> dict[str, Any]:
        from .armada.contracts import ArmadaError

        cfg = self._active_cfg()
        na_cfg = cfg.node_agent_config
        raw_pool_size = na_cfg.get("lsp_pool_size", 0)
        pool_size = 0 if raw_pool_size is None else int(raw_pool_size)
        if pool_size <= 0:
            return {
                "ok": False,
                "error": "lsp_disabled",
                "message": "Lean LSP pool is disabled (node_agent.lsp_pool_size == 0).",
            }
        method = _req_str(args, "method")
        raw_params = args.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            raise ValueError("Argument 'params' must be a JSON object.")
        timeout_sec = _opt_float(args, "timeout_sec", 30.0, min_val=1.0, max_val=300.0)
        raw_min_free = na_cfg.get("lsp_min_free_gb", 16.0)
        min_free_gb = 16.0 if raw_min_free is None else float(raw_min_free)
        pool = self._get_lsp_pool(
            pool_size=pool_size,
            min_free_gb=min_free_gb,
            fc_dir=cfg.paths.fc_root,
        )
        if pool is None:
            return {
                "ok": False,
                "error": "lsp_closed",
                "message": "Lean LSP pool is shutting down.",
            }
        try:
            return pool.query(method, params, timeout_sec=timeout_sec)
        except ArmadaError as exc:
            return exc.to_dict()

    def _tool_findings_list(self, args: dict[str, Any]) -> dict[str, Any]:
        from .armada.contracts import ArmadaError
        from .armada.findings import FindingsLedger
        from .armada.store import ArmadaStore

        cfg = self._active_cfg()
        root_id = _opt_str(args, "root_id", "").strip()
        state = _opt_str(args, "state", "").strip().lower()
        limit = _opt_int(args, "limit", 200, min_val=1, max_val=1000)
        db_path = cfg.paths.armada_db_file
        armada_cfg = cfg.armada_config
        role = str(armada_cfg.get("role") or "standalone").strip().lower() or "standalone"
        has_db = (
            not is_link_or_junction(db_path.parent)
            and not is_link_or_junction(db_path)
            and db_path.is_file()
        )
        if not has_db and not bool(armada_cfg.get("enabled", False)) and role == "standalone":
            return {
                "ok": False,
                "error": "armada_disabled",
                "message": "Armada coordinator is not enabled or initialized in this workspace.",
                "findings": [],
            }
        if not has_db:
            return {"ok": True, "findings": []}
        try:
            with ArmadaStore(db_path) as store:
                findings = FindingsLedger(store).list_findings(
                    root_id=root_id,
                    state=state,
                    limit=limit,
                )
        except ArmadaError as exc:
            return exc.to_dict()
        return {"ok": True, "findings": findings}

    def _tool_findings_report(self, args: dict[str, Any]) -> dict[str, Any]:
        from .armada.contracts import ArmadaError
        from .armada.findings import FindingsLedger
        from .armada.store import ArmadaStore

        cfg = self._active_cfg()
        db_path = cfg.paths.armada_db_file
        armada_cfg = cfg.armada_config
        role = str(armada_cfg.get("role") or "standalone").strip().lower() or "standalone"
        has_db = db_path.is_file() and not is_link_or_junction(db_path)
        if not has_db and not bool(armada_cfg.get("enabled", False)) and role == "standalone":
            return {
                "ok": False,
                "error": "armada_disabled",
                "message": "Armada coordinator is not enabled or initialized in this workspace.",
            }
        if is_link_or_junction(db_path) or is_link_or_junction(db_path.parent):
            raise ValueError(f"Refusing symlink/junction Armada database path: {db_path}")

        root_id = _req_str(args, "root_id").strip()
        problem_id = _opt_str(args, "problem_id", "").strip()
        kind = _req_str(args, "kind").strip().lower()
        summary = _req_str(args, "summary").strip()
        evidence_sha256 = _opt_str(args, "evidence_sha256", "").strip()
        default_nid = str(armada_cfg.get("node_id") or "local").strip() or "local"
        author_node_id = _opt_str(args, "author_node_id", default_nid).strip() or default_nid
        author_harness = _opt_str(args, "author_harness", "").strip().lower()
        depends_on = _opt_str_list(args, "depends_on") if args.get("depends_on") is not None else []
        try:
            with ArmadaStore(db_path) as store:
                finding = FindingsLedger(store).add_finding(
                    root_id=root_id,
                    problem_id=problem_id,
                    kind=kind,
                    summary=summary,
                    evidence_sha256=evidence_sha256,
                    author_node_id=author_node_id,
                    author_harness=author_harness,
                    depends_on=depends_on,
                )
        except ArmadaError as exc:
            return exc.to_dict()
        return {"ok": True, "finding": finding}


# ---------- Stdio Transport ----------


def _readline_bounded(stream: Any, limit: int) -> tuple[Any, bool]:
    """Read a line up to `limit` bytes/chars, draining any overflow tail to newline."""
    try:
        chunk = stream.readline(limit + 1)
    except TypeError:
        chunk = stream.readline()
    if chunk == "" or chunk == b"":
        return chunk, False
    is_bytes = isinstance(chunk, (bytes, bytearray))
    nl = b"\n" if is_bytes else "\n"
    cur_len = len(chunk) if is_bytes else len(str(chunk).encode("utf-8", errors="replace"))
    overflow = cur_len > limit
    ends_nl = chunk.endswith(nl) if is_bytes else str(chunk).endswith("\n")
    if overflow and not ends_nl:
        # Drain the remainder of the oversized line so the next read starts cleanly on a boundary.
        while True:
            try:
                more = stream.readline(65536)
            except TypeError:
                more = stream.readline()
            if more == "" or more == b"":
                break
            if (more.endswith(b"\n") if isinstance(more, (bytes, bytearray)) else str(more).endswith("\n")):
                break
    return chunk, overflow


def _drain_exact_bytes(stream: Any, byte_len: int) -> bool:
    """Drain `byte_len` bytes from a binary stream in bounded chunks; return False on early EOF."""
    remaining = max(0, int(byte_len))
    while remaining > 0:
        chunk = stream.read(min(65536, remaining))
        if not chunk:
            return False
        remaining -= len(chunk)
    return True


def _read_exact_utf8_bytes_from_text(stream: Any, byte_len: int) -> tuple[str, str | None]:
    """Read `byte_len` UTF-8 bytes from a text stream, detecting overshoot from multibyte/CRLF chars."""
    chunks: list[str] = []
    read_bytes = 0
    while read_bytes < byte_len:
        rem = byte_len - read_bytes
        step = max(1, rem // 4)
        chunk = stream.read(step)
        if not chunk:
            return ("eof", None)
        chunks.append(chunk)
        read_bytes += len(chunk.encode("utf-8"))
        if read_bytes > byte_len:
            return (
                "error",
                "Content-Length framing byte overshoot on text stream; use binary stdio buffering.",
            )
    return ("msg", "".join(chunks))


def _read_exact_bytes(stream: Any, byte_len: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < byte_len:
        chunk = stream.read(min(65536, byte_len - len(buf)))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _drain_headers_to_blank(stream: Any) -> bool:
    """Consume remaining header lines until a blank line or EOF."""
    for _ in range(_MAX_HEADER_COUNT * 4):
        nxt, _ = _readline_bounded(stream, _MAX_HEADER_LINE_BYTES)
        if nxt == "" or nxt == b"":
            return False
        text = nxt.decode("utf-8", errors="replace").strip() if isinstance(nxt, (bytes, bytearray)) else str(nxt).strip()
        if not text:
            return True
    return True


def _parse_content_length_value(raw_cl: str) -> tuple[int | None, str | None]:
    """Validate `Content-Length` strictly before `int()` to avoid digit-limit DoS and non-ASCII digits."""
    if not raw_cl:
        return None, "Invalid or missing Content-Length header."
    if not raw_cl.isascii() or not raw_cl.isdigit():
        return None, f"Invalid Content-Length header: {raw_cl[:64]!r}"
    if len(raw_cl) > _MAX_CONTENT_LENGTH_DIGITS:
        return None, f"Invalid Content-Length header: exceeds {_MAX_CONTENT_LENGTH_DIGITS} digits."
    value = int(raw_cl)
    if value <= 0 or value > _MAX_MESSAGE_BYTES:
        return value, f"Content-Length {value} out of allowed bounds (1..{_MAX_MESSAGE_BYTES})."
    return value, None


def _read_stdio_message(stream: Any) -> tuple[str, str | None]:
    """Read one NDJSON or `Content-Length:`-framed message from a binary (preferred) or text stream.

    Returns `("eof", None)`, `("msg", text)`, or `("error", reason)`.
    """
    while True:
        raw_line, overflow = _readline_bounded(stream, _MAX_MESSAGE_BYTES)
        if raw_line == "" or raw_line == b"":
            return ("eof", None)
        if overflow:
            return ("error", f"Message line exceeds {_MAX_MESSAGE_BYTES} byte limit.")

        is_bytes = isinstance(raw_line, (bytes, bytearray))
        if is_bytes:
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

        # Only enter LSP-style header framing on Content-Length / Content-Type lines.
        if not stripped.startswith(("{", "[")) and _HEADER_START_RE.match(stripped):
            headers: dict[str, str] = {}
            header_count = 0
            header_bytes = 0
            dup_cl = False
            has_te = False
            cur_line = stripped
            cur_len = len(raw_line) if is_bytes else len(line.encode("utf-8"))
            if cur_len > _MAX_HEADER_LINE_BYTES:
                _drain_headers_to_blank(stream)
                return ("error", f"Header line exceeds {_MAX_HEADER_LINE_BYTES} byte limit.")

            while cur_line:
                header_count += 1
                header_bytes += cur_len
                if header_count > _MAX_HEADER_COUNT:
                    _drain_headers_to_blank(stream)
                    return ("error", f"Header count exceeds {_MAX_HEADER_COUNT} limit.")
                if header_bytes > _MAX_HEADER_BYTES:
                    _drain_headers_to_blank(stream)
                    return ("error", f"Total header size exceeds {_MAX_HEADER_BYTES} byte limit.")
                if ":" in cur_line:
                    hk, hv = cur_line.split(":", 1)
                    hkey = hk.strip().lower()
                    hval = hv.strip()
                    if hkey == "content-length" and hkey in headers:
                        dup_cl = True
                    elif hkey == "transfer-encoding":
                        has_te = True
                    headers[hkey] = hval

                nxt, h_overflow = _readline_bounded(stream, _MAX_HEADER_LINE_BYTES)
                if nxt == "" or nxt == b"":
                    return ("eof", None)
                if h_overflow:
                    _drain_headers_to_blank(stream)
                    return ("error", f"Header line exceeds {_MAX_HEADER_LINE_BYTES} byte limit.")
                if isinstance(nxt, (bytes, bytearray)):
                    cur_len = len(nxt)
                    try:
                        cur_line = nxt.decode("utf-8").strip()
                    except UnicodeDecodeError as exc:
                        _drain_headers_to_blank(stream)
                        return ("error", f"Invalid UTF-8 header: {exc}")
                else:
                    nxt_s = str(nxt)
                    cur_len = len(nxt_s.encode("utf-8", errors="replace"))
                    cur_line = nxt_s.strip()

            if dup_cl:
                return ("error", "Duplicate Content-Length header.")
            if has_te:
                return ("error", "Transfer-Encoding header is not supported.")

            raw_cl = headers.get("content-length", "")
            content_length, cl_err = _parse_content_length_value(raw_cl)
            if cl_err is not None:
                # Drain bounded oversized framed bodies so subsequent messages stay aligned.
                if (
                    is_bytes
                    and content_length is not None
                    and _MAX_MESSAGE_BYTES < content_length <= _MAX_DRAIN_BYTES
                ):
                    if not _drain_exact_bytes(stream, content_length):
                        return ("eof", None)
                return ("error", cl_err)

            assert content_length is not None
            if is_bytes:
                body_b = _read_exact_bytes(stream, content_length)
                if body_b is None:
                    return ("eof", None)
                try:
                    return ("msg", body_b.decode("utf-8"))
                except UnicodeDecodeError as exc:
                    return ("error", f"Invalid UTF-8 framed body: {exc}")
            kind_t, val_t = _read_exact_utf8_bytes_from_text(stream, content_length)
            return (kind_t, val_t)

        return ("msg", stripped)


def _write_stdio_response(stream: Any, payload: Any, write_lock: threading.Lock | None = None) -> None:
    encoded_str = _json_dumps(payload) + "\n"
    def _do_write() -> None:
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

    if write_lock is not None:
        with write_lock:
            _do_write()
    else:
        _do_write()


def _find_own_child_pids() -> list[int]:
    """Return direct child PIDs strictly whose parent PID equals `os.getpid()`."""
    my_pid = os.getpid()
    children: list[int] = []
    if sys.platform.startswith("linux") and Path("/proc").is_dir():
        try:
            with os.scandir("/proc") as it:
                for entry in it:
                    name = entry.name
                    if not name.isdigit():
                        continue
                    cpid = int(name)
                    if cpid == my_pid or is_protected_pid(cpid):
                        continue
                    try:
                        stat_txt = Path(f"/proc/{name}/stat").read_text(encoding="utf-8", errors="replace")
                        rparen = stat_txt.rfind(")")
                        if rparen <= 0:
                            continue
                        fields = stat_txt[rparen + 2 :].split()
                        if len(fields) > 1 and int(fields[1]) == my_pid:
                            children.append(cpid)
                    except (OSError, ValueError, IndexError):
                        continue
        except OSError:
            pass
        return children

    if sys.platform == "darwin":
        try:
            proc = subprocess.run(
                ["ps", "-axo", "pid=,ppid="],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            for ln in (proc.stdout or "").splitlines():
                parts = ln.split()
                if len(parts) != 2:
                    continue
                try:
                    cpid, ppid = int(parts[0]), int(parts[1])
                except ValueError:
                    continue
                if ppid == my_pid and cpid != my_pid and not is_protected_pid(cpid):
                    children.append(cpid)
        except Exception:
            pass
        return children

    if sys.platform == "win32":
        try:
            from ctypes import wintypes

            TH32CS_SNAPPROCESS = 0x00000002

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
            invalid_handle = ctypes.c_void_p(-1).value
            if not snap or snap == invalid_handle:
                return children
            try:
                pe = _PROCESSENTRY32W()
                pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
                ok = k32.Process32FirstW(snap, ctypes.byref(pe))
                while ok:
                    cpid = int(pe.th32ProcessID)
                    ppid = int(pe.th32ParentProcessID)
                    if ppid == my_pid and cpid != my_pid and not is_protected_pid(cpid):
                        children.append(cpid)
                    ok = k32.Process32NextW(snap, ctypes.byref(pe))
            finally:
                k32.CloseHandle(snap)
        except Exception:
            pass
    return children


def _terminate_own_children() -> None:
    """Terminate verified direct child process trees of this MCP server process (outside signal handlers)."""
    for cpid in _find_own_child_pids():
        try:
            start_id = process_start_id(cpid)
            terminate_process_tree(cpid, expected_start_id=start_id)
        except Exception:
            continue


def _should_dispatch_async(parsed: Any) -> bool:
    def _is_slow_dict(item: Any) -> bool:
        if not isinstance(item, dict) or item.get("method") != "tools/call":
            return False
        params = item.get("params")
        tname = params.get("name") if isinstance(params, dict) else ""
        return isinstance(tname, str) and tname in _SLOW_STDIO_TOOLS

    if isinstance(parsed, dict):
        return _is_slow_dict(parsed)
    if isinstance(parsed, list) and 0 < len(parsed) <= _MAX_BATCH_SIZE:
        return any(_is_slow_dict(item) for item in parsed)
    return False


def run_mcp_stdio(
    cfg: FleetConfig,
    *,
    stdin: Any = None,
    stdout: Any = None,
    role: str = "all",
) -> int:
    """Run the MCP JSON-RPC 2.0 server over stdio (binary Content-Length and NDJSON framing)."""
    dispatcher = FleetMcpDispatcher(cfg, capture_stdio=True, role=role)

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

    stop_event = threading.Event()
    stop_sig: list[int] = []
    prev_handlers: dict[int, Any] = {}
    is_main = threading.current_thread() is threading.main_thread()

    if is_main:
        # Flag-only signal handler; child teardown runs strictly on the main loop.
        def _on_stop_signal(signum: int, _frame: Any) -> None:
            if not stop_sig:
                stop_sig.append(signum)
            stop_event.set()

        for sig_name in ("SIGTERM", "SIGINT"):
            sig_obj = getattr(signal, sig_name, None)
            if sig_obj is None:
                continue
            try:
                prev_handlers[sig_obj] = signal.signal(sig_obj, _on_stop_signal)
            except (OSError, ValueError):
                pass

    msg_q: queue.Queue[tuple[str, str | None]] = queue.Queue(maxsize=64)
    write_lock = threading.Lock()
    worker_sem = threading.BoundedSemaphore(_MAX_STDIO_WORKERS)
    workers_lock = threading.Lock()
    active_threads: set[threading.Thread] = set()
    pipe_broken = threading.Event()

    def _safe_write(payload: Any) -> None:
        try:
            _write_stdio_response(out_stream, payload, write_lock=write_lock)
        except BrokenPipeError:
            pipe_broken.set()
            stop_event.set()

    def _reader() -> None:
        try:
            while not stop_event.is_set():
                item = _read_stdio_message(in_stream)
                while not stop_event.is_set():
                    try:
                        msg_q.put(item, timeout=0.1)
                        break
                    except queue.Full:
                        continue
                if item[0] == "eof":
                    return
        except Exception as exc:
            try:
                msg_q.put(("error", _redact_text_mcp(str(exc), max_bytes=512)), timeout=0.1)
            except queue.Full:
                pass
            try:
                msg_q.put(("eof", None), timeout=0.1)
            except queue.Full:
                pass

    reader_thread = threading.Thread(target=_reader, name="lts-mcp-stdio-reader", daemon=True)
    reader_thread.start()

    def _run_async(parsed_obj: Any) -> None:
        req_ids: list[Any] = []
        if isinstance(parsed_obj, dict) and "id" in parsed_obj and _is_valid_rpc_id(parsed_obj.get("id")):
            req_ids.append(parsed_obj["id"])
            dispatcher.register_in_flight(parsed_obj["id"])
        elif isinstance(parsed_obj, list):
            for item in parsed_obj:
                if isinstance(item, dict) and "id" in item and _is_valid_rpc_id(item.get("id")):
                    req_ids.append(item["id"])
                    dispatcher.register_in_flight(item["id"])
        try:
            resp = dispatcher.handle_payload(parsed_obj)
            cancelled = False
            for rid in req_ids:
                if dispatcher.finish_in_flight(rid):
                    cancelled = True
            if resp is not None and not cancelled and not stop_event.is_set() and not pipe_broken.is_set():
                _safe_write(resp)
        except Exception as exc:
            for rid in req_ids:
                dispatcher.finish_in_flight(rid)
            if req_ids and not stop_event.is_set() and not pipe_broken.is_set():
                _safe_write(
                    _rpc_error(
                        req_ids[0],
                        ERR_INTERNAL,
                        _redact_text_mcp(f"Internal error: {exc}", max_bytes=_MAX_ERROR_BYTES),
                    )
                )
        finally:
            cur_t = threading.current_thread()
            with workers_lock:
                active_threads.discard(cur_t)
            worker_sem.release()

    exit_code = 0
    saw_eof = False
    try:
        while not stop_event.is_set():
            try:
                kind, data = msg_q.get(timeout=0.1)
            except queue.Empty:
                continue

            if kind == "eof":
                saw_eof = True
                break
            if kind == "error":
                _safe_write(_rpc_error(None, ERR_PARSE, f"Parse error: {data}"))
                continue
            assert data is not None
            try:
                _check_json_nesting_depth(data)
                parsed = json.loads(data, parse_constant=_reject_json_constant)
            except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                _safe_write(_rpc_error(None, ERR_PARSE, f"Parse error: {exc}"))
                continue

            if _should_dispatch_async(parsed):
                if not worker_sem.acquire(blocking=False):
                    rid = parsed.get("id") if isinstance(parsed, dict) and _is_valid_rpc_id(parsed.get("id")) else None
                    _safe_write(_rpc_error(rid, ERR_INTERNAL, "Server busy: too many concurrent stdio tool calls."))
                    continue
                t = threading.Thread(
                    target=_run_async,
                    args=(parsed,),
                    name="lts-mcp-stdio-worker",
                    daemon=True,
                )
                with workers_lock:
                    active_threads.add(t)
                t.start()
                continue

            resp = dispatcher.handle_payload(parsed)
            if resp is not None:
                _safe_write(resp)

        if stop_event.is_set():
            dispatcher.cancel_all_in_flight()
            _terminate_own_children()
            with workers_lock:
                pending = list(active_threads)
            for t in pending:
                t.join(timeout=1.0)
            if pipe_broken.is_set():
                exit_code = 0
            elif stop_sig:
                sig_num = stop_sig[0]
                sig_int = getattr(signal, "SIGINT", None)
                exit_code = 130 if sig_num == sig_int else 143
            else:
                exit_code = 0
        elif saw_eof:
            with workers_lock:
                pending = list(active_threads)
            for t in pending:
                while t.is_alive() and not stop_event.is_set():
                    t.join(timeout=0.1)
            if stop_event.is_set():
                dispatcher.cancel_all_in_flight()
                _terminate_own_children()
                exit_code = 143
            else:
                exit_code = 0
    except (KeyboardInterrupt, BrokenPipeError):
        dispatcher.cancel_all_in_flight()
        _terminate_own_children()
        exit_code = 0
    finally:
        dispatcher.close()
        if is_main:
            for sig_obj, prev in prev_handlers.items():
                try:
                    signal.signal(sig_obj, prev)
                except (OSError, ValueError):
                    pass
    return exit_code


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
        role: str = "all",
        verbose: bool = False,
    ):
        raw_host, raw_port = server_address
        clean_host = _normalize_loopback_host(str(raw_host) if raw_host is not None else "127.0.0.1")
        port_int = int(raw_port)
        if port_int < 0 or port_int > 65535:
            raise ValueError(f"Invalid port {port_int}: must be 0..65535.")

        if token is None:
            provided_token = ""
        elif isinstance(token, str):
            provided_token = token.strip()
        else:
            raise ValueError("MCP HTTP token must be a string.")

        self._requested_host = clean_host
        self.address_family = socket.AF_INET6 if ":" in clean_host else socket.AF_INET
        self.cfg = cfg
        self.dispatcher = FleetMcpDispatcher(cfg, capture_stdio=False, role=role)
        self.role = self.dispatcher.role
        if provided_token:
            self.auth_token = provided_token
            self.token_was_generated = False
        else:
            self.auth_token = secrets.token_urlsafe(32)
            self.token_was_generated = True
        self.verbose = verbose
        self._conn_sem = threading.BoundedSemaphore(_MAX_HTTP_CONNECTIONS)
        super().__init__((clean_host, port_int), _FleetMcpHttpHandler)

    def server_close(self) -> None:
        try:
            disp = getattr(self, "dispatcher", None)
            if disp is not None:
                disp.close()
        finally:
            super().server_close()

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


_MAX_JSON_DEPTH = 128
_MAX_EARLY_DRAIN_BYTES = 65536


def _check_json_nesting_depth(text: str, max_depth: int = _MAX_JSON_DEPTH) -> None:
    """Reject deeply nested JSON payloads iteratively before calling json.loads()."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds limit ({max_depth})")
        elif ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1


class _FleetMcpHttpHandler(BaseHTTPRequestHandler):
    server: FleetMcpHttpServer  # type: ignore[assignment]
    protocol_version = "HTTP/1.1"
    timeout = _HTTP_HANDLER_TIMEOUT_SEC

    def log_message(self, format: str, *args: Any) -> None:
        if getattr(self.server, "verbose", False):
            super().log_message(format, *args)

    def _drain_small_body_if_safe(self) -> None:
        headers_obj = getattr(self, "headers", None)
        if headers_obj is None:
            return
        if headers_obj.get_all("Transfer-Encoding"):
            return
        cl_vals = headers_obj.get_all("Content-Length") or []
        if len(cl_vals) != 1:
            return
        raw_len = (cl_vals[0] or "").strip()
        if not raw_len or not raw_len.isascii() or not raw_len.isdigit():
            return
        if len(raw_len) > _MAX_CONTENT_LENGTH_DIGITS:
            return
        length = int(raw_len)
        if 0 < length <= _MAX_EARLY_DRAIN_BYTES:
            try:
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(remaining, 16384))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            except OSError:
                pass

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
        hosts = headers_obj.get_all("Host") or []
        if len(hosts) != 1:
            return False
        host = (hosts[0] or "").strip().lower()
        return host in self.server.allowed_hosts()

    def _check_origin(self) -> bool:
        headers_obj = getattr(self, "headers", None)
        if headers_obj is None:
            return False
        origins = headers_obj.get_all("Origin") or []
        if len(origins) > 1:
            return False
        if not origins:
            return True
        origin = (origins[0] or "").strip().lower()
        if not origin:
            return False
        return origin in self.server.allowed_origins()

    def _check_auth(self) -> bool:
        expected = getattr(self.server, "auth_token", "")
        if not isinstance(expected, str) or not expected:
            return False
        headers_obj = getattr(self, "headers", None)
        if headers_obj is None:
            return False
        tok_vals = headers_obj.get_all("X-LTS-Token") or []
        if len(tok_vals) == 1:
            hdr_tok = (tok_vals[0] or "").strip()
            if hdr_tok and secrets.compare_digest(hdr_tok, expected):
                return True
        auth_vals = headers_obj.get_all("Authorization") or []
        if len(auth_vals) == 1:
            auth = (auth_vals[0] or "").strip()
            if auth.lower().startswith("bearer "):
                bearer = auth[7:].strip()
                if bearer and secrets.compare_digest(bearer, expected):
                    return True
        return False

    def _check_content_type(self) -> bool:
        headers_obj = getattr(self, "headers", None)
        if headers_obj is None:
            return False
        ct_vals = headers_obj.get_all("Content-Type") or []
        if len(ct_vals) != 1:
            return False
        raw_ct = (ct_vals[0] or "").strip()
        if not raw_ct:
            return False
        parts = raw_ct.split(";")
        media_type = parts[0].strip().lower()
        if media_type != "application/json":
            return False
        for param in parts[1:]:
            param = param.strip()
            if not param:
                continue
            if "=" not in param:
                return False
            k, v = param.split("=", 1)
            if k.strip().lower() == "charset":
                cs = v.strip().strip('"').strip("'").lower()
                if cs not in ("utf-8", "utf8"):
                    return False
        return True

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
        if len(raw_len) > _MAX_CONTENT_LENGTH_DIGITS:
            raise _HttpFramingError(
                HTTPStatus.BAD_REQUEST,
                f"Invalid Content-Length header: exceeds {_MAX_CONTENT_LENGTH_DIGITS} digits.",
            )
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
            text = raw.decode("utf-8")
            _check_json_nesting_depth(text)
            return json.loads(text, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError, UnicodeDecodeError, RecursionError) as exc:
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
            self._drain_small_body_if_safe()
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid Host header."}, close_connection=True)
            return
        if not self._check_origin():
            self._drain_small_body_if_safe()
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Cross-origin POST rejected."},
                close_connection=True,
            )
            return

        path = urlparse(self.path).path
        if path == "/health":
            self._drain_small_body_if_safe()
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"ok": False, "error": "Use GET for /health."},
                extra_headers={"Allow": "GET, HEAD"},
                close_connection=True,
            )
            return
        if path != "/mcp":
            self._drain_small_body_if_safe()
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."}, close_connection=True)
            return

        if not self._check_auth():
            self._drain_small_body_if_safe()
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {
                    "ok": False,
                    "error": (
                        "Unauthorized: missing or invalid authentication token "
                        "(supply X-LTS-Token or Authorization: Bearer)."
                    ),
                },
                extra_headers={"WWW-Authenticate": 'Bearer realm="lefttosolve-fleet"'},
                close_connection=True,
            )
            return

        if not self._check_content_type():
            self._drain_small_body_if_safe()
            self._send_json(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                {
                    "ok": False,
                    "error": "Unsupported Media Type: Content-Type must be application/json.",
                },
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
    role: str = "all",
) -> int:
    """Serve the MCP JSON-RPC 2.0 endpoint over loopback HTTP (`POST /mcp`, `GET /health`)."""
    server = FleetMcpHttpServer((host, port), cfg, token=token, role=role)
    if server.token_was_generated:
        print(
            f"LeftToSolve Fleet MCP HTTP listening on {server.base_url}/mcp (role={server.role})",
            flush=True,
        )
        print(
            f"Generated ephemeral auth token (X-LTS-Token / Authorization: Bearer): {server.auth_token}",
            flush=True,
        )
    prev_sigterm: Any = None
    installed_sigterm = False
    stop_flag = threading.Event()
    done_flag = threading.Event()
    stop_thread: threading.Thread | None = None

    if hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread():
        def _shutdown_watcher() -> None:
            stop_flag.wait()
            if not done_flag.is_set():
                server.shutdown()

        def _on_sigterm(_signum: int, _frame: Any) -> None:
            stop_flag.set()

        stop_thread = threading.Thread(
            target=_shutdown_watcher,
            name="lts-mcp-http-stop",
            daemon=True,
        )
        stop_thread.start()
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
        done_flag.set()
        stop_flag.set()
        if stop_thread is not None:
            stop_thread.join(timeout=1.0)
        server.server_close()
        if installed_sigterm and hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (OSError, ValueError):
                pass
    return 0
