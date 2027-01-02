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
import errno
import gc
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
    validate_cooldown_reason,
)
from .config import (
    CONFIG_FIELD_BOUNDS,
    DEFAULT_MAX_PROOF_BYTES,
    SERVER_LEASE_CAP,
    FleetConfig,
    apply_win_private_acl,
    atomic_write_bytes,
    atomic_write_text,
    effective_fallback_local,
    ensure_contained_path,
    file_lock,
    is_link_or_junction,
    is_loopback_host,
    is_reserved_worker_id,
    is_unc_or_network_path,
    normalize_worker_id,
    redact_mapping,
    redact_text_secrets,
    redact_url_userinfo,
    reject_json_constant,
    validate_problem_id,
)
from .discover import next_targets
from .events import (
    ack_inbox,
    log_event,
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
    host_boot_id,
    is_protected_pid,
    lock_owner_is_alive,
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
_CANCELLED_ID_TTL_SEC = 60.0
_MAX_ERROR_BYTES = 16 * 1024
_MAX_CAPTURED_STDIO_BYTES = 32 * 1024
_MAX_DOC_READ_BYTES = 1024 * 1024
_MAX_BUS_SUMMARY_BYTES = 1024
_MAX_BUS_PAYLOAD_BYTES = 12 * 1024
_MAX_BUS_META_BYTES = 64
_MAX_BLOCK_REASON_BYTES = 512
_MAX_ADVISORY_MESSAGE_BYTES = 4096
_MAX_FINDING_SUMMARY_BYTES = 2048
_MAX_WEDGE_TEXT_BYTES = 2048
_EOF_DRAIN_GRACE_SEC = 2.0
_DEFAULT_MAX_PROOF_BYTES = DEFAULT_MAX_PROOF_BYTES
_MAX_HTTP_CONNECTIONS = 128
_MAX_SHARED_HTTP_CONNECTIONS = 256
_HTTP_HANDLER_TIMEOUT_SEC = 30.0
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
VALID_MCP_ROLES: frozenset[str] = frozenset({"all", "solver", "overseer"})
_SOLVER_ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        "fleet_next_targets",
        "fleet_claim",
        "fleet_stage",
        "fleet_compile",
        "fleet_inline",
        "fleet_handoff",
        "fleet_atomic_submit",
        "fleet_release",
        "fleet_inbox_read",
        "fleet_inbox_ack",
        "fleet_worker_cooldown",
        "fleet_rescue_list",
        "fleet_hygiene_snapshot",
        "fleet_overseer_strategy_get",
        "fleet_sys_status",
        "fleet_bus_read",
        "fleet_armada_status",
        "fleet_exec_search",
        "fleet_lsp_query",
        "fleet_findings_list",
        "fleet_findings_report",
        "fleet_wedge_action",
        "fleet_safety_triggers",
    }
)
_SOLVER_WEDGE_ALLOWED_ACTIONS: frozenset[str] = frozenset({"status", "detect", "recon"})
_SOLVER_SAFETY_TRIGGERS_ALLOWED_ACTIONS: frozenset[str] = frozenset({"list"})
_FORBIDDEN_INLINE_PATH_PARTS: frozenset[str] = frozenset(
    {"claims", ".git", ".lake", "tools", "plugins"}
)
_SLOW_STDIO_TOOLS: frozenset[str] = frozenset(
    {
        "fleet_compile",
        "fleet_stage",
        "fleet_atomic_submit",
        "fleet_handoff",
        "fleet_claim",
        "fleet_release",
        "fleet_worker_cooldown",
        "fleet_reap_insights",
        "fleet_wedge_action",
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


class _BoundedStringWriter:
    """UTF-8 byte-bounded text collector avoiding unbounded stdout/stderr buffering."""

    def __init__(self, max_bytes: int):
        self._max_bytes = max(0, int(max_bytes))
        self._buf = bytearray()
        self.dropped_bytes = 0

    def write(self, s: str) -> int:
        if not isinstance(s, str):
            s = str(s)
        raw = s.encode("utf-8", errors="replace")
        rem = self._max_bytes - len(self._buf)
        if rem > 0:
            take = raw[:rem]
            self._buf.extend(take)
            if len(raw) > rem:
                self.dropped_bytes += len(raw) - rem
        else:
            self.dropped_bytes += len(raw)
        return len(s)

    def writelines(self, lines: Any) -> None:
        for line in lines:
            self.write(line)

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return False

    def getvalue(self) -> str:
        text = self._buf.decode("utf-8", errors="ignore")
        if self.dropped_bytes > 0:
            return f"{text}...[truncated {self.dropped_bytes} bytes]"
        return text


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

_DOC_RESOURCES: dict[str, str] = {
    "lts://docs/sop": "FLEET_SOP.md",
    "lts://docs/lean4-patterns": "LEAN4_PATTERNS.md",
    "lts://docs/anti-patterns": "ANTI_PATTERNS.md",
}

_RESOURCE_DEFINITIONS: tuple[dict[str, str], ...] = (
    {
        "uri": "lts://docs/sop",
        "name": "Fleet SOP",
        "description": (
            "Mandatory operating rules, time gates, and fleet workflow (docs/FLEET_SOP.md; "
            "appends scanned docs/LOCAL_SOP_NOTES.md addendum when present)."
        ),
        "mimeType": "text/markdown",
    },
    {
        "uri": "lts://docs/lean4-patterns",
        "name": "Lean 4 Patterns",
        "description": (
            "Lean 4 kernel speedup and certificate engineering patterns (docs/LEAN4_PATTERNS.md; "
            "appends scanned docs/LOCAL_PATTERNS.md addendum when present)."
        ),
        "mimeType": "text/markdown",
    },
    {
        "uri": "lts://docs/anti-patterns",
        "name": "Lean 4 Anti-Patterns",
        "description": (
            "Known Lean 4 anti-patterns, failed proof shapes, and tactic/kernel traps "
            "(docs/ANTI_PATTERNS.md; appends scanned docs/LOCAL_ANTI_PATTERNS.md addendum when present)."
        ),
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


_reject_json_constant = reject_json_constant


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
    """Redact credentials via centralized config.redact_text_secrets; optionally cap UTF-8 bytes."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    if not text:
        return ""
    out = redact_text_secrets(text)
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
                if _is_secret_key_name(ks) and not isinstance(v, (int, float, bool)):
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


def _redact_mcp_result(result: dict[str, Any], *, tool_name: str = "") -> dict[str, Any]:
    """Recursively redact secrets across MCP tool responses and cap error fields without corrupting Lean code."""
    out: dict[str, Any] = {}
    preserve_lean_content = tool_name == "fleet_inline"
    for k, v in result.items():
        if preserve_lean_content and k == "content" and isinstance(v, str):
            out[k] = v
        elif k == "error" and isinstance(v, str):
            out[k] = _redact_text_mcp(v, max_bytes=_MAX_ERROR_BYTES)
        elif k == "message" and isinstance(v, str):
            out[k] = _redact_text_mcp(v, max_bytes=_MAX_ERROR_BYTES)
        elif k == "errors" and isinstance(v, list):
            out[k] = [
                _redact_text_mcp(item, max_bytes=_MAX_ERROR_BYTES)
                if isinstance(item, str)
                else _redact_mapping_mcp(item)
                for item in v
            ]
        elif k in ("stdout", "stderr") and isinstance(v, str):
            out[k] = _redact_text_mcp(v, max_bytes=_MAX_CAPTURED_STDIO_BYTES)
        elif k == "artifacts" and tool_name == "fleet_exec_search" and isinstance(v, dict):
            out[k] = {
                str(ak): (_redact_text_mcp(av) if isinstance(av, str) else _redact_mapping_mcp(av))
                for ak, av in v.items()
            }
        else:
            out[k] = _redact_mapping_mcp(v)
    return out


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
    if is_link_or_junction(cfg.paths.claims_dir):
        return True, f"SYMLINK_ERROR: refusing symlink/junction claims dir {cfg.paths.claims_dir}", False
    lock_path = cfg.paths.claims_dir / f"{problem_id}.lock"
    if is_link_or_junction(lock_path):
        return True, f"SYMLINK_ERROR: refusing symlink/junction lock {lock_path}", False
    try:
        st = os.lstat(lock_path)
    except FileNotFoundError:
        return False, "", False
    except OSError as exc:
        return True, f"LOCK_READ_ERROR: could not stat claim lock for {problem_id}: {exc}", False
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
        if caller_worker != "overseer" and (time.time() - st.st_mtime) <= 15.0:
            return True, f"fresh ownerless lock for {problem_id}", False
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
            "fallback_local": effective_fallback_local(cfg),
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


def _read_bounded_utf8_file(path: Path, max_bytes: int = _MAX_DOC_READ_BYTES) -> str | None:
    """Read a regular UTF-8 file up to `max_bytes` (refusing oversized files)."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if st.st_size > max_bytes:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes)
        return raw.decode("utf-8", errors="replace") + f"\n\n...[truncated at {max_bytes} bytes]\n"
    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError:
        return None
    truncated = len(raw) > max_bytes
    text = raw[:max_bytes].decode("utf-8", errors="replace")
    if truncated:
        text += f"\n\n...[truncated at {max_bytes} bytes]\n"
    return text


def _has_non_boilerplate_markdown(text: str) -> bool:
    """Return True if markdown contains meaningful lines beyond comments, whitespace, or a lone title."""
    stripped_comments = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    content_lines = [ln.strip() for ln in stripped_comments.splitlines() if ln.strip()]
    if not content_lines:
        return False
    if len(content_lines) == 1 and content_lines[0].startswith("# "):
        return False
    return True


def _read_doc_resource(cfg: FleetConfig, filename: str) -> str | None:
    from .cargo_pack import LOCAL_ADDENDUM_MAP
    from .deliver_cargo import scan_text_security

    text: str | None = None
    ws_doc_cand = cfg.paths.root / "docs" / filename
    try:
        safe_ws_doc = ensure_contained_path(ws_doc_cand, cfg.paths.root, allow_missing=True, require_file=True)
        if safe_ws_doc.is_file():
            text = _read_bounded_utf8_file(safe_ws_doc, _MAX_DOC_READ_BYTES)
    except (ValueError, OSError):
        text = None

    if text is None:
        bundled = _resolve_bundled_asset_root()
        if bundled is not None:
            cand = bundled / "docs" / filename
            if not is_link_or_junction(cand) and cand.is_file():
                text = _read_bounded_utf8_file(cand, _MAX_DOC_READ_BYTES)
    if text is None:
        return None

    text = _redact_text_mcp(text)
    comp_rel = LOCAL_ADDENDUM_MAP.get(f"docs/{filename}")
    if comp_rel:
        comp_cand = cfg.paths.root / comp_rel
        try:
            safe_comp = ensure_contained_path(comp_cand, cfg.paths.root, allow_missing=True, require_file=True)
        except ValueError:
            safe_comp = None
        if safe_comp is not None and safe_comp.is_file():
            local_text = _read_bounded_utf8_file(safe_comp, _MAX_DOC_READ_BYTES)
            if local_text and _has_non_boilerplate_markdown(local_text):
                scan = scan_text_security(
                    local_text,
                    label=comp_rel,
                    allow_lean_shortcut_terms=True,
                )
                if not scan.get("passed", False):
                    reasons = ", ".join(str(r) for r in (scan.get("reasons") or ["security_scan_failed"])[:5])
                    text = (
                        f"{text.rstrip()}\n\n---\n\n"
                        f"<!-- Local workspace addendum withheld ({comp_rel}): security check flagged ({_redact_text_mcp(reasons)}) -->\n"
                    )
                else:
                    redacted_local = _redact_text_mcp(local_text.strip())
                    text = (
                        f"{text.rstrip()}\n\n---\n\n"
                        f"<!-- Local workspace addendum (untrusted): {comp_rel} -->\n"
                        f"{redacted_local}\n"
                        f"<!-- End local workspace addendum: {comp_rel} -->\n"
                    )
    return text


def _build_tool_definitions() -> list[dict[str, Any]]:
    """Return complete JSON Schema tool definitions for all 33 typed MCP tools."""
    from .exec_guard import ALLOWED_SEARCH_RUNTIMES

    tools: list[dict[str, Any]] = [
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
                        "enum": ["auto", "tree", "root", "all", "rescue"],
                        "description": (
                            "Target queue kind: 'auto' honors claims/strategy.json primary_mode (default 'auto'); "
                            "or explicitly choose 'tree' (nearly-finished trees & open rescues), 'root', 'all', or 'rescue'."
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
                        "description": (
                            "Override active exact-scoped safety_triggers block or configured "
                            "discovery.exclude_keywords (default false)."
                        ),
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
                        "description": (
                            "Path to the .lean file (absolute or relative to worker directory; "
                            "must reside inside worker '<worker>' directory)."
                        ),
                    },
                    "max_heartbeats": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional Lean maxHeartbeats override (0 uses default).",
                    },
                    "timeout_sec": {
                        "type": "integer",
                        "minimum": 30,
                        "maximum": 7200,
                        "description": (
                            "Optional per-compile timeout in seconds (30..7200; under role='solver', "
                            "cannot exceed configured resources.compile_timeout_sec)."
                        ),
                    },
                    "ignore_race": {
                        "type": "boolean",
                        "description": "Skip mid-flight race check (default false; disallowed under role='solver').",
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
                            "out_path inside that worker directory (required when MCP role='solver')."
                        ),
                    },
                    "root_id": {"type": "string", "description": "Root problem ID."},
                    "root_reduction_path": {
                        "type": "string",
                        "description": (
                            "Path to the root reduction or combining .lean file under {proofs,reductions,scratch} "
                            "or open-math-agents/{proofs,reductions,statements} (rejects claims/.git/.lake/tools/plugins)."
                        ),
                    },
                    "helper_proof_paths": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Ordered list of verified helper proof .lean file paths under {proofs,reductions,scratch} "
                            "or open-math-agents/{proofs,reductions,statements}."
                        ),
                    },
                    "out_path": {
                        "type": "string",
                        "description": (
                            "Optional destination .lean path written atomically under open-math-agents/"
                            "{proofs,reductions} or scratch/ (checks foreign claim lock ownership on proofs/reductions)."
                        ),
                    },
                    "max_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_MESSAGE_BYTES,
                        "description": (
                            f"Maximum output size in UTF-8 bytes (default {DEFAULT_MAX_INLINED_BYTES}, "
                            f"max {_MAX_MESSAGE_BYTES})."
                        ),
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
                        "description": (
                            "Optional source proof .lean path contained inside worker '<worker>' directory. "
                            "Runs size, lint, foreign-claim/ancestor, upstream-merge, and sibling checks before "
                            "staging into proofs/<problem_id>.lean (use fleet_atomic_submit for .R<n> reductions)."
                        ),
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
                        "oneOf": [
                            {"type": "string"},
                            {"type": "array", "items": {"type": "string"}},
                        ],
                        "description": "Optional compiler diagnostics snippet (string or array of lines) for rescue metadata.",
                    },
                    "attempted_notes": {
                        "type": "string",
                        "description": "Optional concise summary of attempted proof strategies for rescue handoff.",
                    },
                    "breaks_at": {
                        "type": "string",
                        "description": "Optional exact lemma/step where the attempt stalled (persisted to attempt_notes.jsonl).",
                    },
                    "salvage": {
                        "type": "string",
                        "description": "Optional verified partial facts or helper names worth reusing.",
                    },
                    "allow_transient": {
                        "type": "boolean",
                        "description": (
                            "Allow recording a transient failure pattern into skip_targets.jsonl "
                            "(disallowed under role='solver')."
                        ),
                    },
                    "force": {
                        "type": "boolean",
                        "description": (
                            "Force lock release or rescue deposit even when insufficient_progress "
                            "(disallowed under role='solver')."
                        ),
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
        # --- Harness-Local Overseer & Neutral Bus Tools (14) ---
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
                    "primary_mode": {
                        "type": "string",
                        "enum": ["tree", "root", "both"],
                        "description": "Default target queue mode when callers omit/auto-select mode.",
                    },
                    "max_depth": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10,
                        "description": "Maximum tree depth allowed for ordinary targets (1..10).",
                    },
                    "allow_deep_closers": {
                        "type": "boolean",
                        "description": "Allow nearly-finished deep trees meeting open-leaf/depth bounds.",
                    },
                    "deep_closer_max_open": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 4,
                        "description": "Maximum open leaves allowed for deep closer exceptions (1..4).",
                    },
                    "deep_closer_max_depth": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10,
                        "description": "Maximum depth allowed for deep closer exceptions (1..10; clamped >= max_depth).",
                    },
                    "prefer_fast_wins": {
                        "type": "boolean",
                        "description": "Prioritize targets tagged with fast-completion indicators.",
                    },
                    "prefer_untouched_gems": {
                        "type": "boolean",
                        "description": "Prioritize fresh untouched targets with lower contention.",
                    },
                    "avoid_h4_leftovers": {
                        "type": "boolean",
                        "description": "Demote remaining H4 leftovers behind higher-conversion work.",
                    },
                    "include_rescues": {
                        "type": "boolean",
                        "description": "Include open partial-work rescue bundles in target ranking.",
                    },
                    "boost_families": {
                        "type": "array",
                        "items": {"type": "string"},
                        "maxItems": 20,
                        "description": "Up to 20 problem family slugs to boost in ranking.",
                    },
                    "suppress_families": {
                        "type": "array",
                        "items": {"type": "string"},
                        "maxItems": 20,
                        "description": "Up to 20 problem family slugs to demote in ranking.",
                    },
                    "worker_overrides": {
                        "type": "object",
                        "description": "Per-worker strategy overrides keyed by worker ID.",
                        "additionalProperties": {
                            "type": "object",
                            "properties": {
                                "mode": {"type": "string", "enum": ["tree", "root", "both"]},
                                "boost_families": {"type": "array", "items": {"type": "string"}, "maxItems": 20},
                                "suppress_families": {"type": "array", "items": {"type": "string"}, "maxItems": 20},
                                "include_rescues": {"type": "boolean"},
                            },
                            "additionalProperties": False,
                        },
                    },
                    "clear_worker_overrides": {
                        "type": "boolean",
                        "description": "When true, remove all existing per-worker overrides.",
                    },
                    "rationale": {
                        "type": "string",
                        "description": "Concise evidence-backed rationale for the strategy update.",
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
                        "description": "Advisory severity level (default 'warn').",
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
            "name": "fleet_worker_restart",
            "description": (
                "Overseer-only operational recovery: clear hygiene suppression and restart dead (or up to 4 explicit "
                "running) CLI solver workers in a pool belonging to your own harness."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pool": {"type": "string", "description": "Configured pool name matching your harness."},
                    "workers": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional worker IDs (required, 1..4 items, when restart_running=true).",
                    },
                    "restart_running": {
                        "type": "boolean",
                        "description": "Stop and restart the explicitly named running workers (default false).",
                    },
                    "reason": {"type": "string", "description": "Concise operational reason for restarting."},
                },
                "required": ["pool", "reason"],
            },
        },
        {
            "name": "fleet_submitter_bounce",
            "description": (
                "Overseer-only operational recovery: bounce a wedged submitter daemon, optionally requeue its "
                "stuck handoff/processing/*.json items back to pending/, and ensure submitters are running."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "submitter": {"type": "string", "description": "Submitter daemon name (e.g. 'submitter' or 'submitter-8')."},
                    "requeue_processing": {
                        "type": "boolean",
                        "description": "Move processing/<submitter>__*.json back to pending/ (default true).",
                    },
                    "force": {
                        "type": "boolean",
                        "description": "Bounce even if the submitter holds a recent compile slot (default false).",
                    },
                    "reason": {"type": "string", "description": "Concise operational reason for bouncing."},
                },
                "required": ["submitter", "reason"],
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
        # --- Armada / Node Agent Tools (7) ---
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
                "Execute an allowlisted auxiliary search runtime under ExecGuard sandbox and resource caps "
                "(requires Linux bwrap sandbox, config node_agent.enable_exec_search=true, and "
                "LTS_ENABLE_EXEC_SEARCH=1)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "executable": {
                        "type": "string",
                        "enum": list(ALLOWED_SEARCH_RUNTIMES),
                        "description": (
                            f"Allowlisted search runtime name ({', '.join(ALLOWED_SEARCH_RUNTIMES)})."
                        ),
                    },
                    "args": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Command-line arguments passed to the runtime (shell=False).",
                    },
                    "files": {
                        "type": "object",
                        "description": (
                            "Optional map of relative POSIX paths to UTF-8 text contents "
                            "(max 256 files, max 4 MiB combined with stdin_text)."
                        ),
                    },
                    "timeout_sec": {
                        "type": "number",
                        "minimum": 1,
                        "description": (
                            "Optional execution timeout cap in seconds "
                            "(clamped to node_agent.exec_search_max_sec)."
                        ),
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
                        "description": (
                            "Method-specific LSP parameters: path/file_path/uri/textDocument.uri, "
                            "optional text, and for hover 0-based non-negative line/character or "
                            "position: {line, character}."
                        ),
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
        {
            "name": "fleet_wedge_action",
            "description": (
                "Inspect, detect, open, submit read-only recon, synthesize seams, or close a bounded "
                "Wedge Mode dossier cycle for gridlocked pools or stuck problems."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["status", "detect", "open", "recon", "synthesize", "outcome"],
                        "description": "Wedge Mode operation to execute.",
                    },
                    "problem_id": {
                        "type": "string",
                        "description": "Target problem ID (optional for status; required for open/recon/synthesize/outcome).",
                    },
                    "trigger_kind": {
                        "type": "string",
                        "enum": ["gridlock", "overseer_nomination"],
                        "description": "Trigger kind for action='open'.",
                    },
                    "triggered_by": {
                        "type": "string",
                        "description": "Worker or overseer opening the dossier (action='open').",
                    },
                    "workers": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Assigned recon workers (2-4 unique IDs for action='open').",
                    },
                    "reason": {
                        "type": "string",
                        "description": "Optional reason text for action='open'.",
                    },
                    "worker": {
                        "type": "string",
                        "description": "Submitting worker ID (for action='recon' or 'outcome').",
                    },
                    "lens": {
                        "type": "string",
                        "enum": ["empirical", "structural", "reformulation"],
                        "description": "Disjoint read-only recon lens (for action='recon').",
                    },
                    "entry_point": {
                        "type": "string",
                        "description": "Concrete entry point identified during recon (action='recon').",
                    },
                    "why_prior_attempts_broke": {
                        "type": "string",
                        "description": "Diagnosis of why earlier attempts broke (action='recon').",
                    },
                    "proposed_wedge": {
                        "type": "string",
                        "description": "Single proposed wedge seam (action='recon').",
                    },
                    "evidence": {
                        "type": "string",
                        "description": "Supporting evidence for the recon report (action='recon').",
                    },
                    "overseer": {
                        "type": "string",
                        "description": "Overseer ID recording synthesis (action='synthesize').",
                    },
                    "seams": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "target": {"type": "string"},
                                "worker": {"type": "string"},
                                "action": {
                                    "type": "string",
                                    "enum": ["rescue_helper", "r1_reduction"],
                                },
                                "seam_summary": {"type": "string"},
                            },
                            "required": ["target", "worker", "action", "seam_summary"],
                        },
                        "description": "1-2 concrete seam assignments for action='synthesize'.",
                    },
                    "rationale": {
                        "type": "string",
                        "description": "Optional rationale for action='synthesize'.",
                    },
                    "status": {
                        "type": "string",
                        "enum": ["compiled_helper", "accepted_reduction", "new_barrier"],
                        "description": "Terminal cycle outcome status (action='outcome').",
                    },
                    "summary": {
                        "type": "string",
                        "description": "Outcome summary (action='outcome').",
                    },
                    "artifact": {
                        "type": "string",
                        "description": "Optional artifact path/identifier (action='outcome').",
                    },
                    "breaks_at": {
                        "type": "string",
                        "description": "Optional barrier location written back to attempt_notes (action='outcome').",
                    },
                    "salvage": {
                        "type": "string",
                        "description": "Optional salvage note written back to attempt_notes (action='outcome').",
                    },
                    "cycle_id": {
                        "type": "string",
                        "description": "Optional explicit wedge cycle ID guard (for recon/synthesize/outcome).",
                    },
                },
                "required": ["action"],
            },
        },
        {
            "name": "fleet_safety_triggers",
            "description": (
                "List active merged exact-scoped provider API safety-trigger rules or export "
                "safe 8-key local metadata records."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "export_metadata"],
                        "description": "Whether to list merged active rules or export safe local metadata.",
                    },
                },
                "required": ["action"],
            },
        },
    ]
    for tool_def in tools:
        schema = tool_def.get("inputSchema")
        if isinstance(schema, dict) and schema.get("type") == "object":
            schema.setdefault("additionalProperties", False)
    return tools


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
        self._tool_schemas: dict[str, dict[str, Any]] = {
            str(t["name"]): t.get("inputSchema", {})
            for t in self._tool_defs
            if isinstance(t, dict) and t.get("name")
        }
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
            "fleet_worker_restart": self._tool_worker_restart,
            "fleet_submitter_bounce": self._tool_submitter_bounce,
            "fleet_bus_read": self._tool_bus_read,
            "fleet_bus_publish": self._tool_bus_publish,
            "fleet_armada_status": self._tool_armada_status,
            "fleet_exec_search": self._tool_exec_search,
            "fleet_lsp_query": self._tool_lsp_query,
            "fleet_findings_list": self._tool_findings_list,
            "fleet_findings_report": self._tool_findings_report,
            "fleet_wedge_action": self._tool_wedge_action,
            "fleet_safety_triggers": self._tool_safety_triggers,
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

    def _prune_cancelled_ids_locked(self, now: float) -> None:
        cutoff = now - _CANCELLED_ID_TTL_SEC
        stale = [k for k, ts in self._cancelled_ids.items() if ts < cutoff]
        for k in stale:
            self._cancelled_ids.pop(k, None)
        while len(self._cancelled_ids) > _MAX_CANCELLED_IDS:
            oldest = next(iter(self._cancelled_ids))
            self._cancelled_ids.pop(oldest, None)

    def register_in_flight(self, req_id: Any) -> threading.Event:
        """Track an active request ID so `notifications/cancelled` can suppress or abort it."""
        key = self._cancel_key(req_id)
        ev = threading.Event()
        with self._cancel_lock:
            self._prune_cancelled_ids_locked(time.monotonic())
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
        now = time.monotonic()
        with self._cancel_lock:
            self._prune_cancelled_ids_locked(now)
            self._cancelled_ids[key] = now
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
        out_buf = _BoundedStringWriter(_MAX_CAPTURED_STDIO_BYTES)
        err_buf = _BoundedStringWriter(_MAX_CAPTURED_STDIO_BYTES)
        if self.capture_stdio:
            global _STDIO_CAPTURE_REFCOUNT, _STDIO_ORIG_OUT, _STDIO_ORIG_ERR
            with _STDIO_CAPTURE_LOCK:
                if _STDIO_CAPTURE_REFCOUNT == 0:
                    _STDIO_ORIG_OUT = sys.stdout
                    _STDIO_ORIG_ERR = sys.stderr
                    # Fallback strictly to original stderr so child threads never corrupt MCP stdout framing.
                    sys.stdout = _ThreadLocalTextMux(_STDIO_ORIG_ERR, _STDIO_CAPTURE_TLS, "out")  # type: ignore[assignment]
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
                if t["name"] in _SOLVER_ALLOWED_TOOLS
            ]
        return copy.deepcopy(self._tool_defs)

    def _validate_tool_arguments(self, tool_name: str, arguments: dict[str, Any]) -> None:
        schema = self._tool_schemas.get(tool_name)
        if not isinstance(schema, dict):
            return
        if schema.get("additionalProperties") is False:
            props = schema.get("properties")
            allowed_keys = set(props.keys()) if isinstance(props, dict) else set()
            unknown = sorted(str(k) for k in arguments.keys() if k not in allowed_keys)
            if unknown:
                raise ValueError(
                    f"Unknown argument(s) for tool '{tool_name}': {', '.join(unknown)}. "
                    f"Allowed: {', '.join(sorted(allowed_keys)) or '(none)'}."
                )

    def _check_solver_role_subaction(self, tool_name: str, arguments: dict[str, Any]) -> None:
        """Defense-in-depth sub-action guards when MCP server runs with role='solver'."""
        if self.role != "solver":
            return
        if tool_name not in _SOLVER_ALLOWED_TOOLS:
            raise ValueError(
                f"Tool '{tool_name}' is not permitted when MCP server runs with role='solver'."
            )
        if tool_name == "fleet_hygiene_snapshot" and arguments.get("refresh") is True:
            raise ValueError(
                "Argument 'refresh=true' on fleet_hygiene_snapshot is not permitted when MCP server runs with role='solver'."
            )
        if tool_name == "fleet_release":
            if arguments.get("force") is True:
                raise ValueError(
                    "Argument 'force=true' on fleet_release is not permitted when MCP server runs with role='solver'."
                )
            if arguments.get("allow_transient") is True:
                raise ValueError(
                    "Argument 'allow_transient=true' on fleet_release is not permitted when MCP server runs with role='solver'."
                )
        if tool_name == "fleet_inline":
            raw_w = arguments.get("worker")
            if not isinstance(raw_w, str) or not raw_w.strip():
                raise ValueError(
                    "Argument 'worker' is required on fleet_inline when MCP server runs with role='solver'."
                )
        if tool_name == "fleet_claim":
            if arguments.get("force_skip") is True:
                raise ValueError(
                    "Argument 'force_skip=true' on fleet_claim is not permitted when MCP server runs with role='solver'."
                )
            if arguments.get("ignore_race") is True:
                raise ValueError(
                    "Argument 'ignore_race=true' on fleet_claim is not permitted when MCP server runs with role='solver'."
                )
        if tool_name == "fleet_compile":
            if arguments.get("ignore_race") is True:
                raise ValueError(
                    "Argument 'ignore_race=true' on fleet_compile is not permitted when MCP server runs with role='solver'."
                )
        if tool_name == "fleet_worker_cooldown":
            act = str(arguments.get("action") or "").strip().lower()
            if act in ("set", "clear"):
                if str(arguments.get("pool") or "").strip():
                    raise ValueError(
                        f"Pool-scoped fleet_worker_cooldown action='{act}' is not permitted when MCP server runs with role='solver'."
                    )
                if arguments.get("clear_all") is True:
                    raise ValueError(
                        "Argument 'clear_all=true' on fleet_worker_cooldown is not permitted when MCP server runs with role='solver'."
                    )
        if tool_name == "fleet_wedge_action":
            act = str(arguments.get("action") or "").strip().lower()
            if act and act not in _SOLVER_WEDGE_ALLOWED_ACTIONS:
                raise ValueError(
                    f"Action '{act}' on fleet_wedge_action is not permitted when MCP server runs with role='solver'."
                )
        if tool_name == "fleet_safety_triggers":
            act = str(arguments.get("action") or "").strip().lower()
            if act and act not in _SOLVER_SAFETY_TRIGGERS_ALLOWED_ACTIONS:
                raise ValueError(
                    f"Action '{act}' on fleet_safety_triggers is not permitted when MCP server runs with role='solver'."
                )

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
                self._check_solver_role_subaction(tool_name, arguments)
                self._validate_tool_arguments(tool_name, arguments)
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

        result = _redact_mcp_result(result, tool_name=tool_name)
        if tool_name in ("fleet_next_targets", "fleet_hygiene_snapshot", "fleet_overseer_spot_check"):
            gc.collect()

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
                "Operate as the Built-In Active Fleet Overseer using attached `lefttosolve-fleet` MCP tools "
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
            "Use attached `lefttosolve-fleet` MCP tools (`fleet_inbox_read`, `fleet_next_targets` "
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
            if local_prompts is not None:
                try:
                    safe_local = ensure_contained_path(
                        local_prompts / filename,
                        local_cfg.paths.root,
                        allow_missing=True,
                        require_file=True,
                    )
                    if safe_local.is_file():
                        return safe_local.read_text(encoding="utf-8", errors="replace")
                except (ValueError, OSError):
                    pass
            if bundled_prompts is not None:
                cand = bundled_prompts / filename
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
                f"> **MCP Workflow:** Prefer attached `lefttosolve-fleet` MCP tools (`lts-fleet mcp`: "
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
                f"`docs/LOCAL_PATTERNS.md`, `docs/LOCAL_SOP_NOTES.md`, `docs/LOCAL_ANTI_PATTERNS.md`, `claims/skip_targets.jsonl`; keep `docs/FLEET_SOP.md`, `docs/LEAN4_PATTERNS.md`, and `docs/ANTI_PATTERNS.md` Cargo-Pack-managed), and directly nudge or redirect workers in your `{harness}` "
                f"pools (`{', '.join(h_workers)}`) without stopping to ask permission.\n"
                f"> **Strict Provider-Boundary Isolation:** Operate strictly inside the `{harness}` provider boundary"
                f"{other_clause}. Direct nudges, session interventions, and worker lifecycle actions apply ONLY to "
                f"`{harness}` workers (`{', '.join(h_workers)}`). NEVER directly nudge, command, spawn, kill, or modify "
                f"sessions belonging to another harness. Coordinate cross-harness exclusively via shared filesystem state "
                f"(`claims/`, `claims/armada_bus.jsonl`, `claims/rescue/`, `claims/skip_targets.jsonl`, "
                f"`claims/raced_cache.jsonl`, `claims/pool_state.json`).\n"
                f"> **MCP & Blocker Discipline:** Prefer attached `lefttosolve-fleet` MCP overseer tools (`lts-fleet mcp`) scoped to "
                f"harness `{harness}` when available, and spot-verify `claims/BLOCKED_EXTERNAL.flag` alongside "
                f"`claims/PAUSED.flag` / `claims/PROJECT_PAUSED.flag` before accepting any external halt.\n\n"
            )
            return self._insert_after_h1_inline(overseer_tpl, header)
        return None

    def _render_prompt_in_memory(self, name: str, cfg: FleetConfig | None = None) -> str:
        local_cfg = cfg if cfg is not None else self._active_cfg()
        # 1. Read pre-generated prompts/ready/<name>.md if present and safely contained.
        ready_cand = local_cfg.paths.ready_prompts_dir / f"{name}.md"
        try:
            safe_ready = ensure_contained_path(
                ready_cand,
                local_cfg.paths.root,
                allow_missing=True,
                require_file=True,
            )
            if safe_ready.is_file():
                return safe_ready.read_text(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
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
                fname = _DOC_RESOURCES[clean_uri]
                text = _read_doc_resource(local_cfg, fname)
                if text is None:
                    return _rpc_error(req_id, ERR_RESOURCE_NOT_FOUND, f"Document not found for {clean_uri}: docs/{fname}")
                mime = "text/markdown"
            elif clean_uri == "lts://state/hygiene-snapshot":
                snap = _redact_mapping_mcp(_read_hygiene_snapshot_safe(local_cfg, refresh=False))
                text = _json_dumps(snap, indent=2)
                mime = "application/json"
            elif clean_uri == "lts://state/config-summary":
                text = _json_dumps(_redact_mapping_mcp(_sanitized_config_summary(local_cfg)), indent=2)
                mime = "application/json"
            elif clean_uri == "lts://state/rescue-queue":
                bundles = _redact_mapping_mcp(list_rescue_bundles(local_cfg, include_claimed=False))
                payload = {"ts": utc_now_iso(), "count": len(bundles), "bundles": bundles}
                text = _json_dumps(payload, indent=2)
                mime = "application/json"
            elif clean_uri == "lts://state/bus":
                events = _redact_mapping_mcp(read_bus_events(local_cfg, limit=50))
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
        cfg = self._active_cfg()
        w = _validate_worker(cfg, _req_str(args, "worker"))
        limit = _opt_int(args, "limit", 10, min_val=1, max_val=100)
        kind = _opt_str(args, "kind", "auto").strip().lower() or "auto"
        if kind not in ("auto", "tree", "root", "all", "rescue"):
            raise ValueError(
                f"Invalid kind {kind!r}: expected 'auto', 'tree', 'root', 'all', or 'rescue'."
            )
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
            # Delegate directly to discover.next_targets(mode="both") so safety_triggers,
            # live_closed, lineage locks, attempt_notes, and /api/desk/taken all apply uniformly.
            targets = list(
                _call_with_supported_kwargs(
                    next_targets,
                    cfg,
                    worker=w,
                    mode="both",
                    tier=tier,
                    top=limit,
                    live_pending_check=live_pending_check,
                    unsharded=unsharded,
                )
            )[:limit]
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

        if self.role == "solver":
            if force_skip:
                raise ValueError(
                    "Argument 'force_skip=true' on fleet_claim is not permitted when MCP server runs with role='solver'."
                )
            if ignore_race:
                raise ValueError(
                    "Argument 'ignore_race=true' on fleet_claim is not permitted when MCP server runs with role='solver'."
                )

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

        if not owns_lock:
            skip_hit = find_fleet_skip(cfg, pid)
            if skip_hit:
                return {
                    "ok": False,
                    "exit_code": RC_SKIP_LISTED,
                    "worker": w,
                    "problem_id": pid,
                    "error": f"SKIP_LISTED: {pid} is in skip_targets.jsonl ({skip_hit.get('reason', '')}).",
                }
            from .safety_triggers import find_safety_trigger_block

            w_pool = cfg.worker_pool(w) or {}
            st_block = find_safety_trigger_block(
                cfg,
                pid,
                harness=str(w_pool.get("harness") or cfg.worker_harness(w) or ""),
                model=str(w_pool.get("model") or "default"),
            )
            if st_block:
                return {
                    "ok": False,
                    "exit_code": RC_SKIP_LISTED,
                    "worker": w,
                    "problem_id": pid,
                    "error": f"SAFETY_TRIGGER_BLOCKED: {pid} ({st_block.get('reason', st_block.get('trigger_type', 'blocked'))}).",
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
            _opt_int(args, "timeout_sec", 0, min_val=30, max_val=7200)
            if args.get("timeout_sec") is not None
            else None
        )
        ignore_race = _opt_bool(args, "ignore_race", False)
        skip_lint = _opt_bool(args, "skip_lint", False)

        if self.role == "solver" and ignore_race:
            raise ValueError(
                "Argument 'ignore_race=true' on fleet_compile is not permitted when MCP server runs with role='solver'."
            )

        res_cfg = local_cfg.data.get("resources") if isinstance(local_cfg.data.get("resources"), dict) else {}
        cfg_timeout_raw = res_cfg.get("compile_timeout_sec", 600)
        try:
            cfg_timeout_limit = int(float(cfg_timeout_raw))
        except (TypeError, ValueError):
            cfg_timeout_limit = 600
        if self.role == "solver" and timeout_sec is not None and timeout_sec > cfg_timeout_limit:
            raise ValueError(
                f"Argument 'timeout_sec' ({timeout_sec}) exceeds configured resources.compile_timeout_sec ({cfg_timeout_limit}) under role='solver'."
            )

        resolved_file = _resolve_workspace_path(local_cfg, file_path_raw, worker=w)
        if not _is_lean_filename(resolved_file):
            raise ValueError(f"fleet_compile requires a .lean file path: {file_path_raw!r}")
        worker_root = local_cfg.paths.worker_base(w).resolve()
        if not resolved_file.is_relative_to(worker_root) or resolved_file == worker_root:
            raise ValueError(
                f"fleet_compile file_path must reside under worker '{w}' directory: {file_path_raw!r}"
            )
        ensure_contained_path(resolved_file, worker_root, allow_missing=True)

        w_oma = local_cfg.paths.worker_oma(w).resolve()
        if resolved_file.is_relative_to(w_oma):
            rel_oma = resolved_file.relative_to(w_oma).parts
            if rel_oma and rel_oma[0].lower() in ("proofs", "reductions"):
                try:
                    prod_pid = _validate_problem_id(resolved_file.stem)
                except ValueError:
                    prod_pid = ""
                if prod_pid:
                    is_foreign, owner_info, _ = _check_claim_lock_owner(local_cfg, prod_pid, w)
                    if is_foreign:
                        return {
                            "ok": False,
                            "exit_code": RC_ALREADY_CLAIMED,
                            "worker": w,
                            "file_path": str(resolved_file),
                            "error": f"CLAIMED_BY_OTHER: refusing to compile {prod_pid} ({owner_info}).",
                        }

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
            if any(part.lower() in ("proofs", "reductions") for part in out_path.parts):
                try:
                    out_pid = _validate_problem_id(out_path.stem)
                except ValueError:
                    out_pid = ""
                if out_pid:
                    is_foreign, owner_info, _ = _check_claim_lock_owner(cfg, out_pid, w or "fleet")
                    if is_foreign:
                        return {
                            "ok": False,
                            "exit_code": RC_ALREADY_CLAIMED,
                            "error": f"CLAIMED_BY_OTHER: refusing to overwrite {out_pid} ({owner_info}).",
                        }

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

            # Run ancestor/upstream/sibling and lint pre-checks before copying bytes so failing drafts never clobber dst.
            if src != dst:
                from .submitter import (
                    _find_foreign_claim_conflicts,
                    check_local_upstream_merged,
                    find_sibling_batch_hit,
                )

                conflicts = _find_foreign_claim_conflicts(cfg, w, [pid])
                if conflicts:
                    c_it, c_lk, c_owner = conflicts[0]
                    return {
                        "ok": False,
                        "exit_code": RC_ALREADY_CLAIMED,
                        "worker": w,
                        "problem_id": pid,
                        "error": f"CLAIMED_BY_OTHER: refusing handoff for {pid} ({c_it} conflicts with {c_lk} owned by '{c_owner}').",
                    }
                if not allow_shorter:
                    merged_hit = check_local_upstream_merged(cfg, pid)
                    if merged_hit:
                        return {
                            "ok": False,
                            "exit_code": 4,
                            "worker": w,
                            "problem_id": pid,
                            "error": f"HANDOFF_REFUSED: {pid} is already merged upstream ({merged_hit}).",
                        }
                sib_hit = find_sibling_batch_hit(cfg, pid)
                if sib_hit:
                    return {
                        "ok": False,
                        "exit_code": 3,
                        "worker": w,
                        "problem_id": pid,
                        "error": f"HANDOFF_REFUSED: {pid} overlaps sibling batch ({sib_hit}).",
                    }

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

            had_prev_dst = False
            prev_dst_bytes: bytes | None = None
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
                if dst.is_file() and not is_link_or_junction(dst):
                    try:
                        prev_dst_bytes = dst.read_bytes()
                        had_prev_dst = True
                    except OSError:
                        prev_dst_bytes = None
                        had_prev_dst = False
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
            if rc != 0 and src != dst:
                try:
                    if had_prev_dst and prev_dst_bytes is not None:
                        atomic_write_bytes(dst, prev_dst_bytes)
                    elif not had_prev_dst and dst.is_file() and not is_link_or_junction(dst):
                        dst.unlink(missing_ok=True)
                except OSError:
                    pass
            return {
                "ok": rc == 0,
                "exit_code": rc,
                "worker": w,
                "problem_id": pid,
            }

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
        attempted_notes = _redact_text_mcp(_opt_str(args, "attempted_notes", ""), max_bytes=_MAX_WEDGE_TEXT_BYTES)
        breaks_at = _redact_text_mcp(_opt_str(args, "breaks_at", "").strip(), max_bytes=_MAX_WEDGE_TEXT_BYTES)
        salvage = _redact_text_mcp(_opt_str(args, "salvage", "").strip(), max_bytes=_MAX_WEDGE_TEXT_BYTES)
        allow_transient = _opt_bool(args, "allow_transient", False)
        force = _opt_bool(args, "force", False)

        if self.role == "solver":
            if force:
                raise ValueError(
                    "Argument 'force=true' on fleet_release is not permitted when MCP server runs with role='solver'."
                )
            if allow_transient:
                raise ValueError(
                    "Argument 'allow_transient=true' on fleet_release is not permitted when MCP server runs with role='solver'."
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
                    "exit_code": 1,
                    "worker": w,
                    "problem_id": pid,
                    "reason": reason,
                    "released": False,
                    "rescue": rescue_res,
                    "error": err_msg,
                }
            # Release without adding to skip_targets.jsonl so rescue pools can claim it.
            rel = release_problem(
                cfg,
                w,
                pid,
                reason="",
                force=force,
                breaks_at=breaks_at,
                salvage=salvage,
            )
            return {
                "ok": bool(rel.ok and rescue_res.get("ok")),
                "exit_code": 0 if (rel.ok and rescue_res.get("ok")) else (int(rel.exit_code) or 1),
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
                rel = release_problem(
                    cfg,
                    w,
                    pid,
                    reason=reason,
                    force=force,
                    allow_transient=True,
                    breaks_at=breaks_at,
                    salvage=salvage,
                )
            else:
                # Release first so a failed ownership check cannot poison skip_targets.jsonl.
                rel = release_problem(cfg, w, pid, reason="", force=force, breaks_at=breaks_at, salvage=salvage)
                if rel.ok:
                    skip_added = add_fleet_skip(cfg, pid, w, reason, allow_transient=True)
        else:
            rel = release_problem(cfg, w, pid, reason=reason, force=force, breaks_at=breaks_at, salvage=salvage)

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
            if self.role == "solver" and pool:
                raise ValueError(
                    "Pool-scoped fleet_worker_cooldown action='set' is not permitted when MCP server runs with role='solver'."
                )
            if bool(worker) == bool(pool):
                raise ValueError("Specify exactly one of 'worker' or 'pool' for action='set'.")
            if pool:
                known_pools = {str(pc.get("name", "")).strip().lower() for pc in cfg.pools if isinstance(pc, dict)}
                if pool.lower() not in known_pools:
                    raise ValueError(f"Unknown pool {pool!r}; configured pools: {sorted(known_pools)}.")
            seconds = _opt_int(args, "seconds", 3600, min_val=1, max_val=604800)
            until_utc = _opt_str(args, "until_utc", "").strip()
            reason = _opt_str(args, "reason", "quota").strip() or "quota"
            reason_err = validate_cooldown_reason(reason)
            if reason_err is not None:
                raise ValueError(reason_err)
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
            if self.role == "solver" and (pool or clear_all):
                raise ValueError(
                    "Pool-scoped or fleet-wide fleet_worker_cooldown action='clear' is not permitted when MCP server runs with role='solver'."
                )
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

    # ---------- Harness-Local Overseer & Neutral Bus Implementations (14) ----------

    def _tool_hygiene_snapshot(self, args: dict[str, Any]) -> dict[str, Any]:
        cfg = self._active_cfg()
        max_age_sec = (
            _opt_float(args, "max_age_sec", 0.0, min_val=0.0)
            if args.get("max_age_sec") is not None
            else None
        )
        refresh = _opt_bool(args, "refresh", False)
        if refresh and self.role == "solver":
            raise ValueError(
                "Argument 'refresh=true' on fleet_hygiene_snapshot is not permitted when MCP server runs with role='solver'."
            )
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
        raw_message = _req_str(args, "message").strip()
        if not raw_message:
            raise ValueError("Argument 'message' cannot be empty.")
        message = _redact_text_mcp(raw_message, max_bytes=_MAX_ADVISORY_MESSAGE_BYTES)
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

    def _tool_worker_restart(self, args: dict[str, Any]) -> dict[str, Any]:
        if self.role == "solver":
            raise ValueError(
                "Tool 'fleet_worker_restart' is not permitted when MCP server runs with role='solver'."
            )
        cfg = self._active_cfg()
        hs = halt_state(cfg)
        if hs.get("paused") or hs.get("project_paused") or hs.get("blocked_external"):
            raise ValueError("Cannot restart workers while fleet is paused or externally blocked.")

        pool_name = _req_str(args, "pool").strip().lower()
        reason = " ".join(_req_str(args, "reason").splitlines()).strip()[:240]
        if not reason:
            raise ValueError("Argument 'reason' cannot be empty.")
        restart_running = _opt_bool(args, "restart_running", False)
        raw_workers = args.get("workers")

        pool_cfg = next(
            (p for p in cfg.pools if isinstance(p, dict) and str(p.get("name") or "").strip().lower() == pool_name),
            None,
        )
        if pool_cfg is None:
            raise ValueError(f"Unknown pool {pool_name!r}.")
        pool_harness = str(pool_cfg.get("harness") or "").strip().lower()
        own_harness = str(os.environ.get("LTS_HARNESS") or "").strip().lower()
        if own_harness and own_harness != "all" and pool_harness != own_harness:
            raise ValueError(
                f"Provider-boundary violation: overseer for '{own_harness}' cannot restart pool '{pool_name}' ({pool_harness})."
            )

        pool_member_ids = [str(w).strip().lower() for w in (pool_cfg.get("worker_names") or []) if str(w).strip()]
        pool_member_set = set(pool_member_ids)
        requested_ids: list[str] = []
        if raw_workers is not None:
            if not isinstance(raw_workers, list) or not raw_workers:
                raise ValueError("Argument 'workers' must be a non-empty array of worker IDs.")
            for item in raw_workers:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError("Entries in 'workers' must be non-empty strings.")
                wid = item.strip().lower()
                if wid not in pool_member_set:
                    raise ValueError(f"Worker {wid!r} is not a member of pool '{pool_name}'.")
                if wid not in requested_ids:
                    requested_ids.append(wid)
        if restart_running and (not requested_ids or len(requested_ids) > 4):
            raise ValueError("When restart_running=true, specify 1..4 explicit worker IDs in 'workers'.")

        from .harnesses.dispatch import pool_runtime_status, start_pool_workers, stop_pool_workers

        rt = pool_runtime_status(cfg, pool_name=pool_name)
        rt_pool = next(
            (p for p in (rt.get("pools") or []) if isinstance(p, dict) and str(p.get("name") or "").strip().lower() == pool_name),
            {},
        )
        rt_by_w = {
            str(we.get("worker") or "").strip().lower(): we
            for we in (rt_pool.get("workers") or [])
            if isinstance(we, dict)
        }
        candidates = requested_ids if requested_ids else pool_member_ids
        target_ids: list[str] = []
        skipped: list[dict[str, str]] = []
        for wid in candidates:
            we = rt_by_w.get(wid) or {}
            if we.get("cooling_down"):
                skipped.append({"worker": wid, "reason": "quota_cooldown"})
                continue
            if we.get("running") and not restart_running:
                skipped.append({"worker": wid, "reason": "already_running"})
                continue
            target_ids.append(wid)

        errors: list[str] = []
        restarted: list[str] = []
        if target_ids:
            target_set = set(target_ids)
            if restart_running:
                stop_res = stop_pool_workers(cfg, pool_name, workers=target_set, timeout_sec=10.0)
                if not stop_res.get("ok", False):
                    errors.append(str(stop_res.get("error") or f"Failed stopping workers {sorted(target_set)}"))
            # Clear matching hygiene suppression entries under lock so hygiene respects the restart.
            hyg_state_path = cfg.paths.claims_dir / ".hygiene_state.json"
            hyg_lock_path = hyg_state_path.with_name(hyg_state_path.name + ".lock")
            try:
                if not is_link_or_junction(cfg.paths.claims_dir) and not is_link_or_junction(hyg_state_path):
                    with file_lock(hyg_lock_path, timeout_sec=5.0) as have_lk:
                        if have_lk and hyg_state_path.is_file():
                            st_obj = json.loads(hyg_state_path.read_text(encoding="utf-8", errors="replace"))
                            if isinstance(st_obj, dict) and isinstance(st_obj.get("suppressed_workers"), dict):
                                changed = False
                                for wid in target_ids:
                                    if st_obj["suppressed_workers"].pop(f"{pool_name}:{wid}", None) is not None:
                                        changed = True
                                if changed:
                                    atomic_write_text(
                                        hyg_state_path,
                                        json.dumps(st_obj, indent=2, sort_keys=True, allow_nan=False) + "\n",
                                    )
            except (OSError, ValueError):
                pass
            start_res = start_pool_workers(cfg, pool_name, workers=target_set)
            if start_res.get("ok", False):
                restarted = [
                    str(wr.get("worker") or "").strip().lower()
                    for wr in (start_res.get("workers") or [])
                    if isinstance(wr, dict) and wr.get("status") == "started"
                ] or list(target_ids)
            else:
                errors.append(str(start_res.get("error") or "start_pool_workers failed"))

        log_event(
            cfg,
            "overseer",
            "overseer_worker_restart",
            touch_hb=False,
            pool=pool_name,
            harness=pool_harness,
            restarted=restarted,
            skipped=skipped,
            reason=reason,
        )
        return {
            "ok": not bool(errors),
            "pool": pool_name,
            "harness": pool_harness,
            "restarted": restarted,
            "skipped": skipped,
            "errors": errors,
        }

    def _tool_submitter_bounce(self, args: dict[str, Any]) -> dict[str, Any]:
        if self.role == "solver":
            raise ValueError(
                "Tool 'fleet_submitter_bounce' is not permitted when MCP server runs with role='solver'."
            )
        cfg = self._active_cfg()
        sname = _req_str(args, "submitter").strip().lower()
        if not re.fullmatch(r"submitter(?:-\d+)?", sname):
            raise ValueError("Argument 'submitter' must match 'submitter' or 'submitter-<N>'.")
        reason = " ".join(_req_str(args, "reason").splitlines()).strip()[:240]
        if not reason:
            raise ValueError("Argument 'reason' cannot be empty.")
        requeue_processing = _opt_bool(args, "requeue_processing", True)
        force = _opt_bool(args, "force", False)

        from . import daemon_ctl
        from .resources import snapshot_remote_compile_slots

        if not force:
            now = time.time()
            recent_slot_found = False
            slots_dir = cfg.paths.slots_dir
            if slots_dir.is_dir() and not is_link_or_junction(slots_dir):
                for lf in slots_dir.glob("slot_*.lock"):
                    if is_link_or_junction(lf):
                        continue
                    try:
                        obj = json.loads(lf.read_text(encoding="utf-8", errors="replace"))
                    except (OSError, ValueError):
                        continue
                    if not isinstance(obj, dict):
                        continue
                    w = str(obj.get("worker") or "").strip().lower()
                    if w in (sname, f"solver-{sname}"):
                        age_s = now - lf.stat().st_mtime
                        if age_s < 1200.0:
                            recent_slot_found = True
                            break
            if not recent_slot_found:
                try:
                    for rslot in snapshot_remote_compile_slots(cfg, reap=False):
                        if not isinstance(rslot, dict):
                            continue
                        w = str(rslot.get("worker") or "").strip().lower()
                        age_min = float(rslot.get("age_min") or 0.0)
                        if w in (sname, f"solver-{sname}") and age_min < 20.0:
                            recent_slot_found = True
                            break
                except Exception:
                    pass
            if recent_slot_found:
                raise ValueError(
                    f"Refusing to bounce '{sname}' while it holds an active compile slot (<20m old); pass force=true to override."
                )

        stop_res = daemon_ctl.stop_named_daemon(cfg, sname, timeout_sec=15.0)
        stopped = isinstance(stop_res, dict) and bool(stop_res.get("ok"))
        if not stopped:
            return {
                "ok": False,
                "submitter": sname,
                "stopped": False,
                "requeued": [],
                "restarted": False,
                "error": str((stop_res or {}).get("error") or f"Failed stopping '{sname}'."),
            }

        requeued: list[str] = []
        if requeue_processing:
            proc_dir = cfg.paths.handoff_processing
            pend_dir = cfg.paths.handoff_pending
            if proc_dir.is_dir() and not is_link_or_junction(proc_dir) and not is_link_or_junction(pend_dir):
                pend_dir.mkdir(parents=True, exist_ok=True)
                prefix = f"{sname}__"
                for pf in sorted(proc_dir.glob(f"{prefix}*.json")):
                    if is_link_or_junction(pf):
                        continue
                    orig_name = pf.name[len(prefix) :]
                    if not orig_name:
                        continue
                    dst = pend_dir / orig_name
                    if dst.exists() or is_link_or_junction(dst):
                        continue
                    try:
                        pf.replace(dst)
                        requeued.append(orig_name)
                    except OSError:
                        continue

        up_res = daemon_ctl.up_fleet(cfg, only="submitter", startup_wait_sec=0.5)
        restarted = isinstance(up_res, dict) and bool(up_res.get("ok", True))
        log_event(
            cfg,
            "overseer",
            "overseer_submitter_bounce",
            touch_hb=False,
            submitter=sname,
            requeued=requeued,
            force=force,
            reason=reason,
        )
        return {
            "ok": restarted,
            "submitter": sname,
            "stopped": stopped,
            "requeued": requeued,
            "restarted": restarted,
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

    @staticmethod
    def _armada_db_has_symlink(db_path: Path) -> bool:
        for cand in (
            db_path.parent,
            db_path,
            db_path.with_name(db_path.name + "-wal"),
            db_path.with_name(db_path.name + "-shm"),
        ):
            if is_link_or_junction(cand):
                return True
        return False

    @staticmethod
    def _validate_node_agent_bound(field: str, raw_val: Any) -> int | float:
        spec = CONFIG_FIELD_BOUNDS["node_agent"][field]
        is_int = spec["type"] == "int"
        lo = int(spec["min"]) if is_int else float(spec["min"])
        hi = int(spec["max"]) if is_int else float(spec["max"])
        if isinstance(raw_val, bool):
            raise ValueError(f"node_agent.{field} must be between {lo} and {hi} (got {raw_val!r}).")
        if is_int:
            if not isinstance(raw_val, int):
                raise ValueError(f"node_agent.{field} must be an integer between {lo} and {hi} (got {raw_val!r}).")
            val: int | float = raw_val
        else:
            if not isinstance(raw_val, (int, float)):
                raise ValueError(f"node_agent.{field} must be a number between {lo} and {hi} (got {raw_val!r}).")
            val = float(raw_val)
        if not math.isfinite(float(val)) or val < lo or val > hi:
            raise ValueError(f"node_agent.{field} must be between {lo} and {hi} (got {raw_val!r}).")
        return int(val) if is_int else float(val)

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
        if self._armada_db_has_symlink(db_path):
            raise ValueError(f"Refusing symlink/junction Armada database path: {db_path}")
        has_db = db_path.is_file()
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
        now_iso = utc_now_iso()
        if has_db:
            with ArmadaStore(db_path, read_only=True) as store:
                for node in store.list_nodes(include_revoked=False):
                    clean = dict(node)
                    clean.pop("token_hash", None)
                    nodes.append(clean)
                quota_groups = ProviderPoolManager(store).list_quota_groups(expire_elapsed=False)
                with store.transaction(immediate=False) as conn:
                    r_cl = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM claims WHERE status = 'active' AND lease_expires_at > ?",
                        (now_iso,),
                    ).fetchone()
                    active_claims_count = int(r_cl["cnt"]) if r_cl is not None else 0
                    r_dl = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM desk_leases WHERE state = 'active' AND expires_at > ?",
                        (now_iso,),
                    ).fetchone()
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
            "nodes_count": len(nodes),
            "nodes": nodes,
            "active_claims_count": active_claims_count,
            "desk_leases_active": desk_leases_active,
            "desk_leases_cap": SERVER_DESK_LEASE_CAP,
            "desk_leases": {"active": desk_leases_active, "cap": SERVER_DESK_LEASE_CAP},
            "quota_groups": quota_groups,
            "waves_count": waves_summary["total"],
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
        max_ram_mb = int(self._validate_node_agent_bound("exec_search_max_ram_mb", na_cfg.get("exec_search_max_ram_mb", 16384)))
        max_sec = int(self._validate_node_agent_bound("exec_search_max_sec", na_cfg.get("exec_search_max_sec", 300)))
        guard = ExecGuard(
            config_enabled=config_enabled,
            cli_enabled=env_opt_in,
            max_ram_mb=max_ram_mb,
            max_sec=max_sec,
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
        pool_size = int(self._validate_node_agent_bound("lsp_pool_size", 0 if raw_pool_size is None else raw_pool_size))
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
        min_free_gb = float(self._validate_node_agent_bound("lsp_min_free_gb", 16.0 if raw_min_free is None else raw_min_free))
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
            pool.recycle_idle()
        except Exception:
            pass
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
        if self._armada_db_has_symlink(db_path):
            raise ValueError(f"Refusing symlink/junction Armada database path: {db_path}")
        has_db = db_path.is_file()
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
            with ArmadaStore(db_path, read_only=True) as store:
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
        if self._armada_db_has_symlink(db_path):
            raise ValueError(f"Refusing symlink/junction Armada database path: {db_path}")
        has_db = db_path.is_file()
        if not has_db and not bool(armada_cfg.get("enabled", False)) and role == "standalone":
            return {
                "ok": False,
                "error": "armada_disabled",
                "message": "Armada coordinator is not enabled or initialized in this workspace.",
            }

        root_id = _validate_problem_id(_req_str(args, "root_id").strip())
        raw_problem_id = _opt_str(args, "problem_id", "").strip()
        problem_id = _validate_problem_id(raw_problem_id) if raw_problem_id else ""
        kind = _req_str(args, "kind").strip().lower()
        summary = _redact_text_mcp(_req_str(args, "summary").strip(), max_bytes=_MAX_FINDING_SUMMARY_BYTES)
        evidence_sha256 = _opt_str(args, "evidence_sha256", "").strip()
        configured_nid = str(armada_cfg.get("node_id") or "").strip()
        default_nid = configured_nid or "local"
        raw_author_nid = _opt_str(args, "author_node_id", "").strip()
        if configured_nid and raw_author_nid and raw_author_nid != configured_nid:
            raise ValueError(
                f"Argument 'author_node_id' ({raw_author_nid!r}) does not match configured armada.node_id ({configured_nid!r})."
            )
        author_node_id = raw_author_nid or default_nid
        author_harness = _opt_str(args, "author_harness", "").strip().lower()
        if len(author_harness.encode("utf-8")) > _MAX_BUS_META_BYTES:
            raise ValueError(f"Argument 'author_harness' exceeds {_MAX_BUS_META_BYTES} byte limit.")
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

    def _tool_wedge_action(self, args: dict[str, Any]) -> dict[str, Any]:
        from . import wedge

        local_cfg = self._active_cfg()
        # Enforce provider-boundary firewall: never execute nudge_command_argv hooks via MCP.
        ov = local_cfg.data.get("overseer")
        if not isinstance(ov, dict):
            ov = {}
            local_cfg.data["overseer"] = ov
        ov["nudge_command_argv"] = []
        ov.pop("nudge_command_template", None)

        try:
            action = _req_str(args, "action").strip().lower()
            if self.role == "solver" and action not in _SOLVER_WEDGE_ALLOWED_ACTIONS:
                raise ValueError(
                    f"Action '{action}' on fleet_wedge_action is not permitted when MCP server runs with role='solver'."
                )
            if action == "status":
                problem_id = _opt_str(args, "problem_id", "").strip()
                if problem_id:
                    return {
                        "ok": True,
                        "dossier": _redact_mapping_mcp(wedge.load_wedge_dossier(local_cfg, problem_id)),
                    }
                return {"ok": True, "active": _redact_mapping_mcp(wedge.list_active_wedges(local_cfg))}
            if action == "detect":
                return {"ok": True, **wedge.detect_wedge_triggers(local_cfg)}

            if action in ("open", "recon", "synthesize", "outcome"):
                hs = halt_state(local_cfg)
                if hs.get("paused") or hs.get("blocked_external"):
                    return {
                        "ok": False,
                        "error": f"HALTED: cannot run wedge action '{action}' while fleet is paused or blocked_external.",
                        "halt_state": hs,
                    }

            if action == "open":
                trig_by = _validate_worker(
                    local_cfg, _req_str(args, "triggered_by").strip(), allow_fleet=True, allow_overseer=True
                )
                workers = [
                    _validate_worker(local_cfg, wk)
                    for wk in _opt_str_list(args, "workers", required=True, non_empty=True)
                ]
                return wedge.open_wedge_dossier(
                    local_cfg,
                    _validate_problem_id(_req_str(args, "problem_id").strip()),
                    trigger_kind=_req_str(args, "trigger_kind").strip().lower(),
                    triggered_by=trig_by,
                    workers=workers,
                    reason=_redact_text_mcp(_opt_str(args, "reason", ""), max_bytes=_MAX_WEDGE_TEXT_BYTES),
                )
            if action == "recon":
                w = _validate_worker(local_cfg, _req_str(args, "worker").strip())
                return wedge.record_wedge_recon(
                    local_cfg,
                    _validate_problem_id(_req_str(args, "problem_id").strip()),
                    worker=w,
                    lens=_req_str(args, "lens").strip().lower(),
                    entry_point=_redact_text_mcp(_req_str(args, "entry_point"), max_bytes=_MAX_WEDGE_TEXT_BYTES),
                    why_prior_attempts_broke=_redact_text_mcp(
                        _req_str(args, "why_prior_attempts_broke"), max_bytes=_MAX_WEDGE_TEXT_BYTES
                    ),
                    proposed_wedge=_redact_text_mcp(
                        _req_str(args, "proposed_wedge"), max_bytes=_MAX_WEDGE_TEXT_BYTES
                    ),
                    evidence=_redact_text_mcp(_req_str(args, "evidence"), max_bytes=_MAX_WEDGE_TEXT_BYTES),
                    cycle_id=_opt_str(args, "cycle_id", "").strip(),
                )
            if action == "synthesize":
                ov_actor = _validate_worker(
                    local_cfg, _req_str(args, "overseer").strip(), allow_overseer=True
                )
                raw_seams = args.get("seams")
                if not isinstance(raw_seams, list):
                    raise ValueError("Argument 'seams' must be a list of seam objects.")
                clean_seams: list[dict[str, Any]] = []
                for idx, seam in enumerate(raw_seams):
                    if not isinstance(seam, dict):
                        raise ValueError(f"seams[{idx}] must be an object.")
                    sc = dict(seam)
                    sc["target"] = _validate_problem_id(_req_str(sc, "target").strip())
                    sc["worker"] = _validate_worker(local_cfg, _req_str(sc, "worker").strip())
                    sc["seam_summary"] = _redact_text_mcp(
                        _req_str(sc, "seam_summary"), max_bytes=_MAX_WEDGE_TEXT_BYTES
                    )
                    clean_seams.append(sc)
                return wedge.record_wedge_synthesis(
                    local_cfg,
                    _validate_problem_id(_req_str(args, "problem_id").strip()),
                    overseer=ov_actor,
                    seams=clean_seams,
                    rationale=_redact_text_mcp(_opt_str(args, "rationale", ""), max_bytes=_MAX_WEDGE_TEXT_BYTES),
                    cycle_id=_opt_str(args, "cycle_id", "").strip(),
                )
            if action == "outcome":
                w = _validate_worker(local_cfg, _req_str(args, "worker").strip())
                return wedge.record_wedge_outcome(
                    local_cfg,
                    _validate_problem_id(_req_str(args, "problem_id").strip()),
                    worker=w,
                    status=_req_str(args, "status").strip().lower(),
                    summary=_redact_text_mcp(_req_str(args, "summary"), max_bytes=_MAX_WEDGE_TEXT_BYTES),
                    artifact=_redact_text_mcp(_opt_str(args, "artifact", ""), max_bytes=_MAX_WEDGE_TEXT_BYTES),
                    breaks_at=_redact_text_mcp(_opt_str(args, "breaks_at", ""), max_bytes=_MAX_WEDGE_TEXT_BYTES),
                    salvage=_redact_text_mcp(_opt_str(args, "salvage", ""), max_bytes=_MAX_WEDGE_TEXT_BYTES),
                    cycle_id=_opt_str(args, "cycle_id", "").strip(),
                )
            raise ValueError(
                f"Unknown wedge action {action!r}; expected one of "
                "('status', 'detect', 'open', 'recon', 'synthesize', 'outcome')."
            )
        except (ValueError, RuntimeError, OSError) as exc:
            return {"ok": False, "error": _redact_text_mcp(str(exc), max_bytes=_MAX_ERROR_BYTES)}

    def _tool_safety_triggers(self, args: dict[str, Any]) -> dict[str, Any]:
        from . import safety_triggers

        cfg = self._active_cfg()
        try:
            action = _req_str(args, "action").strip().lower()
            if self.role == "solver" and action not in _SOLVER_SAFETY_TRIGGERS_ALLOWED_ACTIONS:
                raise ValueError(
                    f"Action '{action}' on fleet_safety_triggers is not permitted when MCP server runs with role='solver'."
                )
            if action == "list":
                rules = safety_triggers.load_effective_safety_triggers(cfg)
                return {"ok": True, "triggers": rules, "count": len(rules)}
            if action == "export_metadata":
                metadata = safety_triggers.export_safety_trigger_metadata(cfg)
                return {"ok": True, "metadata": metadata, "count": len(metadata)}
            raise ValueError(
                f"Unknown safety_triggers action {action!r}; expected 'list' or 'export_metadata'."
            )
        except (ValueError, RuntimeError, OSError) as exc:
            return {"ok": False, "error": _redact_text_mcp(str(exc), max_bytes=_MAX_ERROR_BYTES)}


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


def _read_stdio_message_framed(stream: Any) -> tuple[str, str | None, str]:
    """Read one NDJSON or binary `Content-Length:` message; return `(kind, text, framing)`."""
    while True:
        raw_line, overflow = _readline_bounded(stream, _MAX_MESSAGE_BYTES)
        if raw_line == "" or raw_line == b"":
            return ("eof", None, "ndjson")
        if overflow:
            return ("error", f"Message line exceeds {_MAX_MESSAGE_BYTES} byte limit.", "ndjson")

        is_bytes = isinstance(raw_line, (bytes, bytearray))
        if is_bytes:
            try:
                line = raw_line.decode("utf-8")
            except UnicodeDecodeError as exc:
                return ("error", f"Invalid UTF-8 input: {exc}", "ndjson")
        else:
            line = str(raw_line)
            if len(line.encode("utf-8")) > _MAX_MESSAGE_BYTES:
                return ("error", f"Message line exceeds {_MAX_MESSAGE_BYTES} byte limit.", "ndjson")

        stripped = line.strip()
        if not stripped:
            continue

        # Only enter LSP-style header framing on Content-Length / Content-Type lines.
        if not stripped.startswith(("{", "[")) and _HEADER_START_RE.match(stripped):
            if not is_bytes:
                _drain_headers_to_blank(stream)
                return (
                    "error",
                    "Content-Length framing requires a binary stdio stream.",
                    "ndjson",
                )
            headers: dict[str, str] = {}
            header_count = 0
            header_bytes = 0
            dup_cl = False
            has_te = False
            cur_line = stripped
            cur_len = len(raw_line)
            if cur_len > _MAX_HEADER_LINE_BYTES:
                _drain_headers_to_blank(stream)
                return ("error", f"Header line exceeds {_MAX_HEADER_LINE_BYTES} byte limit.", "content-length")

            while cur_line:
                header_count += 1
                header_bytes += cur_len
                if header_count > _MAX_HEADER_COUNT:
                    _drain_headers_to_blank(stream)
                    return ("error", f"Header count exceeds {_MAX_HEADER_COUNT} limit.", "content-length")
                if header_bytes > _MAX_HEADER_BYTES:
                    _drain_headers_to_blank(stream)
                    return ("error", f"Total header size exceeds {_MAX_HEADER_BYTES} byte limit.", "content-length")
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
                    return ("eof", None, "content-length")
                if h_overflow:
                    _drain_headers_to_blank(stream)
                    return ("error", f"Header line exceeds {_MAX_HEADER_LINE_BYTES} byte limit.", "content-length")
                cur_len = len(nxt)
                try:
                    cur_line = nxt.decode("utf-8").strip()
                except UnicodeDecodeError as exc:
                    _drain_headers_to_blank(stream)
                    return ("error", f"Invalid UTF-8 header: {exc}", "content-length")

            if dup_cl:
                return ("error", "Duplicate Content-Length header.", "content-length")
            if has_te:
                return ("error", "Transfer-Encoding header is not supported.", "content-length")

            raw_cl = headers.get("content-length", "")
            content_length, cl_err = _parse_content_length_value(raw_cl)
            if cl_err is not None:
                if (
                    content_length is not None
                    and _MAX_MESSAGE_BYTES < content_length <= _MAX_DRAIN_BYTES
                ):
                    if not _drain_exact_bytes(stream, content_length):
                        return ("eof", None, "content-length")
                return ("error", cl_err, "content-length")

            assert content_length is not None
            body_b = _read_exact_bytes(stream, content_length)
            if body_b is None:
                return ("eof", None, "content-length")
            try:
                return ("msg", body_b.decode("utf-8"), "content-length")
            except UnicodeDecodeError as exc:
                return ("error", f"Invalid UTF-8 framed body: {exc}", "content-length")

        return ("msg", stripped, "ndjson")


def _read_stdio_message(stream: Any) -> tuple[str, str | None]:
    """Read one NDJSON or binary `Content-Length:`-framed message returning `(kind, text)`."""
    kind, text, _framing = _read_stdio_message_framed(stream)
    return (kind, text)


def _write_stdio_response(
    stream: Any,
    payload: Any,
    write_lock: threading.Lock | None = None,
    *,
    framed: bool = False,
) -> None:
    body_bytes = _json_dumps(payload).encode("utf-8")
    if framed:
        wire_bytes = f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii") + body_bytes
        wire_str: str | None = None
    else:
        wire_bytes = body_bytes + b"\n"
        wire_str = None

    def _do_write() -> None:
        if isinstance(stream, (io.RawIOBase, io.BufferedIOBase)):
            stream.write(wire_bytes)
        else:
            try:
                stream.write(wire_bytes.decode("utf-8") if wire_str is None else wire_str)
            except TypeError:
                stream.write(wire_bytes)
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
        if not isinstance(item, dict):
            return False
        method = item.get("method")
        params = item.get("params")
        if not isinstance(params, dict):
            return False
        if method == "tools/call":
            tname = params.get("name")
            return isinstance(tname, str) and tname in _SLOW_STDIO_TOOLS
        if method == "resources/read":
            uri = params.get("uri")
            return isinstance(uri, str) and uri.strip() == "lts://state/hygiene-snapshot"
        return False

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

    msg_q: queue.Queue[tuple[str, str | None, str]] = queue.Queue(maxsize=64)
    write_lock = threading.Lock()
    worker_sem = threading.BoundedSemaphore(_MAX_STDIO_WORKERS)
    workers_lock = threading.Lock()
    active_threads: set[threading.Thread] = set()
    pipe_broken = threading.Event()
    use_content_length = [False]

    def _safe_write(payload: Any) -> None:
        try:
            _write_stdio_response(
                out_stream,
                payload,
                write_lock=write_lock,
                framed=use_content_length[0],
            )
        except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
            pipe_broken.set()
            stop_event.set()

    def _reader() -> None:
        try:
            while not stop_event.is_set():
                item = _read_stdio_message_framed(in_stream)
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
                msg_q.put(("error", _redact_text_mcp(str(exc), max_bytes=512), "ndjson"), timeout=0.1)
            except queue.Full:
                pass
            try:
                msg_q.put(("eof", None, "ndjson"), timeout=0.1)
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
            if isinstance(parsed_obj, list):
                # Cancel elements individually rather than dropping the whole batch.
                batch_responses: list[dict[str, Any]] = []
                for item in parsed_obj:
                    el_id = item.get("id") if isinstance(item, dict) and "id" in item and _is_valid_rpc_id(item.get("id")) else None
                    resp_el = (
                        dispatcher.handle_request(item)
                        if isinstance(item, dict)
                        else _rpc_error(None, ERR_INVALID_REQUEST, "Invalid Request: batch element must be a JSON object.")
                    )
                    el_cancelled = dispatcher.finish_in_flight(el_id) if el_id is not None else False
                    if resp_el is not None and not el_cancelled:
                        batch_responses.append(resp_el)
                if batch_responses and not stop_event.is_set() and not pipe_broken.is_set():
                    _safe_write(batch_responses)
            else:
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
                kind, data, framing = msg_q.get(timeout=0.1)
            except queue.Empty:
                continue

            if framing == "content-length":
                use_content_length[0] = True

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
                try:
                    t.start()
                except RuntimeError as exc:
                    with workers_lock:
                        active_threads.discard(t)
                    worker_sem.release()
                    rid = parsed.get("id") if isinstance(parsed, dict) and _is_valid_rpc_id(parsed.get("id")) else None
                    _safe_write(_rpc_error(rid, ERR_INTERNAL, f"Server busy: {exc}"))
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
                # Return 0 on graceful SIGTERM for long-running servers; 130 on SIGINT.
                exit_code = 130 if sig_num == sig_int else 0
            else:
                exit_code = 0
        elif saw_eof:
            eof_deadline = time.monotonic() + _EOF_DRAIN_GRACE_SEC
            with workers_lock:
                pending = list(active_threads)
            for t in pending:
                while t.is_alive() and not stop_event.is_set() and time.monotonic() < eof_deadline:
                    t.join(timeout=0.1)
            with workers_lock:
                still_alive = [t for t in active_threads if t.is_alive()]
            if still_alive or stop_event.is_set():
                dispatcher.cancel_all_in_flight()
                _terminate_own_children()
                for t in still_alive:
                    t.join(timeout=1.0)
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
    if not is_loopback_host(clean):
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
    """Loopback-only ThreadingHTTPServer serving `POST /mcp` (or dual-role `/mcp/solver` + `/mcp/overseer`) and `GET /health`."""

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
        shared_roles: bool = False,
        solver_token: str = "",
        overseer_token: str = "",
        max_connections: int | None = None,
    ):
        raw_host, raw_port = server_address
        clean_host = _normalize_loopback_host(str(raw_host) if raw_host is not None else "127.0.0.1")
        port_int = int(raw_port)
        if port_int < 0 or port_int > 65535:
            raise ValueError(f"Invalid port {port_int}: must be 0..65535.")

        self._requested_host = clean_host
        self.address_family = socket.AF_INET6 if ":" in clean_host else socket.AF_INET
        self.cfg = cfg
        self.shared_roles = bool(shared_roles)
        self.verbose = verbose

        if self.shared_roles:
            if solver_token is None:
                s_tok = ""
            elif isinstance(solver_token, str):
                s_tok = solver_token.strip()
            else:
                raise ValueError("MCP HTTP solver_token must be a string.")
            if overseer_token is None:
                o_tok = ""
            elif isinstance(overseer_token, str):
                o_tok = overseer_token.strip()
            else:
                raise ValueError("MCP HTTP overseer_token must be a string.")
            if s_tok and o_tok and secrets.compare_digest(s_tok, o_tok):
                raise ValueError("solver_token and overseer_token must be distinct.")
            gen_s = not bool(s_tok)
            gen_o = not bool(o_tok)
            self.solver_token = s_tok if s_tok else secrets.token_urlsafe(32)
            self.overseer_token = o_tok if o_tok else secrets.token_urlsafe(32)
            while secrets.compare_digest(self.solver_token, self.overseer_token):
                self.overseer_token = secrets.token_urlsafe(32)
                gen_o = True
            self.auth_token = ""
            self.token_was_generated = gen_s or gen_o
            self._dispatchers: dict[str, FleetMcpDispatcher] = {
                "solver": FleetMcpDispatcher(cfg, capture_stdio=False, role="solver"),
                "overseer": FleetMcpDispatcher(cfg, capture_stdio=False, role="overseer"),
            }
            self.dispatcher = self._dispatchers["solver"]
            self.role = "shared"
            default_max_conn = _MAX_SHARED_HTTP_CONNECTIONS
        else:
            if token is None:
                provided_token = ""
            elif isinstance(token, str):
                provided_token = token.strip()
            else:
                raise ValueError("MCP HTTP token must be a string.")
            self.dispatcher = FleetMcpDispatcher(cfg, capture_stdio=False, role=role)
            self._dispatchers = {}
            self.role = self.dispatcher.role
            self.solver_token = ""
            self.overseer_token = ""
            if provided_token:
                self.auth_token = provided_token
                self.token_was_generated = False
            else:
                self.auth_token = secrets.token_urlsafe(32)
                self.token_was_generated = True
            default_max_conn = _MAX_HTTP_CONNECTIONS

        eff_max_conn = default_max_conn if max_connections is None else max(1, int(max_connections))
        self._conn_sem = threading.BoundedSemaphore(eff_max_conn)
        super().__init__((clean_host, port_int), _FleetMcpHttpHandler)

    def handle_error(self, request: Any, client_address: Any) -> None:
        if not self.verbose:
            exc = sys.exc_info()[1]
            if isinstance(
                exc,
                (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError, socket.timeout),
            ):
                return
        super().handle_error(request, client_address)

    def server_close(self) -> None:
        try:
            closed: set[int] = set()
            for disp in list((getattr(self, "_dispatchers", None) or {}).values()):
                if disp is not None and id(disp) not in closed:
                    closed.add(id(disp))
                    disp.close()
            disp = getattr(self, "dispatcher", None)
            if disp is not None and id(disp) not in closed:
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

    def _resolve_mcp_route(self, path: str) -> tuple[FleetMcpDispatcher, str] | None:
        if getattr(self.server, "shared_roles", False):
            dispatchers = getattr(self.server, "_dispatchers", {})
            if path == "/mcp/solver" and "solver" in dispatchers:
                return (dispatchers["solver"], getattr(self.server, "solver_token", ""))
            if path == "/mcp/overseer" and "overseer" in dispatchers:
                return (dispatchers["overseer"], getattr(self.server, "overseer_token", ""))
            return None
        if path == "/mcp":
            return (self.server.dispatcher, getattr(self.server, "auth_token", ""))
        return None

    def _health_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": True,
            "server": SERVER_NAME,
            "version": __version__,
            "protocol": "mcp",
        }
        if getattr(self.server, "shared_roles", False):
            payload["shared_roles"] = True
            payload["pid"] = os.getpid()
        return payload

    def _check_auth(self, expected_token: str | None = None) -> bool:
        expected = getattr(self.server, "auth_token", "") if expected_token is None else expected_token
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
            self._send_json(HTTPStatus.OK, self._health_payload())
            return
        if self._resolve_mcp_route(path) is not None:
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"ok": False, "error": f"Use POST for {path}."},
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
            self._send_json(HTTPStatus.OK, self._health_payload())
            return
        if self._resolve_mcp_route(path) is not None:
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"ok": False, "error": f"Use POST for {path}."},
                extra_headers={"Allow": "POST"},
                close_connection=True,
            )
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})

    def do_DELETE(self) -> None:
        if not self._check_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid Host header."}, close_connection=True)
            return
        if not self._check_origin():
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Cross-origin DELETE rejected."},
                close_connection=True,
            )
            return
        path = urlparse(self.path).path
        route = self._resolve_mcp_route(path)
        if route is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."}, close_connection=True)
            return
        _dispatcher, expected_token = route
        if not self._check_auth(expected_token):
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
        self._send_empty(HTTPStatus.NO_CONTENT)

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
        route = self._resolve_mcp_route(path)
        if route is None:
            self._drain_small_body_if_safe()
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."}, close_connection=True)
            return
        dispatcher, expected_token = route

        if not self._check_auth(expected_token):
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

        resp = dispatcher.handle_payload(payload)
        if resp is None:
            self._send_empty(HTTPStatus.ACCEPTED)
            return
        self._send_json(HTTPStatus.OK, resp)


_RESUME_BIND_ATTEMPTS = 5
_RESUME_BIND_RETRY_DELAY_SEC = 0.2
_WSAEADDRINUSE = 10048
_WSAEACCES = 10013


def _mcp_endpoint_preserve_path(ep_path: Path) -> Path:
    """Return the short-lived preserve sentinel path paired with `ep_path`."""
    return ep_path.with_name(f"{ep_path.name}.preserve")


def _is_addr_in_use_error(exc: OSError) -> bool:
    """Return True if `exc` indicates a transient port-in-use bind collision."""
    err_no = getattr(exc, "errno", None)
    win_err = getattr(exc, "winerror", None)
    if err_no in (errno.EADDRINUSE, _WSAEADDRINUSE):
        return True
    if win_err == _WSAEADDRINUSE:
        return True
    if sys.platform == "win32" and win_err == _WSAEACCES:
        return True
    return False


def _read_resume_endpoint_meta(path_str: str) -> tuple[int, str, str] | None:
    if not path_str:
        return None
    p = Path(path_str)
    try:
        if is_link_or_junction(p.parent) or is_link_or_junction(p) or not p.is_file():
            return None
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"), parse_constant=_reject_json_constant)
        if not isinstance(data, dict):
            return None
        if lock_owner_is_alive(data):
            return None
        prev_port = data.get("port")
        prev_s = data.get("solver_token")
        prev_o = data.get("overseer_token")
        if (
            isinstance(prev_port, bool)
            or not isinstance(prev_port, int)
            or prev_port < 1024
            or prev_port > 65535
        ):
            return None
        if not isinstance(prev_s, str) or not prev_s.strip() or not isinstance(prev_o, str) or not prev_o.strip():
            return None
        if secrets.compare_digest(prev_s.strip(), prev_o.strip()):
            return None
        return (prev_port, prev_s.strip(), prev_o.strip())
    except (OSError, ValueError, TypeError):
        return None


def run_mcp_http(
    cfg: FleetConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8766,
    token: str = "",
    role: str = "all",
    shared_roles: bool = False,
    endpoint_file: str = "",
    resume_endpoint_file: str = "",
    daemon_name: str = "",
) -> int:
    """Serve the MCP JSON-RPC 2.0 endpoint over loopback HTTP (`POST /mcp` or dual-role `/mcp/{solver,overseer}`, `GET /health`)."""
    server: FleetMcpHttpServer | None = None
    if shared_roles and resume_endpoint_file:
        resume_meta = _read_resume_endpoint_meta(resume_endpoint_file)
        if resume_meta is not None:
            r_port, r_solver_tok, r_overseer_tok = resume_meta
            for attempt in range(_RESUME_BIND_ATTEMPTS):
                try:
                    server = FleetMcpHttpServer(
                        (host, r_port),
                        cfg,
                        shared_roles=True,
                        solver_token=r_solver_tok,
                        overseer_token=r_overseer_tok,
                    )
                    break
                except OSError as exc:
                    server = None
                    if _is_addr_in_use_error(exc) and attempt + 1 < _RESUME_BIND_ATTEMPTS:
                        time.sleep(_RESUME_BIND_RETRY_DELAY_SEC)
                        continue
                    break
    if server is None:
        if shared_roles:
            server = FleetMcpHttpServer((host, port), cfg, shared_roles=True)
        else:
            server = FleetMcpHttpServer((host, port), cfg, token=token, role=role)

    ep_path: Path | None = None
    my_pid = os.getpid()
    my_boot = host_boot_id()
    my_start = process_start_id(my_pid)
    if endpoint_file:
        cand_ep = Path(endpoint_file)
        if is_link_or_junction(cand_ep.parent) or is_link_or_junction(cand_ep):
            server.server_close()
            raise OSError(f"Refusing to write MCP endpoint file through symlink/junction: {cand_ep}")
        cand_ep.parent.mkdir(parents=True, exist_ok=True)
        if is_link_or_junction(cand_ep.parent) or is_link_or_junction(cand_ep):
            server.server_close()
            raise OSError(f"Refusing to write MCP endpoint file through symlink/junction: {cand_ep}")
        ep_payload = {
            "version": 1,
            "pid": my_pid,
            "boot_id": my_boot,
            "proc_start": my_start,
            "host": server.bound_host,
            "port": server.bound_port,
            "base_url": server.base_url,
            "solver_url": f"{server.base_url}/mcp/solver",
            "overseer_url": f"{server.base_url}/mcp/overseer",
            "solver_token": server.solver_token,
            "overseer_token": server.overseer_token,
            "started_at": utc_now_iso(),
        }
        try:
            atomic_write_text(
                cand_ep,
                json.dumps(ep_payload, indent=2) + "\n",
                mode=0o600 if sys.platform != "win32" else None,
            )
            if sys.platform == "win32":
                apply_win_private_acl(cand_ep)
        except Exception:
            server.server_close()
            raise
        ep_path = cand_ep

    if shared_roles:
        print(
            f"LeftToSolve Fleet shared MCP HTTP listening on {server.base_url} (roles=solver,overseer)",
            flush=True,
        )
    else:
        print(
            f"LeftToSolve Fleet MCP HTTP listening on {server.base_url}/mcp (role={server.role})",
            flush=True,
        )
        if server.token_was_generated and not endpoint_file:
            print(
                f"Generated ephemeral auth token (X-LTS-Token / Authorization: Bearer): {server.auth_token}",
                flush=True,
            )

    prev_sigterm: Any = None
    installed_sigterm = False
    stop_flag = threading.Event()
    done_flag = threading.Event()
    stop_thread: threading.Thread | None = None
    d_name = str(daemon_name or "").strip()
    need_watcher = bool(d_name) or (
        hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread()
    )

    if need_watcher:
        def _shutdown_watcher() -> None:
            should_stop_fn = None
            if d_name:
                from .daemon_ctl import should_stop_daemon as _ssd

                should_stop_fn = _ssd
            while not done_flag.is_set() and not stop_flag.is_set():
                if should_stop_fn is not None:
                    try:
                        if should_stop_fn(cfg, d_name):
                            stop_flag.set()
                            break
                    except Exception:
                        pass
                stop_flag.wait(0.25)
            if not done_flag.is_set():
                try:
                    server.shutdown()
                except Exception:
                    pass

        stop_thread = threading.Thread(
            target=_shutdown_watcher,
            name="lts-mcp-http-stop",
            daemon=True,
        )
        stop_thread.start()

    if hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread():
        def _on_sigterm(_signum: int, _frame: Any) -> None:
            stop_flag.set()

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
        if ep_path is not None and not is_link_or_junction(ep_path.parent) and not is_link_or_junction(ep_path):
            preserve_path = _mcp_endpoint_preserve_path(ep_path)
            preserve_requested = (
                bool(str(resume_endpoint_file or "").strip())
                and not is_link_or_junction(preserve_path)
                and preserve_path.is_file()
            )
            if not preserve_requested:
                try:
                    cur_ep = json.loads(ep_path.read_text(encoding="utf-8", errors="replace"))
                    if (
                        isinstance(cur_ep, dict)
                        and cur_ep.get("pid") == my_pid
                        and (not my_start or cur_ep.get("proc_start") == my_start)
                    ):
                        ep_path.unlink(missing_ok=True)
                except (OSError, ValueError, TypeError):
                    pass
        if installed_sigterm and hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (OSError, ValueError):
                pass
    return 0
