"""Single-roundtrip SSH remote compile & verification offload backend (`SSHCompileBackend`)."""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import math
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time
import zlib
from dataclasses import is_dataclass, replace
from pathlib import Path
from typing import Any

from ..backend import (
    BackendHealth,
    CompileRequest,
    CompileResult,
    LocalBackend,
    QueueRefreshRequest,
    QueueRefreshResult,
    VerifyRequest,
    VerifyResult,
    _extract_diagnostics,
)
from ..config import (
    CONFIG_FIELD_BOUNDS,
    FleetConfig,
    ensure_contained_path,
    is_link_or_junction,
    is_safe_ssh_key_path,
    redact_text_secrets,
    sanitize_error_for_client,
)
from ..resources import hidden_subprocess_kwargs
from . import (
    MAX_OLEAN_TRANSFER_BYTES,
    _collect_compile_bundle,
    _collect_verify_data_files,
    _collect_verify_prereqs,
    _fallback_local_enabled,
    _local_toolchain_sha256,
    _reject_json_constant,
    _should_retry_verify_with_longtail_data,
    compute_remote_slots,
    has_functional_local_lake,
    inject_transfer_batch_blobs,
    make_compile_result,
    olean_platform_subdir,
    resolve_remote_compile_limits,
    resolve_remote_olean_dest,
    write_olean_and_trace,
)

_TRANSIENT_SSH_EXIT_CODES: frozenset[int] = frozenset({64, 70, 75, 255})
_RESULT_SENTINEL = "__LTS_REMOTE_RESULT__"
_HEALTH_SENTINEL = "__LTS_HEALTH_RESULT__"
_ALREADY_QUEUED_RE = re.compile(r"\balready queued\b", re.I)
_WINDOWS_REMOTE_HINT_RE = re.compile(
    r"(?i)(?:is not recognized as an internal or external command|"
    r"the system cannot find the path specified|"
    r"the syntax of the command is incorrect|"
    r"at line:\d+\s+char:\d+|"
    r"powershell)"
)
_RES_BOUNDS = CONFIG_FIELD_BOUNDS["resources"]
_MEM_MAX_MB = int(_RES_BOUNDS["lean_memory_mb"]["max"])
_HEALTH_PROBE_MAX_TIMEOUT_SEC = 8.0
_LEGACY_REMOTE_ROOT_WARNED: set[tuple[str, str]] = set()
_WINDOWS_OS_NAMES: frozenset[str] = frozenset({"windows", "win32", "win", "nt"})


def _has_explicit_setting(
    sources: tuple[dict[str, Any] | None, ...],
    keys: tuple[str, ...],
    *,
    skip_auto: bool = False,
) -> bool:
    for src in sources:
        if not isinstance(src, dict):
            continue
        for key in keys:
            if key not in src:
                continue
            val = src[key]
            if val is None:
                continue
            if skip_auto and isinstance(val, str) and val.strip().lower() == "auto":
                continue
            return True
    return False


def _bounded_node_int(raw: Any, *, default: int, lo: int, hi: int) -> int:
    if raw is None or isinstance(raw, bool):
        return max(lo, min(hi, int(default)))
    if isinstance(raw, float) and not math.isfinite(raw):
        return max(lo, min(hi, int(default)))
    try:
        val = int(raw)
    except (TypeError, ValueError, OverflowError):
        return max(lo, min(hi, int(default)))
    return max(lo, min(hi, val))


def _resolve_node_value(
    node_cfg: dict[str, Any],
    options: dict[str, Any],
    key: str,
    *,
    skip_auto: bool = False,
) -> Any:
    for src in (node_cfg, options):
        if key not in src:
            continue
        val = src[key]
        if val is None:
            continue
        if skip_auto and isinstance(val, str) and val.strip().lower() == "auto":
            continue
        return val
    return None


def _is_windows_os_label(raw: Any) -> bool:
    if not isinstance(raw, str):
        return False
    low = raw.strip().lower()
    return low in _WINDOWS_OS_NAMES or low.startswith(("win", "cygwin", "msys"))


_REMOTE_SSH_DRIVER = r'''
import base64
import gzip
import hashlib
import io
import json
import math
import os
import platform
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import zlib
from dataclasses import is_dataclass, replace
from pathlib import Path

try:
    import fcntl
except ImportError:
    fcntl = None

SENTINEL = "__LTS_REMOTE_RESULT__"
MAX_OLEAN_TRANSFER_BYTES = 16 * 1024 * 1024
MAX_TRACE_TRANSFER_BYTES = 1024 * 1024
LAKE_BUILD_LOCK_MIN_STALE_SEC = 4200.0
AGGRESSIVENESS_CPU_FRAC = {"quiet": 0.35, "balanced": 0.70, "max": 1.00}
AGGRESSIVENESS_NICE = {"quiet": 10, "balanced": 5, "max": 0}
HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}\Z")
LOWER_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
HEX64_LOWER_RE = re.compile(r"^[0-9a-f]{64}\Z")
ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z")
VERIFY_DATA_FILE_SPEC = {
    "extra.json": ("problems", 8 * 1024 * 1024, "zlib"),
    "cs_lean.json": ("problems", 4 * 1024 * 1024, "zlib"),
    "placeholders.json": (None, 4 * 1024 * 1024, "zlib"),
    "twins.json": ("pairs", 4 * 1024 * 1024, "zlib"),
    "extra2.json": ("rows", 32 * 1024 * 1024, "zlib"),
    "extra3.json.gz": ("rows", 24 * 1024 * 1024, "raw"),
}
OMA_WRITE_REL_RE = re.compile(
    r"^(?:(?:proofs|reductions|statements)/[A-Za-z0-9][A-Za-z0-9._-]{0,199}\.lean|"
    r"content/(?:proposals|physics/problems)/[A-Za-z0-9][A-Za-z0-9._-]{0,199}\.json)\Z"
)
FC_WRITE_REL_RE = re.compile(r"^(?:OMAStatements|OMAReductions|\.lts_remote_targets)/[A-Za-z0-9_./«»-]+\.lean\Z")
OLEAN_OUT_REL_RE = re.compile(r"^\.lake/build/lib/lean/[A-Za-z0-9_./-]+\.olean\Z")
EXTRA_ARG_RE = re.compile(r"^-D([A-Za-z][A-Za-z0-9_.]*)=([A-Za-z0-9_.-]+)\Z")
ALLOWED_EXTRA_ARG_OPTIONS = frozenset({
    "autoImplicit", "relaxedAutoImplicit",
    "pp.all", "pp.universes", "pp.coercions", "pp.fullNames", "pp.notation",
    "linter.unusedVariables", "linter.all", "warningAsError", "hygiene",
    "trace.Meta", "trace.Elab", "trace.compiler",
})
MAX_JSON_DEPTH = 128
CI_MEMORY_CEILING_MB = 16384
FC_MODULE_RE = re.compile(r"^FormalConjectures\.[A-Za-z0-9_.«»]+\Z")
PROBLEM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}\Z")
WIN_RESERVED_DEVICE_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
})
SAFE_ENV_EXACT = frozenset({
    "PATH", "HOME", "ELAN_HOME", "TMPDIR", "TEMP", "TMP",
    "LANG", "USER", "LOGNAME", "TERM", "OMA_FC", "OMA_SANDBOX",
})
SENSITIVE_ENV_EXACT = frozenset({
    "LTS_WORKER_TOKEN", "LTS_NODE_TOKEN", "LTS_ADMIN_TOKEN", "LTS_ARMADA_ADMIN_TOKEN",
    "LTS_MCP_TOKEN", "LTS_TOKEN",
    "GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR", "OMA_SSH_KEY", "OMA_SUBMIT",
    "SSH_AUTH_SOCK", "SSH_AGENT_PID", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE",
    "GIT_ASKPASS", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_PARAMETERS",
    "AWS_WEB_IDENTITY_TOKEN_FILE", "KUBECONFIG", "DATABASE_URL",
})
SENSITIVE_ENV_RE = re.compile(
    r"(?i)(?:_TOKEN$|_SECRET$|_API_KEY$|_PASSWORD$|_PASSWD$|_PASSPHRASE$|^GIT_CONFIG_)"
)
DIAG_RE = re.compile(r":\d+:\d+:\s*(?:error|warning)(?:\([^)]+\))?:")
OMA_MOD_RE = re.compile(r"^(?:OMAStatements|OMAReductions)\.[A-Za-z0-9_.«»]+\Z")
LEAN_CHAR_LIT_RE = re.compile(
    r"'(?:\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\}|[^\r\n])|[^'\\\r\n])'"
)
LEAN_GUILLEMET_RE = re.compile(r"«[^«»\r\n]+»")
LEAN_IMPORT_RE = re.compile(
    r"^[ \t]*(?:(?:public|meta|private)\s+)*import\s+(?:all\s+)?"
    r"(?P<mod>(?:«[^«»\r\n]+»|[A-Za-z0-9_'-]+)(?:\.(?:«[^«»\r\n]+»|[A-Za-z0-9_'-]+))*)",
    re.MULTILINE,
)


class _CallerDisconnected(Exception):
    pass


def _caller_lost(orig_ppid):
    cur = os.getppid()
    return cur != orig_ppid or (orig_ppid > 1 and cur == 1)


def _require_fcntl():
    if fcntl is None:
        raise RuntimeError("POSIX fcntl module is unavailable; refusing unsafe lockless remote execution.")


def strip_guillemets(s):
    return str(s).replace("«", "").replace("»", "")


def _reject_json_constant(token):
    raise ValueError(f"Non-finite JSON constant not allowed: {token!r}")


def _check_json_nesting_depth(text, max_depth=MAX_JSON_DEPTH):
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


def clamp_int(raw, default, lo, hi, field):
    if raw is None:
        val = default
    elif isinstance(raw, bool):
        raise ValueError(f"{field!r} must be an integer, not bool")
    else:
        if isinstance(raw, float) and not math.isfinite(raw):
            raise ValueError(f"{field!r} must be finite")
        try:
            val = int(raw)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"{field!r} must be an integer") from exc
    return max(lo, min(hi, val))


def clamp_float(raw, default, lo, hi, field):
    if raw is None:
        val = float(default)
    elif isinstance(raw, bool):
        raise ValueError(f"{field!r} must be a number, not bool")
    else:
        try:
            val = float(raw)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"{field!r} must be a number") from exc
    if not math.isfinite(val):
        raise ValueError(f"{field!r} must be finite")
    return max(lo, min(hi, val))


def _has_reserved_win_segment(parts):
    return any(p.split(".", 1)[0].upper() in WIN_RESERVED_DEVICE_NAMES for p in parts)


def safe_rel(rel):
    raw = str(rel).replace("\\", "/")
    if not raw or "\x00" in raw or "\r" in raw or "\n" in raw or raw.startswith("/") or (len(raw) >= 2 and raw[1] == ":"):
        raise ValueError(f"Unsafe relative path: {rel!r}")
    parts = raw.split("/")
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"Traversal not permitted: {rel!r}")
    return Path(*parts)


def resolve_under(root, rel):
    base = Path(root).resolve()
    dst = (base / safe_rel(rel)).resolve()
    dst.relative_to(base)
    return dst


def validate_oma_write_rel(rel):
    if not isinstance(rel, str) or "\x00" in rel or "\r" in rel or "\n" in rel:
        raise ValueError(f"Invalid oma_dir relative path: {rel!r}")
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    if ".." in norm or _has_reserved_win_segment(parts) or not OMA_WRITE_REL_RE.fullmatch(norm):
        raise ValueError(f"Disallowed oma_dir write path: {rel!r}")
    return norm


def validate_fc_write_rel(rel):
    if not isinstance(rel, str) or "\x00" in rel or "\r" in rel or "\n" in rel:
        raise ValueError(f"Invalid fc_dir relative path: {rel!r}")
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    if (
        ".." in norm
        or any(p in ("", ".", "..") for p in parts)
        or _has_reserved_win_segment(parts)
        or not FC_WRITE_REL_RE.fullmatch(norm)
    ):
        raise ValueError(f"Disallowed fc_dir write path: {rel!r}")
    return norm


def validate_olean_out_rel(rel):
    if not isinstance(rel, str) or "\x00" in rel or "\r" in rel or "\n" in rel:
        raise ValueError(f"Invalid olean_out_rel path: {rel!r}")
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    if (
        ".." in norm
        or any(p in ("", ".", "..") for p in parts)
        or _has_reserved_win_segment(parts)
        or not OLEAN_OUT_REL_RE.fullmatch(norm)
    ):
        raise ValueError(f"Disallowed olean_out_rel path: {rel!r}")
    return norm


def validate_extra_args(raw_args):
    if raw_args is None:
        return []
    if not isinstance(raw_args, list):
        raise ValueError("'extra_args' must be a list of allowed -D<opt>=<val> flags")
    out = []
    for arg in raw_args:
        if not isinstance(arg, str):
            raise ValueError(f"Disallowed extra_args flag: {arg!r}")
        m = EXTRA_ARG_RE.fullmatch(arg)
        if m is None or m.group(1) not in ALLOWED_EXTRA_ARG_OPTIONS:
            raise ValueError(f"Disallowed extra_args flag: {arg!r}")
        out.append(arg)
    return out


def validate_fc_module(mod):
    if not isinstance(mod, str) or not mod or mod.startswith("-") or ".." in mod or mod.endswith("."):
        raise ValueError(f"Disallowed FormalConjectures module: {mod!r}")
    if not FC_MODULE_RE.fullmatch(mod):
        raise ValueError(f"Disallowed FormalConjectures module: {mod!r}")
    clean_parts = strip_guillemets(mod).split(".")
    if any((not p) or p in (".", "..") for p in clean_parts):
        raise ValueError(f"Disallowed FormalConjectures module: {mod!r}")
    return mod


def validate_problem_id(pid):
    if (
        not isinstance(pid, str)
        or ".." in pid
        or pid.endswith(".")
        or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in pid)
        or not PROBLEM_ID_RE.fullmatch(pid)
    ):
        raise ValueError(f"Disallowed problem_id: {pid!r}")
    if pid.split(".", 1)[0].upper() in WIN_RESERVED_DEVICE_NAMES:
        raise ValueError(f"Disallowed problem_id (reserved device name): {pid!r}")
    return pid


def resolve_oma_write(oma_dir, rel):
    norm = validate_oma_write_rel(rel)
    base = Path(oma_dir).resolve()
    parts = norm.split("/")
    cur = base
    for part in parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Refusing write through symlinked directory: {cur.relative_to(base).as_posix()!r}")
    dst = resolve_under(base, norm)
    top = parts[0]
    prefix = base / top
    dst.relative_to(prefix)
    return dst


def resolve_fc_write(fc_dir, rel):
    norm = validate_fc_write_rel(rel)
    base = Path(fc_dir).resolve()
    dst = resolve_under(base, norm)
    top = norm.split("/", 1)[0]
    prefix = base / top
    if prefix.is_symlink():
        raise ValueError(f"Refusing write through symlinked directory: {top!r}")
    dst.relative_to(prefix)
    return dst


def resolve_olean_out(fc_dir, rel):
    norm = validate_olean_out_rel(rel)
    base = Path(fc_dir).resolve()
    dst = resolve_under(base, norm)
    dst.relative_to(base / ".lake" / "build" / "lib" / "lean")
    return dst


def atomic_write_bytes(path, data):
    dst = Path(path)
    if dst.is_symlink() or dst.parent.is_symlink():
        raise ValueError(f"Refusing atomic write through symlink: {dst}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    try:
        with tmp.open("wb") as f:
            f.write(data)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp, dst)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def write_if_changed(path, data):
    dst = Path(path)
    if dst.is_file() and not dst.is_symlink():
        try:
            st = dst.stat()
            if st.st_size == len(data) and dst.read_bytes() == data:
                return False
        except OSError:
            pass
    atomic_write_bytes(dst, data)
    return True


def write_oma_trace(trace_path, pre_compile_bytes, toolchain_sha256=""):
    src_sha = hashlib.sha256(pre_compile_bytes).hexdigest()
    payload = {"src_sha256": src_sha}
    tc = str(toolchain_sha256 or "").strip()
    if tc:
        payload["toolchain_sha256"] = tc
    raw = (json.dumps(payload) + "\n").encode("utf-8")
    atomic_write_bytes(trace_path, raw)
    return raw


def read_toolchain_sha256(fc_dir):
    tc_file = Path(fc_dir) / "lean-toolchain"
    if not tc_file.is_file():
        return ""
    try:
        tc_txt = tc_file.read_text(encoding="utf-8", errors="replace").strip()
        if not tc_txt:
            return ""
        return hashlib.sha256(tc_txt.encode("utf-8")).hexdigest()
    except OSError:
        return ""


def _is_lean_ident_prefix_char(ch):
    return ch.isalnum() or ch in ("_", "'", "»")


def _mask_span(text, start, end, out):
    for ch in text[start:end]:
        out.append(ch if ch in ("\n", "\r") else " ")


def _raw_string_bounds(text, pos):
    n = len(text)
    if pos < 0 or pos >= n or text[pos] != "r":
        return None
    if pos > 0 and _is_lean_ident_prefix_char(text[pos - 1]):
        return None
    j = pos + 1
    while j < n and text[j] == "#":
        j += 1
    if j >= n or text[j] != '"':
        return None
    hashes = j - (pos + 1)
    if hashes < 1:
        return None
    body_start = j + 1
    closing = '"' + ("#" * hashes)
    close_idx = text.find(closing, body_start)
    if close_idx == -1:
        return body_start, n, n
    return body_start, close_idx, close_idx + len(closing)


def match_lean_raw_string(text, pos):
    bounds = _raw_string_bounds(text, pos)
    return bounds[2] if bounds is not None else -1


def match_lean_char_literal(text, pos):
    if pos < 0 or pos >= len(text) or text[pos] != "'":
        return -1
    if pos > 0 and _is_lean_ident_prefix_char(text[pos - 1]):
        return -1
    m = LEAN_CHAR_LIT_RE.match(text, pos)
    return m.end() if m is not None else -1


def match_lean_double_quoted_string(text, pos):
    n = len(text)
    if pos < 0 or pos >= n or text[pos] != '"':
        return -1
    i = pos + 1
    while i < n:
        c = text[i]
        if c == "\\":
            i = min(n, i + 2)
            continue
        i += 1
        if c == '"':
            return i
    return n


def _consume_line_comment(text, pos, out, strip=True):
    n = len(text)
    i = pos + 2
    while i < n and text[i] not in ("\n", "\r"):
        i += 1
    if out is not None and not strip:
        out.append(text[pos:i])
    return i


def _consume_block_comment(text, pos, out, strip=True):
    n = len(text)
    i = pos + 2
    depth = 1
    had_newline = False
    while i < n and depth > 0:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "-":
            depth += 1
            i += 2
        elif ch == "-" and i + 1 < n and text[i + 1] == "/":
            depth -= 1
            i += 2
        elif ch == "\r":
            had_newline = True
            if out is not None and strip:
                if i + 1 < n and text[i + 1] == "\n":
                    out.append("\r\n")
                    i += 2
                else:
                    out.append("\r")
                    i += 1
            else:
                i += 2 if (i + 1 < n and text[i + 1] == "\n") else 1
        elif ch == "\n":
            had_newline = True
            if out is not None and strip:
                out.append("\n")
            i += 1
        else:
            i += 1
    if out is not None:
        if strip:
            if depth == 0 and not had_newline:
                out.append(" ")
        else:
            out.append(text[pos:i])
    return i


def _scan_interpolated_body(text, quote_pos, out, strip=True, mask=True):
    n = len(text)
    i = quote_pos + 1
    if out is not None:
        out.append('"')
    interp_stack = []
    brace_depth = 0
    while i < n:
        ch = text[i]
        if brace_depth == 0:
            if ch == "\\":
                end = min(n, i + 2)
                if out is not None:
                    if mask:
                        _mask_span(text, i, end, out)
                    else:
                        out.append(text[i:end])
                i = end
                continue
            if ch == "{":
                brace_depth = 1
                if out is not None:
                    out.append("{")
                i += 1
                continue
            if ch == '"':
                if out is not None:
                    out.append('"')
                i += 1
                if not interp_stack:
                    return i
                brace_depth = interp_stack.pop()
                continue
            if out is not None:
                if mask and ch not in ("\n", "\r"):
                    out.append(" ")
                else:
                    out.append(ch)
            i += 1
        else:
            if ch == "r":
                bounds = _raw_string_bounds(text, i)
                if bounds is not None:
                    body_start, close_idx, end_idx = bounds
                    if out is not None:
                        if mask:
                            out.append(text[i:body_start])
                            _mask_span(text, body_start, close_idx, out)
                            if close_idx < end_idx:
                                out.append(text[close_idx:end_idx])
                        else:
                            out.append(text[i:end_idx])
                    i = end_idx
                    continue
            if ch == "!" and i + 1 < n and text[i + 1] == '"':
                if out is not None:
                    out.append('!"')
                interp_stack.append(brace_depth)
                brace_depth = 0
                i += 2
                continue
            if ch == "\\" and i + 1 < n and text[i + 1] == '"':
                if out is not None:
                    out.append('\\"')
                i += 2
                continue
            if ch == '"':
                end_idx = match_lean_double_quoted_string(text, i)
                if out is not None:
                    if mask:
                        out.append('"')
                        has_close = end_idx > i + 1 and text[end_idx - 1] == '"'
                        body_end = end_idx - 1 if has_close else end_idx
                        if body_end > i + 1:
                            _mask_span(text, i + 1, body_end, out)
                        if has_close:
                            out.append('"')
                    else:
                        out.append(text[i:end_idx])
                i = end_idx
                continue
            if ch == "'":
                char_end = match_lean_char_literal(text, i)
                if char_end > i:
                    if out is not None:
                        out.append(text[i:char_end])
                    i = char_end
                    continue
            if ch == "«":
                gm = LEAN_GUILLEMET_RE.match(text, i)
                if gm is not None:
                    if out is not None:
                        out.append(text[i : gm.end()])
                    i = gm.end()
                    continue
            if ch == "-" and i + 1 < n and text[i + 1] == "-":
                i = _consume_line_comment(text, i, out, strip=strip)
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "-":
                i = _consume_block_comment(text, i, out, strip=strip)
                continue
            if ch == "{":
                brace_depth += 1
                if out is not None:
                    out.append("{")
                i += 1
                continue
            if ch == "}":
                brace_depth -= 1
                if out is not None:
                    out.append("}")
                i += 1
                continue
            if out is not None:
                out.append(ch)
            i += 1
    return n


def _scan_lean_text(text, strip_comments_flag=True, mask_strings=False):
    n = len(text)
    out = []
    i = 0
    while i < n:
        ch = text[i]
        if ch == "r":
            bounds = _raw_string_bounds(text, i)
            if bounds is not None:
                body_start, close_idx, end_idx = bounds
                if mask_strings:
                    out.append(text[i:body_start])
                    _mask_span(text, body_start, close_idx, out)
                    if close_idx < end_idx:
                        out.append(text[close_idx:end_idx])
                else:
                    out.append(text[i:end_idx])
                i = end_idx
                continue
        if ch == "!" and i + 1 < n and text[i + 1] == '"':
            out.append("!")
            i = _scan_interpolated_body(text, i + 1, out, strip=strip_comments_flag, mask=mask_strings)
            continue
        if ch == '"':
            end_idx = match_lean_double_quoted_string(text, i)
            if mask_strings:
                out.append('"')
                has_close = end_idx > i + 1 and text[end_idx - 1] == '"'
                body_end = end_idx - 1 if has_close else end_idx
                if body_end > i + 1:
                    _mask_span(text, i + 1, body_end, out)
                if has_close:
                    out.append('"')
            else:
                out.append(text[i:end_idx])
            i = end_idx
            continue
        if ch == "'":
            char_end = match_lean_char_literal(text, i)
            if char_end > i:
                out.append(text[i:char_end])
                i = char_end
                continue
        if ch == "«":
            gm = LEAN_GUILLEMET_RE.match(text, i)
            if gm is not None:
                out.append(text[i : gm.end()])
                i = gm.end()
                continue
        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            i = _consume_line_comment(text, i, out, strip=strip_comments_flag)
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "-":
            i = _consume_block_comment(text, i, out, strip=strip_comments_flag)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_comments(text):
    return _scan_lean_text(text, strip_comments_flag=True, mask_strings=False)


def extract_lean_imports(text):
    cleaned = _scan_lean_text(text, strip_comments_flag=True, mask_strings=True).replace("\r\n", "\n").replace("\r", "\n")
    return [m.group("mod") for m in LEAN_IMPORT_RE.finditer(cleaned)]


def extract_fc_imports(text):
    seen = []
    for mod in extract_lean_imports(text):
        mod = mod.strip()
        if not mod or not mod.startswith("FormalConjectures.") or mod in seen:
            continue
        try:
            validate_fc_module(mod)
        except ValueError:
            continue
        seen.append(mod)
    return seen


def extract_oma_imports(text):
    seen = []
    for mod in extract_lean_imports(text):
        mod = mod.strip()
        if not mod or mod in seen or not OMA_MOD_RE.fullmatch(mod):
            continue
        seen.append(mod)
    return seen


def is_tree_fresh(fc_dir, rel_lean, _visited=None):
    try:
        root = Path(fc_dir)
        raw_rel = str(rel_lean).replace("\\", "/").strip()
        if not raw_rel or "\x00" in raw_rel or raw_rel.startswith("/") or (len(raw_rel) >= 2 and raw_rel[1] == ":"):
            return False
        clean_parts = [p for p in strip_guillemets(raw_rel).split("/") if p]
        if not clean_parts or any(p in (".", "..") for p in clean_parts):
            return False
        clean = Path(*clean_parts)
        if clean.suffix != ".lean":
            clean = clean.with_suffix(".lean")
        src = root / clean
        if not src.is_file():
            alt_parts = [p for p in raw_rel.split("/") if p]
            if not any(p in (".", "..") for p in alt_parts):
                alt_rel = Path(*alt_parts)
                if alt_rel.suffix != ".lean":
                    alt_rel = alt_rel.with_suffix(".lean")
                alt_src = root / alt_rel
                if alt_src.is_file():
                    src = alt_src
        if not src.is_file():
            return False
        src_st = src.stat()
        if src_st.st_size <= 0:
            return False
        lib = root / ".lake" / "build" / "lib" / "lean"
        ol = lib / clean.with_suffix(".olean")
        tr = lib / clean.with_suffix(".trace")
        if not ol.is_file() or not tr.is_file():
            return False
        ol_st = ol.stat()
        tr_st = tr.stat()
        if ol_st.st_size <= 0 or tr_st.st_size <= 0:
            return False
        if ol_st.st_mtime_ns < src_st.st_mtime_ns or tr_st.st_mtime_ns < src_st.st_mtime_ns:
            return False
        tc_file = root / "lean-toolchain"
        if tc_file.is_file():
            tc_st = tc_file.stat()
            if ol_st.st_mtime_ns < tc_st.st_mtime_ns or tr_st.st_mtime_ns < tc_st.st_mtime_ns:
                return False
        src_bytes = src.read_bytes()
        if tr_st.st_size <= 65536:
            tr_raw = tr.read_text(encoding="utf-8", errors="replace").strip()
            if tr_raw.startswith("{"):
                try:
                    tr_meta = json.loads(tr_raw, parse_constant=_reject_json_constant)
                except Exception:
                    tr_meta = None
                if isinstance(tr_meta, dict):
                    rec_tc = tr_meta.get("toolchain_sha256")
                    if isinstance(rec_tc, str) and rec_tc.strip():
                        cur_tc = read_toolchain_sha256(root)
                        if cur_tc and rec_tc.strip() != cur_tc:
                            return False
                    rec_sha = tr_meta.get("src_sha256")
                    rec_ol_sha = tr_meta.get("olean_sha256")
                    has_src_sha = isinstance(rec_sha, str) and len(rec_sha.strip()) == 64
                    has_ol_sha = isinstance(rec_ol_sha, str) and len(rec_ol_sha.strip()) == 64
                    if not has_src_sha and not has_ol_sha:
                        return False
                    if has_src_sha and rec_sha.strip().lower() != hashlib.sha256(src_bytes).hexdigest():
                        return False
                    if has_ol_sha and rec_ol_sha.strip().lower() != hashlib.sha256(ol.read_bytes()).hexdigest():
                        return False
        visited = _visited if _visited is not None else set()
        clean_key = clean.as_posix()
        if clean_key in visited:
            return True
        visited.add(clean_key)
        src_text = src_bytes.decode("utf-8", errors="replace")
        for oma_mod in extract_oma_imports(src_text):
            dep_parts = strip_guillemets(oma_mod).split(".")
            if not dep_parts or any((not p) or p in (".", "..") for p in dep_parts):
                continue
            dep_rel = Path(*dep_parts).with_suffix(".lean")
            dep_src = root / dep_rel
            dep_ol = lib / dep_rel.with_suffix(".olean")
            if dep_src.is_file():
                if not is_tree_fresh(root, dep_rel, _visited=visited):
                    return False
                dep_src_st = dep_src.stat()
                if ol_st.st_mtime_ns < dep_src_st.st_mtime_ns or tr_st.st_mtime_ns < dep_src_st.st_mtime_ns:
                    return False
            if dep_ol.is_file():
                dep_ol_st = dep_ol.stat()
                if ol_st.st_mtime_ns < dep_ol_st.st_mtime_ns or tr_st.st_mtime_ns < dep_ol_st.st_mtime_ns:
                    return False
        for fc_mod in extract_fc_imports(src_text):
            dep_parts = strip_guillemets(fc_mod).split(".")
            if not dep_parts or any((not p) or p in (".", "..") for p in dep_parts):
                continue
            dep_rel = Path(*dep_parts).with_suffix(".lean")
            dep_src = root / dep_rel
            dep_ol = lib / dep_rel.with_suffix(".olean")
            if dep_src.is_file():
                if not dep_ol.is_file():
                    return False
                dep_src_st = dep_src.stat()
                if ol_st.st_mtime_ns < dep_src_st.st_mtime_ns or tr_st.st_mtime_ns < dep_src_st.st_mtime_ns:
                    return False
            if dep_ol.is_file():
                dep_ol_st = dep_ol.stat()
                if ol_st.st_mtime_ns < dep_ol_st.st_mtime_ns or tr_st.st_mtime_ns < dep_ol_st.st_mtime_ns:
                    return False
        return True
    except (OSError, ValueError):
        return False


def _prereq_sort_key(rel):
    norm = strip_guillemets(str(rel).replace("\\", "/"))
    if norm.startswith("OMAStatements/"):
        return (0, norm)
    if norm.startswith("OMAReductions/"):
        return (1, norm)
    if norm.startswith("oma:"):
        return (3, norm)
    return (2, norm)


def _rel_to_lean_module(rel):
    norm = str(rel).replace("\\", "/")
    if norm.endswith(".lean"):
        norm = norm[:-5]
    return strip_guillemets(".".join(p for p in norm.split("/") if p))


def order_prereq_rels(prereq_map, exclude_dependents_of=None, target_bytes=None):
    keys = [k for k in prereq_map if isinstance(k, str)]
    lean_keys = [k for k in keys if not k.startswith("oma:")]
    other_keys = [k for k in keys if k.startswith("oma:")]
    mod_to_rel = {_rel_to_lean_module(rel): rel for rel in lean_keys}
    deps_by_rel = {}
    raw_mods_by_rel = {}
    for rel in lean_keys:
        txt = prereq_map[rel].decode("utf-8", errors="replace")
        imp_mods = {strip_guillemets(m) for m in extract_oma_imports(txt)}
        raw_mods_by_rel[rel] = imp_mods
        deps_by_rel[rel] = [mod_to_rel[m] for m in imp_mods if m in mod_to_rel and mod_to_rel[m] != rel]
    excluded = set()
    if exclude_dependents_of:
        target_norm = exclude_dependents_of.replace("\\", "/")
        target_mod = _rel_to_lean_module(target_norm)
        target_clean = strip_guillemets(target_norm)
        target_is_statement = target_clean.startswith("OMAStatements/")
        target_imported_rels = set()
        if target_bytes is not None:
            t_txt = target_bytes.decode("utf-8", errors="replace")
            stack = [
                mod_to_rel[strip_guillemets(m)]
                for m in extract_oma_imports(t_txt)
                if strip_guillemets(m) in mod_to_rel
            ]
            while stack:
                cur = stack.pop()
                if cur in target_imported_rels:
                    continue
                target_imported_rels.add(cur)
                for dep in deps_by_rel.get(cur, ()):
                    if dep not in target_imported_rels:
                        stack.append(dep)
        depends_on_target = {}

        def _imports_target(rel, stack_seen):
            if rel in depends_on_target:
                return depends_on_target[rel]
            if rel in stack_seen:
                return False
            stack_seen.add(rel)
            if target_mod and target_mod in raw_mods_by_rel.get(rel, ()):
                depends_on_target[rel] = True
                return True
            for dep in deps_by_rel.get(rel, ()):
                if _imports_target(dep, stack_seen):
                    depends_on_target[rel] = True
                    return True
            depends_on_target[rel] = False
            return False

        for rel in lean_keys:
            if _imports_target(rel, set()):
                excluded.add(rel)
            elif (
                target_is_statement
                and strip_guillemets(rel.replace("\\", "/")).startswith("OMAReductions/")
                and rel not in target_imported_rels
            ):
                excluded.add(rel)
    ordered = []
    visiting = set()
    visited = set()

    def _visit(rel):
        if rel in excluded or rel in visited or rel in visiting:
            return
        visiting.add(rel)
        for dep in sorted(deps_by_rel.get(rel, ()), key=_prereq_sort_key):
            _visit(dep)
        visiting.discard(rel)
        visited.add(rel)
        ordered.append(rel)

    for rel in sorted(lean_keys, key=_prereq_sort_key):
        _visit(rel)
    ordered.extend(sorted(other_keys, key=_prereq_sort_key))
    return ordered


def _cgroup_v2_dirs():
    root = Path("/sys/fs/cgroup")
    if not root.is_dir():
        return []
    rel = ""
    try:
        for line in Path("/proc/self/cgroup").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":", 2)
            if len(parts) == 3 and parts[0] == "0":
                rel = parts[2].strip().lstrip("/")
                break
    except OSError:
        pass
    cur = (root / rel) if rel else root
    dirs = []
    if cur.is_dir():
        d = cur
        while True:
            dirs.append(d)
            if d == root or d.parent == d:
                break
            d = d.parent
    if root not in dirs:
        dirs.append(root)
    return dirs


def _cgroup_v1_dirs(controller):
    if controller == "cpu":
        roots = [Path("/sys/fs/cgroup/cpu"), Path("/sys/fs/cgroup/cpu,cpuacct")]
    elif controller == "memory":
        roots = [Path("/sys/fs/cgroup/memory")]
    else:
        roots = [Path("/sys/fs/cgroup") / controller]
    rel = ""
    try:
        for line in Path("/proc/self/cgroup").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":", 2)
            if len(parts) == 3 and controller in parts[1].split(","):
                rel = parts[2].strip().lstrip("/")
                break
    except OSError:
        pass
    dirs = []
    seen = set()
    for root in roots:
        if not root.is_dir():
            continue
        cur = (root / rel) if rel else root
        chain = []
        if cur.is_dir():
            d = cur
            while True:
                chain.append(d)
                if d == root or d.parent == d:
                    break
                d = d.parent
        if root not in chain:
            chain.append(root)
        for d in chain:
            key = os.path.realpath(str(d))
            if key not in seen:
                seen.add(key)
                dirs.append(d)
    return dirs


def _read_cgroup_stat_kb(stat_path, key):
    if not stat_path.is_file():
        return 0
    prefix = f"{key} "
    try:
        for line in stat_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith(prefix):
                return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        return 0
    return 0


def _probe_cgroup_memory_kb(host_total_kb, host_avail_kb):
    total_kb = host_total_kb
    avail_kb = host_avail_kb
    found_v2 = False
    for d in _cgroup_v2_dirs():
        max_kb = None
        high_kb = None
        mfile = d / "memory.max"
        if mfile.is_file():
            try:
                raw = mfile.read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    val = int(raw) // 1024
                    if 0 < val < host_total_kb:
                        max_kb = val
            except OSError:
                pass
        hfile = d / "memory.high"
        if hfile.is_file():
            try:
                raw = hfile.read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    val = int(raw) // 1024
                    if 0 < val < host_total_kb:
                        high_kb = val
            except OSError:
                pass
        if max_kb is None and high_kb is None:
            continue
        try:
            cur_kb = int((d / "memory.current").read_text(encoding="utf-8").strip()) // 1024
        except (OSError, ValueError):
            continue
        inact_kb = _read_cgroup_stat_kb(d / "memory.stat", "inactive_file")
        working_kb = max(0, cur_kb - inact_kb)
        if max_kb is not None:
            found_v2 = True
            total_kb = min(total_kb, max_kb)
            avail_kb = min(avail_kb, max(0, max_kb - working_kb))
        if high_kb is not None:
            found_v2 = True
            avail_kb = min(avail_kb, max(0, high_kb - working_kb))
    if found_v2:
        return total_kb, avail_kb
    for cand in _cgroup_v1_dirs("memory"):
        lim_p = cand / "memory.limit_in_bytes"
        use_p = cand / "memory.usage_in_bytes"
        if lim_p.is_file() and use_p.is_file():
            try:
                lim_kb = int(lim_p.read_text(encoding="utf-8").strip()) // 1024
                use_kb = int(use_p.read_text(encoding="utf-8").strip()) // 1024
                if 0 < lim_kb < host_total_kb:
                    inact_kb = _read_cgroup_stat_kb(cand / "memory.stat", "total_inactive_file")
                    working_kb = max(0, use_kb - inact_kb)
                    total_kb = min(total_kb, lim_kb)
                    avail_kb = min(avail_kb, max(0, lim_kb - working_kb))
            except (OSError, ValueError):
                continue
    return total_kb, avail_kb


def probe_remote_ram_gb():
    """Probe POSIX/Linux (`/proc/meminfo` + cgroups) or macOS RAM in GiB; fall back to 16.0 GiB."""
    if Path("/proc/meminfo").is_file():
        host_total_kb = 0
        host_avail_kb = 0
        try:
            for ln in Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace").splitlines():
                if ln.startswith("MemTotal:"):
                    host_total_kb = int(ln.split()[1])
                elif ln.startswith("MemAvailable:"):
                    host_avail_kb = int(ln.split()[1])
            if host_total_kb > 0:
                if host_avail_kb <= 0:
                    host_avail_kb = host_total_kb
                eff_total_kb, _ = _probe_cgroup_memory_kb(host_total_kb, host_avail_kb)
                return round(eff_total_kb / (1024.0 * 1024.0), 2)
        except Exception:
            pass
    elif sys.platform == "darwin":
        try:
            out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=3).strip()
            return round(int(out) / (1024.0 ** 3), 2)
        except Exception:
            pass
    return 16.0


def probe_remote_cpus():
    cpus = os.cpu_count() or 1
    if hasattr(os, "sched_getaffinity"):
        try:
            aff = len(os.sched_getaffinity(0))
            if aff > 0:
                cpus = min(cpus, aff)
        except OSError:
            pass
    for d in _cgroup_v2_dirs():
        cmax = d / "cpu.max"
        if cmax.is_file():
            try:
                parts = cmax.read_text(encoding="utf-8").strip().split()
                if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                    quota, period = int(parts[0]), int(parts[1])
                    if quota > 0 and period > 0:
                        cpus = min(cpus, max(1, int(math.floor(quota / period))))
            except (OSError, ValueError):
                pass
    for d in _cgroup_v1_dirs("cpu"):
        qf = d / "cpu.cfs_quota_us"
        pf = d / "cpu.cfs_period_us"
        if qf.is_file() and pf.is_file():
            try:
                quota = int(qf.read_text(encoding="utf-8").strip())
                period = int(pf.read_text(encoding="utf-8").strip())
                if quota > 0 and period > 0:
                    cpus = min(cpus, max(1, int(math.floor(quota / period))))
            except (OSError, ValueError):
                pass
    return max(1, int(cpus))


def compute_remote_slots(ram_gb, max_slots_override=None, logical_cpus=None, aggressiveness=None):
    if max_slots_override is not None and not isinstance(max_slots_override, bool):
        try:
            ov = int(max_slots_override)
            if ov > 0:
                return ov
        except (TypeError, ValueError):
            pass
    try:
        ram = float(ram_gb)
    except (TypeError, ValueError):
        return 1
    if not math.isfinite(ram) or ram <= 6.0:
        return 1
    slots = max(1, int((ram - 6.0) // 8.5))
    if logical_cpus is not None and not isinstance(logical_cpus, bool):
        try:
            cpus = int(logical_cpus)
        except (TypeError, ValueError):
            cpus = 0
        if cpus > 0:
            cpu_cap = cpus
            if isinstance(aggressiveness, str):
                frac = AGGRESSIVENESS_CPU_FRAC.get(aggressiveness.strip().lower())
                if frac is not None:
                    cpu_cap = max(1, int(math.floor(cpus * frac)))
            slots = min(slots, cpu_cap)
    return max(1, slots)


def build_env(extra=None):
    env = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if ku in SENSITIVE_ENV_EXACT or SENSITIVE_ENV_RE.search(k):
            continue
        if ku in SAFE_ENV_EXACT or ku.startswith("LC_"):
            env[k] = v
    elan_home = env.get("ELAN_HOME") or os.path.expanduser("~/.elan")
    elan_bin = os.path.join(elan_home, "bin")
    parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
    if os.path.isdir(elan_bin) and elan_bin not in parts:
        parts.insert(0, elan_bin)
    env["PATH"] = os.pathsep.join(parts)
    if extra:
        for ek, ev in extra.items():
            eku = ek.upper()
            if eku in SENSITIVE_ENV_EXACT or SENSITIVE_ENV_RE.search(ek):
                continue
            env[ek] = ev
    return env


def _read_proc_stat_entry(pid):
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen <= 0:
        return None
    fields = raw[rparen + 2 :].split()
    if len(fields) <= 21:
        return None
    try:
        state = fields[0]
        ppid = int(fields[1])
        pgrp = int(fields[2])
        starttime = fields[19]
        rss_pages = int(fields[21])
    except (ValueError, IndexError):
        return None
    return (state, ppid, pgrp, starttime, rss_pages)


def _scan_proc_stat():
    table = {}
    if not Path("/proc").is_dir():
        return table
    try:
        with os.scandir("/proc") as it:
            for ent in it:
                name = ent.name
                if not name.isdigit():
                    continue
                pid = int(name)
                parsed = _read_proc_stat_entry(pid)
                if parsed is not None:
                    table[pid] = parsed
    except OSError:
        pass
    return table


def _read_pid_pss_mb(pid, fallback_rss_pages, page_size):
    try:
        with open(f"/proc/{pid}/smaps_rollup", encoding="utf-8", errors="replace") as f:
            for ln in f:
                if ln.startswith("Pss:"):
                    return int(ln.split()[1]) / 1024.0
    except (OSError, ValueError, IndexError):
        pass
    return (fallback_rss_pages * page_size) / (1024.0 * 1024.0)


def _tree_snapshot(root_pid, prefer_pss=False):
    table = _scan_proc_stat()
    if not table:
        return [int(root_pid)], {}, set(), 0.0
    children = {}
    for pid, (_st, ppid, _pgrp, _start, _rss) in table.items():
        children.setdefault(ppid, []).append(pid)
    ordered = []
    seen = set()
    stack = [int(root_pid)]
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        ordered.append(cur)
        stack.extend(children.get(cur, ()))
    pgids = set()
    try:
        own_pgid = os.getpgrp()
    except OSError:
        own_pgid = -1
    for p in ordered:
        ent = table.get(p)
        if ent is not None and ent[2] > 1 and ent[2] != own_pgid:
            pgids.add(ent[2])
    if pgids:
        for pid, (_st, _ppid, pgrp, _start, _rss) in table.items():
            if pid not in seen and pgrp in pgids:
                seen.add(pid)
                ordered.append(pid)
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, AttributeError):
        page_size = 4096
    starts = {}
    total_mb = 0.0
    for p in ordered:
        ent = table.get(p)
        if ent is None:
            continue
        starts[p] = ent[3]
        if prefer_pss:
            total_mb += _read_pid_pss_mb(p, ent[4], page_size)
        else:
            total_mb += (ent[4] * page_size) / (1024.0 * 1024.0)
    return ordered, starts, pgids, total_mb


def _descendant_pids(root_pid):
    ordered, _starts, _pgids, _mb = _tree_snapshot(root_pid, prefer_pss=False)
    return ordered


def _tree_rss_mb(root_pid, prefer_pss=False):
    _ordered, _starts, _pgids, total_mb = _tree_snapshot(root_pid, prefer_pss=prefer_pss)
    return total_mb


def _wrap_nice(cmd, env, nice_inc):
    inc = int(nice_inc or 0)
    if inc <= 0:
        return cmd
    nice_bin = shutil.which("nice", path=env.get("PATH"))
    if nice_bin:
        return [nice_bin, "-n", str(inc), *cmd]
    return cmd


def run_watched(cmd, cwd, env, timeout_sec, orig_ppid, rss_cap_mb=0, nice_inc=0):
    eff_cmd = _wrap_nice(cmd, env, nice_inc)
    proc = subprocess.Popen(
        eff_cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    root_ent = _read_proc_stat_entry(proc.pid) if Path("/proc").is_dir() else None
    root_start = root_ent[3] if root_ent is not None else ""
    done = threading.Event()
    state_lock = threading.Lock()
    kill_reason = {"reason": "", "rss_mb": 0.0}
    deadline = time.monotonic() + max(1.0, float(timeout_sec))
    rss_limit = float(rss_cap_mb or 0)

    def _verify_pid_start(pid, expected_start):
        if not expected_start or not Path("/proc").is_dir():
            return False
        cur = _read_proc_stat_entry(pid)
        return cur is not None and cur[3] == expected_start

    def _kill_group():
        pids, starts, pgids, _mb = _tree_snapshot(proc.pid, prefer_pss=False)
        if root_start and proc.pid not in starts:
            starts[proc.pid] = root_start
        try:
            own_pgid = os.getpgrp()
        except OSError:
            own_pgid = -1
        if proc.pid > 1 and proc.pid != own_pgid:
            pgids.add(proc.pid)
        for pg in pgids:
            if pg <= 1 or pg == own_pgid:
                continue
            leader_start = starts.get(pg, "")
            if pg != proc.pid and not _verify_pid_start(pg, leader_start):
                continue
            if pg == proc.pid and root_start and not _verify_pid_start(pg, root_start):
                continue
            try:
                os.killpg(pg, signal.SIGTERM)
            except OSError:
                pass
        for p in reversed(pids):
            if p == proc.pid or _verify_pid_start(p, starts.get(p, "")):
                try:
                    os.kill(p, signal.SIGTERM)
                except OSError:
                    pass
        grace_end = time.monotonic() + 2.0
        while time.monotonic() < grace_end:
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        pids_after, starts_after, _pgids_after, _mb2 = _tree_snapshot(proc.pid, prefer_pss=False)
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        for p in reversed(list(dict.fromkeys(pids + pids_after))):
            exp = starts.get(p) or starts_after.get(p, "")
            if p == proc.pid:
                if proc.poll() is None:
                    try:
                        os.kill(p, signal.SIGKILL)
                    except OSError:
                        pass
            elif exp and _verify_pid_start(p, exp):
                try:
                    os.kill(p, signal.SIGKILL)
                except OSError:
                    pass
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass

    def _watchdog():
        def _abort(reason, rss_mb=0.0):
            with state_lock:
                if done.is_set() or proc.poll() is not None:
                    return False
                kill_reason["reason"] = reason
                if rss_mb:
                    kill_reason["rss_mb"] = rss_mb
            _kill_group()
            return True

        poll_interval = 2.0
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                _abort("TIMEOUT")
                return
            if done.wait(min(poll_interval, max(0.05, rem))):
                return
            if _caller_lost(orig_ppid):
                _abort("SSH_DISCONNECTED")
                return
            if rss_limit > 0:
                _pids, _starts, _pgids, rss = _tree_snapshot(proc.pid, prefer_pss=False)
                if rss >= 0.75 * rss_limit:
                    poll_interval = 0.5
                    _p2, _s2, _g2, pss_mb = _tree_snapshot(proc.pid, prefer_pss=True)
                    rss = pss_mb
                else:
                    poll_interval = 2.0
                if rss > rss_limit:
                    _abort("RSS_CAP_EXCEEDED", rss_mb=rss)
                    return
            if time.monotonic() >= deadline:
                _abort("TIMEOUT")
                return

    wd = threading.Thread(target=_watchdog, daemon=True)
    wd.start()
    try:
        out_b, err_b = proc.communicate()
    finally:
        with state_lock:
            done.set()
        wd.join(timeout=5.0)
    out = (out_b.decode("utf-8", errors="replace") + "\n" + err_b.decode("utf-8", errors="replace")).strip()
    rc = int(proc.returncode if proc.returncode is not None else 1)
    reason = kill_reason["reason"]
    if reason == "TIMEOUT":
        rc = 124
        out = f"COMPILE_TIMEOUT: exceeded {int(timeout_sec)}s\n{out}".strip()
    elif reason == "SSH_DISCONNECTED":
        rc = 129
        out = f"SSH_DISCONNECTED: caller vanished\n{out}".strip()
    elif reason == "RSS_CAP_EXCEEDED":
        rc = 137
        out = (
            f"RSS_CAP_EXCEEDED: {kill_reason['rss_mb']:.0f} MiB > {int(rss_limit)} MiB - "
            "killed to protect host; split or optimize kernel reduction\n"
            f"{out}"
        ).strip()
    return rc, out


def oma_root_lock_name(mod_or_rel):
    raw = strip_guillemets(str(mod_or_rel or "").strip()).replace("\\", "/")
    if not raw:
        return "oma_lake_build_global.lock"
    if raw.startswith("FormalConjectures.") or raw.startswith("FormalConjectures/"):
        return "oma_lake_build_fc.lock"
    if raw.endswith(".lean"):
        raw = raw[:-5]
    if "/" in raw:
        raw = raw.rsplit("/", 1)[-1]
    elif raw.startswith("OMAStatements."):
        raw = raw[len("OMAStatements.") :]
    elif raw.startswith("OMAReductions."):
        raw = raw[len("OMAReductions.") :]
    root = re.sub(r"^[RS]_", "", raw)
    root = re.sub(r"_R\d+.*$", "", root)
    root = re.sub(r"[^A-Za-z0-9_]", "_", root).strip("_")[:80]
    return f"oma_lake_build_{root or 'global'}.lock"


def _fsync_dir(directory):
    dir_fd = None
    try:
        dir_fd = os.open(str(directory), os.O_RDONLY)
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def _write_all_bytes(fd, data):
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("Short write (0 bytes written) to lock file")
        written += n


def _read_self_proc_start():
    if not Path("/proc").is_dir():
        return ""
    ent = _read_proc_stat_entry(os.getpid())
    return ent[3] if ent is not None else ""


def _is_flock_held(lock_path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(lock_path), flags)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except OSError:
        return True
    else:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _lake_lock_is_stale(lock_path, eff_stale_sec):
    p = Path(lock_path)
    try:
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            return False
        age = time.time() - st.st_mtime
        raw = p.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return False
    if not raw:
        return age > 15.0 and not _is_flock_held(p)
    if raw.startswith("{"):
        try:
            meta = json.loads(raw, parse_constant=_reject_json_constant)
        except Exception:
            return age > 15.0 and not _is_flock_held(p)
        if isinstance(meta, dict):
            pid = meta.get("pid")
            if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
                return True
            cur_boot = _read_boot_id()
            rec_boot = str(meta.get("boot_id") or "").strip()
            if rec_boot and cur_boot and rec_boot != cur_boot:
                return True
            if not _pid_is_alive_posix(pid):
                return True
            rec_start = str(meta.get("proc_start") or "").strip()
            if rec_start and Path("/proc").is_dir():
                proc_st = _read_proc_stat_entry(pid)
                if proc_st is not None and proc_st[3] and proc_st[3] != rec_start:
                    return True
            # Never reap an identity-verified live owner solely on wall-clock age.
            return False
    return age > 15.0 and not _is_flock_held(p)


def _open_guard_flock(guard_path, deadline, orig_ppid=None, check_caller=True):
    if guard_path.is_symlink():
        raise ValueError(f"Refusing lock guard through symlink: {guard_path}")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(guard_path), flags, 0o600)
    try:
        while True:
            if check_caller and orig_ppid is not None and _caller_lost(orig_ppid):
                raise _CallerDisconnected("SSH_DISCONNECTED: caller vanished while waiting for lock")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out waiting for {guard_path.name}")
                time.sleep(0.02)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


class GlobalLakeLock:
    """POSIX lock compatible with both flock guards and reapable `.guard` + JSON lake locks."""

    def __init__(
        self,
        lock_path,
        timeout_sec=LAKE_BUILD_LOCK_MIN_STALE_SEC,
        orig_ppid=None,
        stale_sec=LAKE_BUILD_LOCK_MIN_STALE_SEC,
        reapable=None,
    ):
        self.lock_path = Path(lock_path)
        self.timeout_sec = max(5.0, float(timeout_sec or LAKE_BUILD_LOCK_MIN_STALE_SEC))
        raw_stale = float(stale_sec or LAKE_BUILD_LOCK_MIN_STALE_SEC)
        self.stale_sec = (
            max(LAKE_BUILD_LOCK_MIN_STALE_SEC, raw_stale)
            if math.isfinite(raw_stale)
            else LAKE_BUILD_LOCK_MIN_STALE_SEC
        )
        self.orig_ppid = orig_ppid
        self.reapable = (
            self.lock_path.name.startswith("oma_lake_build")
            if reapable is None
            else bool(reapable)
        )
        self._fp = None
        self._token = ""

    def _build_payload(self):
        self._token = secrets.token_hex(16)
        meta = {
            "pid": os.getpid(),
            "boot_id": _read_boot_id(),
            "proc_start": _read_self_proc_start(),
            "token": self._token,
            "ts": round(time.time(), 3),
            "stale_sec": round(self.stale_sec, 1),
        }
        return (json.dumps(meta) + "\n").encode("utf-8")

    def _enter_reapable(self, payload, deadline):
        guard_path = self.lock_path.with_name(self.lock_path.name + ".guard")
        if guard_path.is_symlink():
            raise ValueError(f"Refusing lock guard through symlink: {guard_path}")
        excl_flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        while True:
            if self.orig_ppid is not None and _caller_lost(self.orig_ppid):
                raise _CallerDisconnected("SSH_DISCONNECTED: caller vanished while waiting for lock")
            if self.lock_path.is_symlink():
                raise ValueError(f"Refusing lock through symlink: {self.lock_path}")
            guard_fd = _open_guard_flock(guard_path, deadline, orig_ppid=self.orig_ppid, check_caller=True)
            try:
                if self.lock_path.is_symlink():
                    raise ValueError(f"Refusing lock through symlink: {self.lock_path}")
                for attempt in range(2):
                    try:
                        fd = os.open(str(self.lock_path), excl_flags, 0o600)
                    except FileExistsError:
                        if attempt > 0:
                            break
                        try:
                            st_pre = os.lstat(self.lock_path)
                        except FileNotFoundError:
                            continue
                        if stat.S_ISLNK(st_pre.st_mode):
                            raise ValueError(f"Refusing lock through symlink: {self.lock_path}")
                        if not _lake_lock_is_stale(self.lock_path, self.stale_sec):
                            break
                        try:
                            st_post = os.lstat(self.lock_path)
                        except FileNotFoundError:
                            continue
                        if stat.S_ISLNK(st_post.st_mode):
                            raise ValueError(f"Refusing lock through symlink: {self.lock_path}")
                        if (st_pre.st_ino, st_pre.st_mtime_ns) != (st_post.st_ino, st_post.st_mtime_ns):
                            break
                        try:
                            self.lock_path.unlink()
                        except FileNotFoundError:
                            pass
                        except OSError:
                            break
                        continue
                    try:
                        _write_all_bytes(fd, payload)
                        try:
                            os.fsync(fd)
                        except OSError:
                            pass
                        _fsync_dir(self.lock_path.parent)
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        self._fp = os.fdopen(fd, "r+b")
                    except BaseException:
                        if self._fp is None:
                            try:
                                os.close(fd)
                            except OSError:
                                pass
                            try:
                                self.lock_path.unlink(missing_ok=True)
                            except OSError:
                                pass
                        raise
                    return self
            finally:
                try:
                    fcntl.flock(guard_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                try:
                    os.close(guard_fd)
                except OSError:
                    pass
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"Timed out waiting for {self.lock_path.name} (stale_sec={int(self.stale_sec)})"
                )
            time.sleep(0.15)

    def _release_reapable(self, fp, guard_path, tok):
        if self.lock_path.is_symlink() or guard_path.is_symlink():
            return
        guard_fd = _open_guard_flock(guard_path, time.monotonic() + 5.0, check_caller=False)
        try:
            if self.lock_path.is_symlink():
                return
            st = os.lstat(self.lock_path)
            fd_st = os.fstat(fp.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_ino != fd_st.st_ino or st.st_dev != fd_st.st_dev:
                return
            content = self.lock_path.read_text(encoding="utf-8-sig")
            if tok and tok not in content:
                return
            parsed = json.loads(content, parse_constant=_reject_json_constant)
            if not isinstance(parsed, dict) or parsed.get("pid") != os.getpid() or isinstance(parsed.get("pid"), bool):
                return
            try:
                fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                fp.close()
            except OSError:
                pass
            self.lock_path.unlink()
            _fsync_dir(self.lock_path.parent)
        finally:
            try:
                fcntl.flock(guard_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(guard_fd)
            except OSError:
                pass

    def __enter__(self):
        _require_fcntl()
        if self.lock_path.is_symlink() or self.lock_path.parent.is_symlink():
            raise ValueError(f"Refusing lock through symlink: {self.lock_path}")
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        payload = self._build_payload()
        deadline = time.monotonic() + self.timeout_sec
        if self.reapable:
            return self._enter_reapable(payload, deadline)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(self.lock_path), flags, 0o600)
        fp = os.fdopen(fd, "r+b")
        try:
            while True:
                if self.orig_ppid is not None and _caller_lost(self.orig_ppid):
                    raise _CallerDisconnected("SSH_DISCONNECTED: caller vanished while waiting for lock")
                try:
                    fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fd_i = fp.fileno()
                    os.ftruncate(fd_i, 0)
                    os.lseek(fd_i, 0, os.SEEK_SET)
                    _write_all_bytes(fd_i, payload)
                    try:
                        os.fsync(fd_i)
                    except OSError:
                        pass
                    self._fp = fp
                    return self
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"Timed out waiting for {self.lock_path.name} (stale_sec={int(self.stale_sec)})"
                        )
                    time.sleep(0.15)
        except BaseException:
            if self._fp is None:
                fp.close()
            raise

    def __exit__(self, exc_type, exc, tb):
        if self._fp is not None:
            fp = self._fp
            tok = self._token
            self._fp = None
            self._token = ""
            try:
                if self.reapable:
                    guard_path = self.lock_path.with_name(self.lock_path.name + ".guard")
                    try:
                        self._release_reapable(fp, guard_path, tok)
                    except Exception:
                        pass
            finally:
                if not fp.closed:
                    try:
                        fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass
                    try:
                        fp.close()
                    except OSError:
                        pass


class RemoteSlotPool:
    """POSIX flock-based slot pool serialized under a shared guard flock."""

    def __init__(self, locks_dir, max_slots=3):
        self.locks_dir = Path(locks_dir)
        self.max_slots = max(1, min(64, int(max_slots or 3)))

    def _guard(self, timeout_sec=10.0, orig_ppid=None):
        self.locks_dir.mkdir(parents=True, exist_ok=True)
        gp = self.locks_dir / "slot_pool.guard"
        return _open_guard_flock(
            gp,
            time.monotonic() + max(1.0, float(timeout_sec)),
            orig_ppid=orig_ppid,
            check_caller=orig_ppid is not None,
        )

    def _release_guard(self, gfd):
        try:
            fcntl.flock(gfd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(gfd)
        except OSError:
            pass

    def _any_shipping_active_locked(self):
        if not self.locks_dir.is_dir():
            return False
        active = False
        for lp in list(self.locks_dir.glob("shipping_active_*.lock")):
            if lp.is_symlink():
                continue
            try:
                fp = lp.open("a+b")
            except OSError:
                continue
            try:
                fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                active = True
                fp.close()
                break
            else:
                try:
                    fd_st = os.fstat(fp.fileno())
                    p_st = os.stat(lp)
                    if fd_st.st_dev == p_st.st_dev and fd_st.st_ino == p_st.st_ino:
                        lp.unlink(missing_ok=True)
                except OSError:
                    pass
                try:
                    fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
                fp.close()
        return active

    def any_shipping_active(self):
        _require_fcntl()
        if not self.locks_dir.is_dir():
            return False
        gfd = self._guard(timeout_sec=10.0)
        try:
            return self._any_shipping_active_locked()
        finally:
            self._release_guard(gfd)

    def acquire_shipping_marker(self):
        _require_fcntl()
        gfd = self._guard(timeout_sec=10.0)
        try:
            lp = self.locks_dir / f"shipping_active_{os.getpid()}_{secrets.token_hex(4)}.lock"
            if lp.is_symlink():
                raise ValueError(f"Refusing shipping marker symlink: {lp}")
            fp = lp.open("a+b")
            fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return (fp, lp)
        finally:
            self._release_guard(gfd)

    def release_shipping_marker(self, handle):
        if not handle:
            return
        fp, lp = handle
        gfd = None
        try:
            gfd = self._guard(timeout_sec=10.0)
            fd_st = os.fstat(fp.fileno())
            p_st = os.stat(lp)
            if fd_st.st_dev == p_st.st_dev and fd_st.st_ino == p_st.st_ino:
                lp.unlink(missing_ok=True)
        except OSError:
            pass
        finally:
            try:
                fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                fp.close()
            except OSError:
                pass
            if gfd is not None:
                self._release_guard(gfd)

    def _slot_role_path(self, idx):
        return self.locks_dir / f"lean_slot_{idx}.role"

    def _read_slot_role(self, idx):
        rp = self._slot_role_path(idx)
        try:
            if rp.is_file() and not rp.is_symlink():
                val = rp.read_text(encoding="ascii", errors="replace").strip().lower()
                if val in ("interactive", "shipping"):
                    return val
        except OSError:
            pass
        return "interactive"

    def _write_slot_role(self, idx, role):
        rp = self._slot_role_path(idx)
        try:
            if not rp.is_symlink():
                rp.write_text(str(role), encoding="ascii")
        except OSError:
            pass
        return rp

    def try_acquire_slot(self, priority="interactive"):
        _require_fcntl()
        gfd = self._guard(timeout_sec=10.0)
        try:
            if priority != "shipping" and self._any_shipping_active_locked():
                if self.max_slots <= 1:
                    return None
                interactive_cap = max(1, self.max_slots - 1)
                held_interactive = 0
                free_indices = []
                for idx in range(self.max_slots):
                    lp = self.locks_dir / f"lean_slot_{idx}.lock"
                    if lp.is_symlink():
                        continue
                    fp = lp.open("a+b")
                    try:
                        fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        fp.close()
                        if self._read_slot_role(idx) == "interactive":
                            held_interactive += 1
                    else:
                        try:
                            fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
                        except OSError:
                            pass
                        fp.close()
                        free_indices.append(idx)
                if held_interactive >= interactive_cap:
                    return None
                indices = free_indices
            elif priority == "shipping":
                indices = range(self.max_slots - 1, -1, -1)
            else:
                indices = range(self.max_slots)

            for idx in indices:
                lp = self.locks_dir / f"lean_slot_{idx}.lock"
                if lp.is_symlink():
                    continue
                fp = lp.open("a+b")
                try:
                    fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    role_path = self._write_slot_role(idx, priority)
                    return (fp, role_path)
                except BlockingIOError:
                    fp.close()
            return None
        finally:
            self._release_guard(gfd)

    def acquire_slot_blocking(self, priority, timeout_sec, orig_ppid):
        deadline = time.monotonic() + max(5.0, float(timeout_sec))
        while True:
            if _caller_lost(orig_ppid):
                return None, "SSH_DISCONNECTED"
            h = self.try_acquire_slot(priority=priority)
            if h is not None:
                return h, ""
            if time.monotonic() >= deadline:
                return None, "SLOT_WAIT_TIMEOUT"
            time.sleep(0.25)

    def release_slot(self, handle):
        if handle is None:
            return
        fp, role_path = handle
        gfd = None
        try:
            gfd = self._guard(timeout_sec=10.0)
            if role_path is not None and not Path(role_path).is_symlink():
                Path(role_path).unlink(missing_ok=True)
        except OSError:
            pass
        finally:
            try:
                fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                fp.close()
            except OSError:
                pass
            if gfd is not None:
                self._release_guard(gfd)


def run_root_locked_build(fc_dir, lock_name, slot_pool, priority, write_fn, is_fresh_fn, build_fn, timeout_sec, orig_ppid):
    lock_file = fc_dir / ".lake" / lock_name
    deadline = time.monotonic() + max(5.0, float(timeout_sec))
    while True:
        if _caller_lost(orig_ppid):
            return 129, "SSH_DISCONNECTED: caller vanished"
        rem = deadline - time.monotonic()
        if rem <= 0:
            return 124, f"SLOT_WAIT_TIMEOUT: timed out building {lock_name}"
        try:
            with GlobalLakeLock(
                lock_file,
                timeout_sec=max(5.0, rem),
                orig_ppid=orig_ppid,
                stale_sec=max(LAKE_BUILD_LOCK_MIN_STALE_SEC, float(timeout_sec) + 300.0),
                reapable=True,
            ):
                if write_fn is not None:
                    write_fn()
                if is_fresh_fn():
                    return 0, ""
                slot_h = slot_pool.try_acquire_slot(priority=priority)
                if slot_h is not None:
                    try:
                        return build_fn()
                    finally:
                        slot_pool.release_slot(slot_h)
        except _CallerDisconnected as exc:
            return 129, str(exc)
        except TimeoutError as exc:
            return 124, f"SLOT_WAIT_TIMEOUT: {exc}"
        if time.monotonic() >= deadline:
            return 124, f"SLOT_WAIT_TIMEOUT: timed out building {lock_name}"
        time.sleep(0.25)


def ensure_fc_prereqs(fc_dir, lean_texts, lake_bin, env, timeout_sec, orig_ppid, slot_pool, priority="interactive", explicit_modules=None, rss_cap_mb=0, nice_inc=0):
    mods = []
    for mod in (explicit_modules or []):
        mval = validate_fc_module(mod)
        if mval not in mods:
            mods.append(mval)
    for txt in lean_texts:
        for mod in extract_fc_imports(txt):
            if mod not in mods:
                mods.append(mod)
    missing = [m for m in mods if not is_tree_fresh(fc_dir, Path(*strip_guillemets(m).split(".")).with_suffix(".lean"))]
    if not missing:
        return 0, ""
    for mod in missing:
        validate_fc_module(mod)
        rel = Path(*strip_guillemets(mod).split(".")).with_suffix(".lean")
        rc, out = run_root_locked_build(
            fc_dir,
            oma_root_lock_name(mod),
            slot_pool,
            priority,
            None,
            lambda r=rel: is_tree_fresh(fc_dir, r),
            lambda m_name=mod: run_watched([lake_bin, "build", m_name], fc_dir, env, timeout_sec, orig_ppid, rss_cap_mb=rss_cap_mb, nice_inc=nice_inc),
            timeout_sec,
            orig_ppid,
        )
        if rc != 0:
            return rc, out
    return 0, ""


def ensure_oma_prereqs(fc_dir, prereq_entries, lake_bin, env, threads, mem_mb, timeout_sec, orig_ppid, slot_pool, priority="interactive", rss_cap_mb=0, nice_inc=0, tc_sha=""):
    oma_entries = [(dst, rp, raw) for (dst, rp, raw) in prereq_entries if rp.parts and rp.parts[0] in ("OMAStatements", "OMAReductions")]
    if not oma_entries:
        return 0, ""
    rebuilt_mods = set()
    for dst, rel, raw in oma_entries:
        rel_str = rel.as_posix()
        mod_name = _rel_to_lean_module(rel_str)
        imp_mods = {strip_guillemets(m) for m in extract_oma_imports(raw.decode("utf-8", errors="replace"))}
        upstream_dirty = bool(imp_mods & rebuilt_mods)
        fresh_state = {"seen_fresh": False}

        def _write_one(d=dst, b=raw):
            write_if_changed(d, b)

        def _check_fresh(r=rel, dirty=upstream_dirty, fs=fresh_state):
            if dirty:
                return False
            is_f = is_tree_fresh(fc_dir, r)
            if is_f:
                fs["seen_fresh"] = True
            return is_f

        def _build_one(d=dst, rp=rel, b=raw):
            write_if_changed(d, b)
            lib_dir = fc_dir / ".lake" / "build" / "lib" / "lean"
            ol_dst = lib_dir / rp.with_suffix(".olean")
            tr_dst = lib_dir / rp.with_suffix(".trace")
            if ol_dst.is_symlink() or tr_dst.is_symlink() or ol_dst.parent.is_symlink():
                return 2, f"ERROR: refusing to write .olean/.trace through symlink for {rp}"
            ol_dst.parent.mkdir(parents=True, exist_ok=True)
            tmp_ol = ol_dst.parent / f".{ol_dst.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
            cmd = [
                lake_bin, "env", "lean",
                "-j", str(threads), "-M", str(mem_mb),
                "-DautoImplicit=true", "-DrelaxedAutoImplicit=true",
                "-o", str(tmp_ol),
                str(d),
            ]
            try:
                rc, out = run_watched(cmd, fc_dir, env, timeout_sec, orig_ppid, rss_cap_mb=rss_cap_mb, nice_inc=nice_inc)
                if rc != 0:
                    return rc, out
                if not tmp_ol.is_file() or tmp_ol.stat().st_size == 0:
                    return 1, f"ERROR: empty .olean produced for {rp}"
                os.replace(tmp_ol, ol_dst)
                write_oma_trace(tr_dst, b, toolchain_sha256=tc_sha)
                return 0, ""
            finally:
                if tmp_ol.is_file():
                    try:
                        tmp_ol.unlink()
                    except OSError:
                        pass

        rc, out = run_root_locked_build(
            fc_dir,
            oma_root_lock_name(rel_str),
            slot_pool,
            priority,
            _write_one,
            _check_fresh,
            _build_one,
            timeout_sec,
            orig_ppid,
        )
        if rc != 0:
            return rc, out
        if not fresh_state["seen_fresh"]:
            rebuilt_mods.add(mod_name)
    return 0, ""


def _read_boot_id():
    for cand in ("/proc/sys/kernel/random/boot_id",):
        try:
            txt = Path(cand).read_text(encoding="utf-8", errors="replace").strip()
            if txt:
                return txt
        except OSError:
            pass
    return ""


def _pid_is_alive_posix(pid):
    if pid <= 0:
        return False
    if hasattr(signal, "CTRL_C_EVENT"):
        # On Windows CPython, signal 0 invokes CTRL_C_EVENT instead of POSIX liveness probing.
        return pid == os.getpid()
    if Path("/proc").is_dir():
        st = _read_proc_stat_entry(pid)
        if st is None:
            return False
        if not st[0] or st[0] == "Z":
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return False
    except OSError:
        return False


def _batch_lock_is_live(lock_path, grace_sec=15.0):
    p = Path(lock_path)
    if p.is_symlink():
        return True
    if not p.exists():
        return False
    try:
        mtime = p.stat().st_mtime
        if p.is_dir():
            pid_f = p / "pid"
            if pid_f.is_file():
                mtime = max(mtime, pid_f.stat().st_mtime)
                raw = pid_f.read_text(encoding="utf-8", errors="replace").strip()
            else:
                return (time.time() - mtime) < grace_sec
        else:
            raw = p.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return True
    if not raw:
        return (time.time() - mtime) < grace_sec
    meta = None
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw, parse_constant=_reject_json_constant)
            if isinstance(parsed, dict):
                meta = parsed
        except Exception:
            return (time.time() - mtime) < grace_sec
    elif ASCII_DIGITS_RE.fullmatch(raw):
        meta = {"pid": int(raw)}
        if p.is_dir():
            for k in ("boot_id", "proc_start"):
                af = p / k
                if af.is_file():
                    try:
                        av = af.read_text(encoding="utf-8", errors="replace").strip()
                        if av:
                            meta[k] = av
                    except OSError:
                        pass
    else:
        return (time.time() - mtime) < grace_sec
    pid = meta.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    cur_boot = _read_boot_id()
    rec_boot = str(meta.get("boot_id") or "").strip()
    if rec_boot and cur_boot and rec_boot != cur_boot:
        return False
    if not _pid_is_alive_posix(pid):
        return False
    rec_start = str(meta.get("proc_start") or "").strip()
    if rec_start and Path("/proc").is_dir():
        st = _read_proc_stat_entry(pid)
        if st is not None and st[3] and st[3] != rec_start:
            return False
    return True


def _reap_dead_batch_locks(oma_dir):
    batch_dir = Path(oma_dir) / ".oma" / "batch"
    if not batch_dir.is_dir() or batch_dir.is_symlink():
        return
    for name in ("lock", "send.lock"):
        guard_path = batch_dir / f"{name}.guard"
        if guard_path.is_symlink():
            continue
        try:
            gfd = _open_guard_flock(guard_path, time.monotonic() + 1.0, check_caller=False)
        except (OSError, TimeoutError, ValueError):
            continue
        try:
            lp = batch_dir / name
            if lp.is_symlink() or not lp.exists():
                continue
            try:
                st_pre = os.lstat(lp)
            except OSError:
                continue
            if _batch_lock_is_live(lp):
                continue
            try:
                st_post = os.lstat(lp)
            except OSError:
                continue
            if (st_post.st_ino, st_post.st_mtime_ns) != (st_pre.st_ino, st_pre.st_mtime_ns):
                continue
            try:
                if lp.is_dir():
                    for fname in ("pid", "boot_id", "proc_start", "ts", "host"):
                        fp = lp / fname
                        if fp.is_file() and not fp.is_symlink():
                            fp.unlink(missing_ok=True)
                    lp.rmdir()
                else:
                    lp.unlink(missing_ok=True)
            except OSError:
                pass
        finally:
            try:
                fcntl.flock(gfd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(gfd)
            except OSError:
                pass


def _cleanup_packaged_rows(oma_dir, rows_to_remove, orig_ppid=None):
    if not rows_to_remove:
        return 0
    batch_dir = Path(oma_dir) / ".oma" / "batch"
    queue_tsv = batch_dir / "queue.tsv"
    if (
        (Path(oma_dir) / ".oma").is_symlink()
        or batch_dir.is_symlink()
        or (batch_dir / "files").is_symlink()
        or queue_tsv.is_symlink()
    ):
        raise ValueError("Refusing to clean up .oma/batch through symlink")
    if not queue_tsv.is_file():
        return 0
    exact_rows = {r.rstrip("\r\n") for r in rows_to_remove if r}
    dedup_keys = set()
    for r in exact_rows:
        parts = r.split("\t")
        if len(parts) >= 4:
            dedup_keys.add((parts[1].replace("\\", "/"), parts[2].lower(), parts[3]))
    with GlobalLakeLock(batch_dir / "lock.guard", timeout_sec=10.0, orig_ppid=orig_ppid):
        if _batch_lock_is_live(batch_dir / "lock"):
            raise RuntimeError("OMA_BATCH_LOCK_BUSY: active batch lock detected during cleanup")
        if not queue_tsv.is_file():
            return 0
        lines = [
            ln.rstrip("\r\n")
            for ln in queue_tsv.read_text(encoding="utf-8", errors="replace").splitlines()
            if ln.strip()
        ]
        kept = []
        removed_shas = set()
        kept_shas = set()
        removed = 0
        for ln in lines:
            parts = ln.split("\t")
            r_rel = parts[1].replace("\\", "/") if len(parts) >= 2 else ""
            r_sha = parts[2].strip().lower() if len(parts) >= 3 else ""
            r_tgt = parts[3] if len(parts) >= 4 else ""
            matched = ln in exact_rows or (len(parts) >= 4 and (r_rel, r_sha, r_tgt) in dedup_keys)
            if matched:
                removed += 1
                if LOWER_HEX40_RE.fullmatch(r_sha):
                    removed_shas.add(r_sha)
            else:
                kept.append(ln)
                if LOWER_HEX40_RE.fullmatch(r_sha):
                    kept_shas.add(r_sha)
        if removed > 0:
            if kept:
                atomic_write_bytes(queue_tsv, ("\n".join(kept) + "\n").encode("utf-8"))
            else:
                queue_tsv.unlink(missing_ok=True)
            files_dir = batch_dir / "files"
            for sha in removed_shas - kept_shas:
                bf = files_dir / sha
                if not bf.is_symlink():
                    bf.unlink(missing_ok=True)
        return removed


def main():
    t0 = time.monotonic()
    orig_ppid = os.getppid()
    try:
        _run_main(t0, orig_ppid)
    except ValueError as exc:
        res = {
            "exit_code": 2,
            "elapsed_sec": round(time.monotonic() - t0, 2),
            "wait_sec": 0.0,
            "output": f"ERROR: invalid request: {exc}",
            "diagnostics": [],
            "transfer_batch": None,
        }
        print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)
    except Exception as exc:
        res = {
            "exit_code": 75,
            "elapsed_sec": round(time.monotonic() - t0, 2),
            "wait_sec": 0.0,
            "output": f"REMOTE_UNAVAILABLE: remote driver failed ({type(exc).__name__}): {exc}",
            "diagnostics": [],
            "transfer_batch": None,
        }
        print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)


def _emit(res):
    print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)


def _run_main(t0, orig_ppid):
    if sys.platform == "win32" or os.name != "posix":
        _emit({
            "exit_code": 2,
            "elapsed_sec": 0.0,
            "wait_sec": 0.0,
            "output": "ERROR: SSH offload supports Linux/macOS (POSIX) targets only. Use the Paired Helper (HTTP) backend (`lts-fleet compile-worker`) on Windows machines.",
            "diagnostics": [],
            "transfer_batch": None,
        })
        return
    if fcntl is None:
        _emit({
            "exit_code": 2,
            "elapsed_sec": 0.0,
            "wait_sec": 0.0,
            "output": "ERROR: POSIX fcntl module is unavailable; refusing unsafe lockless remote execution.",
            "diagnostics": [],
            "transfer_batch": None,
        })
        return

    bundle = json.loads(PAYLOAD_JSON, parse_constant=_reject_json_constant)
    if not isinstance(bundle, dict):
        raise ValueError("Request bundle must be a JSON object")
    action = str(bundle.get("action") or "compile")
    raw_fc_dir = str(bundle.get("remote_fc_dir") or "").strip()
    if not raw_fc_dir or any(c in raw_fc_dir for c in ("\x00", "\r", "\n")):
        raise ValueError("remote_fc_dir is required and must be a valid POSIX path")
    fc_dir = Path(os.path.expanduser(raw_fc_dir)).resolve()
    oma_dir_raw = str(bundle.get("remote_oma_dir") or "").strip()
    if any(c in oma_dir_raw for c in ("\x00", "\r", "\n")):
        raise ValueError("remote_oma_dir contains invalid control characters")
    oma_dir = Path(os.path.expanduser(oma_dir_raw)).resolve() if oma_dir_raw else fc_dir.parent / "open-math-agents"

    if action == "verify_ack":
        raw_rows = bundle.get("queue_rows")
        if not isinstance(raw_rows, list) or not all(isinstance(r, str) for r in raw_rows):
            raise ValueError("'queue_rows' must be a list of strings")
        cleaned = _cleanup_packaged_rows(oma_dir, raw_rows, orig_ppid=orig_ppid)
        _emit({"exit_code": 0, "cleaned": cleaned, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": 0.0, "output": ""})
        return

    timeout_sec = clamp_int(bundle.get("timeout_sec"), 600, 30, 7200, "timeout_sec")
    slot_wait_timeout_sec = clamp_float(
        bundle.get("slot_wait_timeout_sec"),
        max(10.0, min(7200.0, float(timeout_sec))),
        10.0,
        7200.0,
        "slot_wait_timeout_sec",
    )
    aggressiveness = str(bundle.get("aggressiveness") or "max").strip().lower()
    if aggressiveness not in AGGRESSIVENESS_CPU_FRAC:
        aggressiveness = "max"
    nice_inc = AGGRESSIVENESS_NICE.get(aggressiveness, 0)
    probed_ram_gb = probe_remote_ram_gb()
    ncpu = probe_remote_cpus()
    if bundle.get("max_slots") is not None:
        max_slots = clamp_int(bundle.get("max_slots"), 1, 1, 64, "max_slots")
    else:
        max_slots = compute_remote_slots(probed_ram_gb, logical_cpus=ncpu, aggressiveness=aggressiveness)
    max_t = max(1, ncpu // max(1, max_slots))
    auto_t = min(4, max(1, max_t - 1 if max_t >= 4 else max_t))
    if bundle.get("lean_threads") is not None:
        threads = min(clamp_int(bundle.get("lean_threads"), max_t, 1, 64, "lean_threads"), max_t)
    else:
        threads = auto_t
    host_ram_mb = max(512, int(probed_ram_gb * 1024.0))
    auto_mem_mb = max(2048, min(16384, int(((max(2.0, probed_ram_gb - 4.0)) / max(1, max_slots)) * 1024.0 * 0.85)))
    auto_mem_mb = min(host_ram_mb, auto_mem_mb)
    if bundle.get("lean_memory_mb") is not None:
        mem_mb = min(host_ram_mb, clamp_int(bundle.get("lean_memory_mb"), auto_mem_mb, 512, 262144, "lean_memory_mb"))
    else:
        mem_mb = auto_mem_mb

    worker_tag = re.sub(r"[^a-zA-Z0-9_-]", "_", str(bundle.get("worker") or "").strip().lower()).strip("_")[:48]
    slot_pool = RemoteSlotPool(fc_dir / ".lake" / "locks", max_slots=max_slots)
    env = build_env({"LEAN_NUM_THREADS": str(threads)})

    tc_sha = read_toolchain_sha256(fc_dir)
    if not tc_sha:
        _emit({
            "exit_code": 2,
            "elapsed_sec": 0.0,
            "wait_sec": 0.0,
            "output": f"ERROR: remote formal-conjectures missing or empty lean-toolchain at {fc_dir}",
            "diagnostics": [],
            "transfer_batch": None,
        })
        return
    expected_tc = str(bundle.get("expected_toolchain_sha256") or "").strip()
    if expected_tc and tc_sha != expected_tc:
        _emit({
            "exit_code": 2,
            "elapsed_sec": 0.0,
            "wait_sec": 0.0,
            "output": f"ERROR: lean-toolchain mismatch (expected={expected_tc[:10]} vs remote={tc_sha[:10]})",
            "diagnostics": [],
            "transfer_batch": None,
        })
        return

    server_rss_cap = min(host_ram_mb, max(512, mem_mb + 1024))
    if "rss_cap_mb" in bundle and bundle.get("rss_cap_mb") is not None:
        req_rss = clamp_int(bundle.get("rss_cap_mb"), server_rss_cap, -1, host_ram_mb, "rss_cap_mb")
        rss_cap_mb = req_rss if req_rss > 0 else server_rss_cap
    else:
        rss_cap_mb = server_rss_cap

    if action == "compile":
        raw_prereqs = bundle.get("prereqs")
        if raw_prereqs is None:
            raw_prereqs = []
        if not isinstance(raw_prereqs, list):
            raise ValueError("'prereqs' must be a list")
        prereq_map = {}
        for pr in raw_prereqs:
            if not isinstance(pr, dict) or not isinstance(pr.get("rel"), str) or not isinstance(pr.get("b64"), str):
                raise ValueError("Each prereq must have string 'rel' and 'b64' fields")
            rel_norm = validate_fc_write_rel(pr["rel"])
            resolve_fc_write(fc_dir, rel_norm)
            try:
                raw = base64.b64decode(pr["b64"].encode("ascii"), validate=True)
            except Exception as exc:
                raise ValueError(f"Invalid base64 for prereq {rel_norm!r}: {exc}") from exc
            prereq_map[rel_norm] = raw

        target_rel = bundle.get("target_rel")
        target_b64 = bundle.get("target_b64")
        if not isinstance(target_rel, str) or not isinstance(target_b64, str):
            raise ValueError("'target_rel' and 'target_b64' must be strings")
        target_rel_norm = validate_fc_write_rel(target_rel)
        target_dst = resolve_fc_write(fc_dir, target_rel_norm)
        try:
            target_raw = base64.b64decode(target_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 target payload: {exc}") from exc

        ordered_rels = order_prereq_rels(
            prereq_map,
            exclude_dependents_of=target_rel_norm,
            target_bytes=target_raw,
        )
        prepared_prereqs = [(resolve_fc_write(fc_dir, rel_n), safe_rel(rel_n), prereq_map[rel_n]) for rel_n in ordered_rels]

        extra_args = validate_extra_args(bundle.get("extra_args"))
        max_hb = clamp_int(bundle.get("max_heartbeats"), 0, 0, 100000000, "max_heartbeats")
        raw_modules = bundle.get("modules")
        if raw_modules is None:
            explicit_modules = []
        elif not isinstance(raw_modules, list):
            raise ValueError("'modules' must be a list")
        else:
            explicit_modules = [validate_fc_module(m) for m in raw_modules]

        olean_out_rel = bundle.get("olean_out_rel")
        ol_dst = None
        if olean_out_rel is not None:
            if not isinstance(olean_out_rel, str):
                raise ValueError("'olean_out_rel' must be a string or null")
            if olean_out_rel:
                ol_dst = resolve_olean_out(fc_dir, olean_out_rel)

        if not ((fc_dir / "lakefile.toml").is_file() or (fc_dir / "lakefile.lean").is_file()):
            _emit({"exit_code": 2, "elapsed_sec": 0.0, "wait_sec": 0.0, "output": f"ERROR: remote formal-conjectures missing Lake manifest at {fc_dir}", "diagnostics": []})
            return
        lake_bin = shutil.which("lake", path=env.get("PATH"))
        if not lake_bin:
            _emit({"exit_code": 127, "elapsed_sec": 0.0, "wait_sec": 0.0, "output": "ERROR: remote `lake` binary not found", "diagnostics": []})
            return

        worker_lock_ctx = (
            GlobalLakeLock(
                fc_dir / ".lake" / "locks" / f"lean_fast_worker_{worker_tag}.lock",
                timeout_sec=slot_wait_timeout_sec,
                orig_ppid=orig_ppid,
            )
            if worker_tag
            else None
        )
        try:
            if worker_lock_ctx is not None:
                worker_lock_ctx.__enter__()
        except _CallerDisconnected as exc:
            _emit({"exit_code": 129, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": 0.0, "output": str(exc), "diagnostics": []})
            return
        except TimeoutError as exc:
            _emit({"exit_code": 124, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": 0.0, "output": f"SLOT_WAIT_TIMEOUT: {exc}", "diagnostics": []})
            return
        try:
            lean_texts = [raw.decode("utf-8", errors="replace") for (_d, _rp, raw) in prepared_prereqs]
            lean_texts.append(target_raw.decode("utf-8", errors="replace"))

            fc_rc, fc_out = ensure_fc_prereqs(
                fc_dir,
                lean_texts,
                lake_bin,
                env,
                timeout_sec,
                orig_ppid,
                slot_pool,
                priority="interactive",
                explicit_modules=explicit_modules,
                rss_cap_mb=rss_cap_mb,
                nice_inc=nice_inc,
            )
            if fc_rc != 0:
                diags = [ln for ln in fc_out.splitlines() if DIAG_RE.search(ln)]
                _emit({"exit_code": fc_rc, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": 0.0, "output": fc_out, "diagnostics": diags})
                return

            oma_rc, oma_out = ensure_oma_prereqs(
                fc_dir,
                prepared_prereqs,
                lake_bin,
                env,
                threads,
                mem_mb,
                timeout_sec,
                orig_ppid,
                slot_pool,
                priority="interactive",
                rss_cap_mb=rss_cap_mb,
                nice_inc=nice_inc,
                tc_sha=tc_sha,
            )
            if oma_rc != 0:
                diags = [ln for ln in oma_out.splitlines() if DIAG_RE.search(ln)]
                _emit({"exit_code": oma_rc, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": 0.0, "output": oma_out, "diagnostics": diags})
                return

            if ol_dst is not None and (ol_dst.is_symlink() or ol_dst.with_suffix(".trace").is_symlink() or ol_dst.parent.is_symlink()):
                _emit({"exit_code": 2, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": 0.0, "output": f"ERROR: refusing to write .olean/.trace through symlink for {ol_dst.name}", "diagnostics": []})
                return

            cmd = [lake_bin, "env", "lean", "-j", str(threads), "-M", str(mem_mb)]
            if max_hb > 0:
                cmd.append(f"-DmaxHeartbeats={max_hb}")
            cmd.extend(extra_args)
            tmp_ol = None
            if ol_dst is not None:
                ol_dst.parent.mkdir(parents=True, exist_ok=True)
                tmp_ol = ol_dst.parent / f".{ol_dst.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
                cmd.extend(["-o", str(tmp_ol)])
            cmd.append(str(target_dst))

            state = {"olean_b64": None, "trace_b64": None, "olean_omitted_reason": None, "wait_sec": 0.0}
            wait_t0 = time.monotonic()

            def _compile_target():
                nonlocal tmp_ol
                state["wait_sec"] = round(max(0.0, time.monotonic() - wait_t0), 2)
                write_if_changed(target_dst, target_raw)
                rc_i, out_i = run_watched(cmd, fc_dir, env, timeout_sec, orig_ppid, rss_cap_mb=rss_cap_mb, nice_inc=nice_inc)
                if rc_i == 0 and tmp_ol is not None and ol_dst is not None:
                    if tmp_ol.is_file() and tmp_ol.stat().st_size > 0:
                        os.replace(tmp_ol, ol_dst)
                        tmp_ol = None
                        tr_dst = ol_dst.with_suffix(".trace")
                        tr_raw = write_oma_trace(tr_dst, target_raw, toolchain_sha256=tc_sha)
                        ol_bytes = ol_dst.read_bytes()
                        if len(ol_bytes) > MAX_OLEAN_TRANSFER_BYTES:
                            state["olean_omitted_reason"] = (
                                f".olean artifact size ({len(ol_bytes)} bytes) exceeds transfer cap "
                                f"({MAX_OLEAN_TRANSFER_BYTES} bytes)"
                            )
                            return 1, f"ERROR: {state['olean_omitted_reason']}\n{out_i}".strip()
                        state["olean_b64"] = base64.b64encode(ol_bytes).decode("ascii")
                        if len(tr_raw) <= MAX_TRACE_TRANSFER_BYTES:
                            state["trace_b64"] = base64.b64encode(tr_raw).decode("ascii")
                    else:
                        return 1, f"ERROR: Lean exited 0 but produced empty .olean for {ol_dst.name}\n{out_i}".strip()
                return rc_i, out_i

            try:
                rc, out = run_root_locked_build(
                    fc_dir,
                    oma_root_lock_name(target_rel_norm),
                    slot_pool,
                    "interactive",
                    lambda: write_if_changed(target_dst, target_raw),
                    lambda: False,
                    _compile_target,
                    max(float(slot_wait_timeout_sec), float(timeout_sec)),
                    orig_ppid,
                )
            finally:
                if tmp_ol is not None and tmp_ol.is_file():
                    try:
                        tmp_ol.unlink()
                    except OSError:
                        pass
            wait_sec = state["wait_sec"] or (
                round(max(0.0, time.monotonic() - wait_t0), 2) if rc in (124, 129) else 0.0
            )

            diags = [ln for ln in out.splitlines() if DIAG_RE.search(ln)]
            res = {
                "exit_code": rc,
                "elapsed_sec": round(time.monotonic() - t0, 2),
                "wait_sec": wait_sec,
                "output": out,
                "diagnostics": diags,
                "os": sys.platform,
                "arch": platform.machine(),
                "toolchain_sha256": tc_sha,
            }
            if state["olean_b64"] is not None:
                res["olean_b64"] = state["olean_b64"]
            if state["trace_b64"] is not None:
                res["trace_b64"] = state["trace_b64"]
            if state["olean_omitted_reason"] is not None:
                res["olean_omitted_reason"] = state["olean_omitted_reason"]
            _emit(res)
            return
        finally:
            if worker_lock_ctx is not None:
                worker_lock_ctx.__exit__(None, None, None)

    if action == "verify":
        raw_prereqs = bundle.get("prereqs")
        if raw_prereqs is None:
            raw_prereqs = []
        if not isinstance(raw_prereqs, list):
            raise ValueError("'prereqs' must be a list")
        prepared_prereqs = []
        for pr in raw_prereqs:
            if not isinstance(pr, dict) or not isinstance(pr.get("rel"), str) or not isinstance(pr.get("b64"), str):
                raise ValueError("Invalid prereq entry in verify payload")
            rel = pr["rel"]
            is_fc = not rel.startswith("oma:")
            dst = resolve_oma_write(oma_dir, rel[4:]) if not is_fc else resolve_fc_write(fc_dir, rel)
            try:
                raw = base64.b64decode(pr["b64"].encode("ascii"), validate=True)
            except Exception as exc:
                raise ValueError(f"Invalid base64 for prereq {rel!r}: {exc}") from exc
            prepared_prereqs.append((rel, dst, raw, is_fc))

        target_rel = bundle.get("target_rel")
        target_b64 = bundle.get("target_b64")
        if not isinstance(target_rel, str) or not isinstance(target_b64, str):
            raise ValueError("'target_rel' and 'target_b64' must be strings")
        problem_id = validate_problem_id(bundle.get("problem_id"))
        target_rel_norm = target_rel.replace("\\", "/")
        allowed_verify_rels = {f"proofs/{problem_id}.lean", f"reductions/{problem_id}.lean"}
        if target_rel_norm not in allowed_verify_rels:
            raise ValueError(f"target_rel {target_rel!r} does not match problem_id {problem_id!r}")
        target_dst = resolve_oma_write(oma_dir, target_rel_norm)
        try:
            target_raw = base64.b64decode(target_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 target payload: {exc}") from exc

        oma_sh = oma_dir / "tools" / "oma.sh"
        if not oma_sh.is_file():
            _emit({"exit_code": 2, "elapsed_sec": 0.0, "wait_sec": 0.0, "output": f"ERROR: remote tools/oma.sh not found at {oma_sh}", "transfer_batch": None})
            return
        bash_bin = shutil.which("bash", path=env.get("PATH"))
        if not bash_bin:
            _emit({"exit_code": 127, "elapsed_sec": 0.0, "wait_sec": 0.0, "output": "ERROR: remote `bash` not found", "transfer_batch": None})
            return

        if (oma_dir / ".oma").is_symlink():
            raise ValueError("Refusing to verify through symlinked .oma directory")

        check_only = bool(bundle.get("check_only", False))
        oma_action = "check" if check_only else "submit"
        extra_verify_env = {
            "OMA_FC": str(fc_dir),
            "OMA_BATCH": "1",
            "OMA_BATCH_MAX": "999999",
            "OMA_BATCH_MINUTES": "999999",
            "OMA_FIRST_SEND": "0",
            "LEAN_NUM_THREADS": str(threads),
        }
        sandbox_opt = str(bundle.get("remote_oma_sandbox") or "").strip().lower()
        if sandbox_opt in ("on", "off", "auto"):
            extra_verify_env["OMA_SANDBOX"] = sandbox_opt
        verify_env = build_env(extra_verify_env)

        default_verify_rss = min(host_ram_mb, max(mem_mb + 2048, CI_MEMORY_CEILING_MB))
        raw_verify_rss = bundle.get("verify_rss_cap_mb")
        if raw_verify_rss is not None:
            req_vrss = clamp_int(raw_verify_rss, default_verify_rss, -1, host_ram_mb, "verify_rss_cap_mb")
            verify_rss_cap_mb = req_vrss if req_vrss > 0 else default_verify_rss
        else:
            verify_rss_cap_mb = default_verify_rss

        remote_git_raw = str(bundle.get("remote_git_bin") or "").strip()
        if remote_git_raw and (
            remote_git_raw.startswith("-")
            or any(ord(c) < 32 or ord(c) == 127 or c in ";|&`$<>\x00\"'!*?^%{}" for c in remote_git_raw)
        ):
            raise ValueError(f"Disallowed remote_git_bin: {remote_git_raw!r}")
        git_bin = remote_git_raw or shutil.which("git", path=env.get("PATH")) or "git"

        fc_prereq_map = {rel: raw for rel, _dst, raw, is_fc in prepared_prereqs if is_fc}
        fc_order = {r: idx for idx, r in enumerate(order_prereq_rels(fc_prereq_map))}
        prepared_prereqs.sort(
            key=lambda item: (0, fc_order.get(item[0], len(fc_order))) if item[3] else (1, 0)
        )

        verify_lock_path = oma_dir / ".oma" / "verify.lock"
        try:
            with GlobalLakeLock(
                verify_lock_path,
                timeout_sec=max(120.0, float(slot_wait_timeout_sec)),
                orig_ppid=orig_ppid,
            ):
                for rel, dst, raw, is_fc in prepared_prereqs:
                    if is_fc:
                        with GlobalLakeLock(
                            fc_dir / ".lake" / oma_root_lock_name(rel),
                            timeout_sec=max(120.0, float(slot_wait_timeout_sec)),
                            orig_ppid=orig_ppid,
                            reapable=True,
                        ):
                            write_if_changed(dst, raw)
                    else:
                        write_if_changed(dst, raw)
                        if rel.startswith("oma:statements/") and (oma_dir / ".git").exists():
                            rel_oma = rel[len("oma:"):]
                            try:
                                g_env = {**env, "GIT_NO_LAZY_FETCH": "1"}
                                ls_r = subprocess.run(
                                    [git_bin, "-C", str(oma_dir), "-c", "core.sparseCheckout=false", "ls-files", "--error-unmatch", "--", rel_oma],
                                    capture_output=True, text=True, env=g_env, timeout=10,
                                )
                                if ls_r.returncode != 0:
                                    add_r = subprocess.run(
                                        [git_bin, "-C", str(oma_dir), "add", "--sparse", "--", rel_oma],
                                        capture_output=True, text=True, env=g_env, timeout=10,
                                    )
                                    if add_r.returncode != 0:
                                        subprocess.run(
                                            [git_bin, "-C", str(oma_dir), "add", "--", rel_oma],
                                            capture_output=True, text=True, env=g_env, timeout=10,
                                        )
                            except Exception:
                                pass
                write_if_changed(target_dst, target_raw)
                cat_gz_b64 = bundle.get("catalog_gz_b64")
                if isinstance(cat_gz_b64, str) and cat_gz_b64:
                    cat_dir = oma_dir / "data"
                    cat_dst = cat_dir / "catalog.json"
                    if cat_dir.is_symlink() or cat_dst.is_symlink():
                        raise ValueError("Refusing to sync catalog.json through symlink")
                    want_cat_sha = str(bundle.get("catalog_sha256") or "").strip().lower()
                    cur_cat_sha = ""
                    if cat_dst.is_file():
                        try:
                            cur_cat_sha = hashlib.sha256(cat_dst.read_bytes()).hexdigest().lower()
                        except OSError:
                            cur_cat_sha = ""
                    if not (want_cat_sha and cur_cat_sha == want_cat_sha):
                        raw_cat_gz = base64.b64decode(cat_gz_b64.encode("ascii"), validate=True)
                        decomp = zlib.decompressobj()
                        cat_raw = decomp.decompress(raw_cat_gz, 16 * 1024 * 1024 + 1)
                        if len(cat_raw) > 16 * 1024 * 1024 or decomp.unconsumed_tail:
                            raise ValueError("catalog.json exceeds 16 MiB decompressed limit")
                        if want_cat_sha:
                            if not HEX64_LOWER_RE.fullmatch(want_cat_sha):
                                raise ValueError("invalid catalog_sha256 format")
                            if hashlib.sha256(cat_raw).hexdigest().lower() != want_cat_sha:
                                raise ValueError("catalog.json sha256 mismatch")
                        cat_decoded = cat_raw.decode("utf-8")
                        _check_json_nesting_depth(cat_decoded)
                        cat_obj = json.loads(cat_decoded, parse_constant=_reject_json_constant)
                        if not isinstance(cat_obj, dict) or "problems" not in cat_obj:
                            raise ValueError("catalog.json must be a JSON object containing 'problems'")
                        write_if_changed(cat_dst, cat_raw)
                raw_data_files = bundle.get("data_files")
                if raw_data_files is not None:
                    if not isinstance(raw_data_files, list):
                        raise ValueError("data_files must be a list")
                    data_dir = oma_dir / "data"
                    if oma_dir.is_symlink() or data_dir.is_symlink():
                        raise ValueError("Refusing to sync data_files through symlink")
                    for idx, df_entry in enumerate(raw_data_files):
                        if not isinstance(df_entry, dict):
                            raise ValueError(f"data_files[{idx}] must be an object")
                        df_name = df_entry.get("name")
                        if not isinstance(df_name, str) or df_name not in VERIFY_DATA_FILE_SPEC:
                            raise ValueError(f"disallowed data_files[{idx}] name: {df_name!r}")
                        df_req_key, df_max_raw, df_expected_enc = VERIFY_DATA_FILE_SPEC[df_name]
                        if df_entry.get("encoding") != df_expected_enc:
                            raise ValueError(f"invalid encoding for {df_name}")
                        df_b64 = df_entry.get("b64")
                        if not isinstance(df_b64, str) or not df_b64:
                            raise ValueError(f"missing b64 payload for {df_name}")
                        df_want_sha_raw = df_entry.get("sha256")
                        df_want_sha = ""
                        if df_want_sha_raw is not None:
                            if not isinstance(df_want_sha_raw, str):
                                raise ValueError(f"invalid sha256 for {df_name}")
                            df_want_sha = df_want_sha_raw.strip().lower()
                            if df_want_sha and not HEX64_LOWER_RE.fullmatch(df_want_sha):
                                raise ValueError(f"invalid sha256 format for {df_name}")
                        df_dst = data_dir / df_name
                        if df_dst.is_symlink():
                            raise ValueError(f"Refusing to sync {df_name} through symlink")
                        if df_want_sha and df_dst.is_file():
                            try:
                                cur_df_sha = hashlib.sha256(df_dst.read_bytes()).hexdigest().lower()
                            except OSError:
                                cur_df_sha = ""
                            if cur_df_sha == df_want_sha:
                                continue
                        df_payload = base64.b64decode(df_b64.encode("ascii"), validate=True)
                        if df_expected_enc == "zlib":
                            df_decomp = zlib.decompressobj()
                            df_raw = df_decomp.decompress(df_payload, df_max_raw + 1)
                            if len(df_raw) > df_max_raw or df_decomp.unconsumed_tail:
                                raise ValueError(f"{df_name} exceeds {df_max_raw} byte decompressed limit")
                            if df_want_sha and hashlib.sha256(df_raw).hexdigest().lower() != df_want_sha:
                                raise ValueError(f"sha256 mismatch for {df_name}")
                            df_decoded = df_raw.decode("utf-8")
                            _check_json_nesting_depth(df_decoded)
                            df_obj = json.loads(df_decoded, parse_constant=_reject_json_constant)
                            if not isinstance(df_obj, dict) or (df_req_key is not None and df_req_key not in df_obj):
                                raise ValueError(f"{df_name} must be a JSON object" + (f" containing {df_req_key!r}" if df_req_key else ""))
                        else:
                            if len(df_payload) > df_max_raw:
                                raise ValueError(f"{df_name} exceeds {df_max_raw} byte limit")
                            if not df_payload.startswith(b"\x1f\x8b"):
                                raise ValueError(f"{df_name} is not a gzip stream")
                            df_raw = df_payload
                            if df_want_sha and hashlib.sha256(df_raw).hexdigest().lower() != df_want_sha:
                                raise ValueError(f"sha256 mismatch for {df_name}")
                            with gzip.GzipFile(fileobj=io.BytesIO(df_raw)) as df_gz:
                                df_unpacked = df_gz.read(64 * 1024 * 1024 + 1)
                            if len(df_unpacked) > 64 * 1024 * 1024:
                                raise ValueError(f"{df_name} exceeds 64 MiB decompressed validation limit")
                            df_unpacked_s = df_unpacked.decode("utf-8")
                            _check_json_nesting_depth(df_unpacked_s)
                            df_obj = json.loads(df_unpacked_s, parse_constant=_reject_json_constant)
                            if not isinstance(df_obj, dict) or (df_req_key is not None and df_req_key not in df_obj):
                                raise ValueError(f"{df_name} must be a JSON object" + (f" containing {df_req_key!r}" if df_req_key else ""))
                        data_dir.mkdir(parents=True, exist_ok=True)
                        write_if_changed(df_dst, df_raw)
                _reap_dead_batch_locks(oma_dir)

                queue_tsv = oma_dir / ".oma" / "batch" / "queue.tsv"
                pre_lines = set()
                if queue_tsv.is_file() and not queue_tsv.is_symlink():
                    try:
                        pre_lines = {ln.rstrip("\r\n") for ln in queue_tsv.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()}
                    except OSError:
                        pass

                verdict_path = oma_dir / ".oma" / "verdict.json"
                if check_only:
                    try:
                        if not verdict_path.is_symlink():
                            verdict_path.unlink(missing_ok=True)
                    except OSError:
                        pass

                ship_marker = slot_pool.acquire_shipping_marker()
                slot_h = None
                wait_sec = 0.0
                try:
                    wait_t0 = time.monotonic()
                    slot_h, slot_err = slot_pool.acquire_slot_blocking("shipping", slot_wait_timeout_sec, orig_ppid)
                    wait_sec = round(time.monotonic() - wait_t0, 2)
                    if slot_err:
                        err_rc = 129 if slot_err == "SSH_DISCONNECTED" else 124
                        _emit({"exit_code": err_rc, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": wait_sec, "output": f"{slot_err}: could not acquire remote shipping slot", "transfer_batch": None})
                        return
                    rc, out = run_watched(
                        [bash_bin, str(oma_sh), oma_action, problem_id],
                        oma_dir,
                        verify_env,
                        timeout_sec,
                        orig_ppid,
                        rss_cap_mb=verify_rss_cap_mb,
                    )
                finally:
                    slot_pool.release_slot(slot_h)
                    slot_pool.release_shipping_marker(ship_marker)

                if check_only and rc == 0:
                    v_err = ""
                    if verdict_path.is_file() and not verdict_path.is_symlink():
                        try:
                            vobj = json.loads(
                                verdict_path.read_text(encoding="utf-8", errors="replace"),
                                parse_constant=_reject_json_constant,
                            )
                            if not isinstance(vobj, dict):
                                v_err = "VERDICT_MISMATCH: .oma/verdict.json is not a JSON object"
                            else:
                                got_file = str(vobj.get("file") or "").replace("\\", "/")
                                got_verdict = str(vobj.get("verdict") or "")
                                if got_file != target_rel_norm or got_verdict != "accepted":
                                    v_err = f"VERDICT_MISMATCH: file={got_file!r} expected={target_rel_norm!r} verdict={got_verdict!r}"
                        except Exception as exc:
                            v_err = f"VERDICT_MISMATCH: invalid JSON in .oma/verdict.json ({exc})"
                    else:
                        try:
                            oma_txt = oma_sh.read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            oma_txt = ""
                        if "verdict.json" in oma_txt:
                            v_err = "VERDICT_MISSING: oma.sh check exited 0 without writing .oma/verdict.json"
                    if v_err:
                        rc = 2
                        out = f"{v_err}\n{out}".strip()

                transfer_batch = None
                if rc == 0 and not check_only:
                    new_rows = []
                    blobs = {}
                    dropped_missing_blob = 0
                    batch_dir = oma_dir / ".oma" / "batch"

                    def _read_blob_b64(sha):
                        bf = batch_dir / "files" / sha
                        if bf.is_file() and not bf.is_symlink():
                            try:
                                return base64.b64encode(bf.read_bytes()).decode("ascii")
                            except OSError:
                                return None
                        if (oma_dir / ".git").exists():
                            gp = subprocess.run(
                                [git_bin, "-C", str(oma_dir), "cat-file", "blob", sha],
                                env=verify_env,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                timeout=15,
                                check=False,
                            )
                            if gp.returncode == 0:
                                return base64.b64encode(gp.stdout).decode("ascii")
                        return None

                    if queue_tsv.is_file() and not queue_tsv.is_symlink():
                        try:
                            all_lines = [ln.rstrip("\r\n") for ln in queue_tsv.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
                        except OSError:
                            all_lines = []
                        for clean in all_lines:
                            if clean in pre_lines:
                                continue
                            cols = clean.split("\t")
                            if len(cols) != 5:
                                continue
                            if cols[1].replace("\\", "/") != target_rel_norm:
                                continue
                            if not HEX40_RE.fullmatch(cols[2].strip()):
                                continue
                            sha = cols[2].strip().lower()
                            b64 = _read_blob_b64(sha)
                            if b64 is None:
                                dropped_missing_blob += 1
                                continue
                            new_rows.append(clean)
                            blobs[sha] = b64
                        if not new_rows and re.search(r"\balready queued\b", out, re.I):
                            for clean in reversed(all_lines):
                                cols = clean.split("\t")
                                if len(cols) == 5 and cols[1].replace("\\", "/") == target_rel_norm and HEX40_RE.fullmatch(cols[2].strip()):
                                    sha = cols[2].strip().lower()
                                    b64 = _read_blob_b64(sha)
                                    if b64 is not None:
                                        new_rows.append(clean)
                                        blobs[sha] = b64
                                        break
                                    dropped_missing_blob += 1
                    if dropped_missing_blob > 0:
                        rc = 1
                        out = (
                            f"ERROR: TRANSFER_BATCH_MISSING_BLOB: {dropped_missing_blob} matching queue row(s) "
                            f"for {target_rel_norm} had no readable blob\n{out}"
                        ).strip()
                    elif not new_rows:
                        rc = 1
                        out = (
                            f"ERROR: TRANSFER_BATCH_EMPTY: oma.sh submit exited 0 without producing "
                            f"a queue row for {target_rel_norm}\n{out}"
                        ).strip()
                    else:
                        # Defer remote queue row cleanup until client sends verify_ack.
                        transfer_batch = {
                            "problem_id": problem_id,
                            "blobs": blobs,
                            "queue_rows": new_rows,
                        }
        except _CallerDisconnected as exc:
            _emit({"exit_code": 129, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": 0.0, "output": str(exc), "transfer_batch": None})
            return
        except TimeoutError as exc:
            _emit({"exit_code": 124, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": 0.0, "output": f"SLOT_WAIT_TIMEOUT: {exc}", "transfer_batch": None})
            return

        _emit({
            "exit_code": rc,
            "elapsed_sec": round(time.monotonic() - t0, 2),
            "wait_sec": wait_sec,
            "output": out,
            "transfer_batch": transfer_batch,
        })
        return

    _emit({"exit_code": 2, "elapsed_sec": 0.0, "wait_sec": 0.0, "output": f"ERROR: unsupported remote action {action!r}"})


if __name__ == "__main__":
    main()
'''

_REMOTE_HEALTH_PROBE = r'''
import hashlib, json, math, os, platform, shutil, subprocess, sys
from pathlib import Path

try:
    import fcntl
except ImportError:
    fcntl = None

SENTINEL = "__LTS_HEALTH_RESULT__"

def _emit(obj):
    print(SENTINEL + json.dumps(obj, allow_nan=False), flush=True)

if sys.platform == "win32" or os.name != "posix":
    _emit({"ok": False, "os": sys.platform, "arch": platform.machine(), "error": "SSH offload supports Linux/macOS (POSIX) targets only."})
    raise SystemExit(0)

raw_fc = globals().get("REMOTE_FC_DIR")
if raw_fc is None:
    raw_fc = sys.argv[1] if len(sys.argv) > 1 else ""
raw_fc = str(raw_fc or "").strip()
if not raw_fc or any(c in raw_fc for c in ("\x00", "\r", "\n")):
    _emit({
        "lake": False,
        "fc_ok": False,
        "toolchain_sha256": "",
        "toolchain_present": False,
        "ram_gb": 16.0,
        "cores": 1,
        "os": sys.platform,
        "arch": platform.machine(),
        "active_slots": 0,
        "fcntl_ok": fcntl is not None,
        "error": "remote_fc_dir is empty or invalid",
    })
    raise SystemExit(0)

fc_dir = Path(os.path.expanduser(raw_fc)).resolve()
env_path = os.environ.get("PATH", "")
elan_bin = os.path.join(os.environ.get("ELAN_HOME") or os.path.expanduser("~/.elan"), "bin")
if os.path.isdir(elan_bin):
    env_path = elan_bin + os.pathsep + env_path
lake = shutil.which("lake", path=env_path)
fc_ok = fc_dir.is_dir() and ((fc_dir / "lakefile.toml").is_file() or (fc_dir / "lakefile.lean").is_file())
tc_sha = ""
tc_file = fc_dir / "lean-toolchain"
if tc_file.is_file():
    tc_txt = tc_file.read_text(encoding="utf-8", errors="replace").strip()
    if tc_txt:
        tc_sha = hashlib.sha256(tc_txt.encode("utf-8")).hexdigest()

def _cgroup_v2_dirs():
    root = Path("/sys/fs/cgroup")
    if not root.is_dir():
        return []
    rel = ""
    try:
        for line in Path("/proc/self/cgroup").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":", 2)
            if len(parts) == 3 and parts[0] == "0":
                rel = parts[2].strip().lstrip("/")
                break
    except OSError:
        pass
    cur = (root / rel) if rel else root
    dirs = []
    if cur.is_dir():
        d = cur
        while True:
            dirs.append(d)
            if d == root or d.parent == d:
                break
            d = d.parent
    if root not in dirs:
        dirs.append(root)
    return dirs

def _cgroup_v1_dirs(controller):
    roots = [Path("/sys/fs/cgroup/cpu"), Path("/sys/fs/cgroup/cpu,cpuacct")] if controller == "cpu" else [Path("/sys/fs/cgroup/memory")]
    rel = ""
    try:
        for line in Path("/proc/self/cgroup").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":", 2)
            if len(parts) == 3 and controller in parts[1].split(","):
                rel = parts[2].strip().lstrip("/")
                break
    except OSError:
        pass
    dirs, seen = [], set()
    for root in roots:
        if not root.is_dir():
            continue
        cur = (root / rel) if rel else root
        chain = []
        if cur.is_dir():
            d = cur
            while True:
                chain.append(d)
                if d == root or d.parent == d:
                    break
                d = d.parent
        if root not in chain:
            chain.append(root)
        for d in chain:
            k = os.path.realpath(str(d))
            if k not in seen:
                seen.add(k)
                dirs.append(d)
    return dirs

# Default to 16.0 GiB if POSIX /proc/meminfo or macOS sysctl RAM probe is unavailable.
ram_gb = 16.0
if Path("/proc/meminfo").is_file():
    try:
        host_total_kb = 0
        for ln in Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.startswith("MemTotal:"):
                host_total_kb = int(ln.split()[1])
                break
        if host_total_kb > 0:
            eff_total_kb = host_total_kb
            found_v2 = False
            for d in _cgroup_v2_dirs():
                mf = d / "memory.max"
                if mf.is_file():
                    raw = mf.read_text(encoding="utf-8").strip()
                    if raw.isdigit():
                        val = int(raw) // 1024
                        if 0 < val < host_total_kb:
                            eff_total_kb = min(eff_total_kb, val)
                            found_v2 = True
            if not found_v2:
                for d in _cgroup_v1_dirs("memory"):
                    lf = d / "memory.limit_in_bytes"
                    if lf.is_file():
                        val = int(lf.read_text(encoding="utf-8").strip()) // 1024
                        if 0 < val < host_total_kb:
                            eff_total_kb = min(eff_total_kb, val)
            ram_gb = round(eff_total_kb / (1024.0 * 1024.0), 2)
    except Exception:
        pass
elif sys.platform == "darwin":
    try:
        out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=3).strip()
        ram_gb = round(int(out) / (1024.0 ** 3), 2)
    except Exception:
        pass

cores = os.cpu_count() or 1
if hasattr(os, "sched_getaffinity"):
    try:
        aff = len(os.sched_getaffinity(0))
        if aff > 0:
            cores = min(cores, aff)
    except OSError:
        pass
for d in _cgroup_v2_dirs():
    cmax = d / "cpu.max"
    if cmax.is_file():
        try:
            parts = cmax.read_text(encoding="utf-8").strip().split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                q, p = int(parts[0]), int(parts[1])
                if q > 0 and p > 0:
                    cores = min(cores, max(1, int(math.floor(q / p))))
        except (OSError, ValueError):
            pass
for d in _cgroup_v1_dirs("cpu"):
    qf, pf = d / "cpu.cfs_quota_us", d / "cpu.cfs_period_us"
    if qf.is_file() and pf.is_file():
        try:
            q, p = int(qf.read_text(encoding="utf-8").strip()), int(pf.read_text(encoding="utf-8").strip())
            if q > 0 and p > 0:
                cores = min(cores, max(1, int(math.floor(q / p))))
        except (OSError, ValueError):
            pass

active_slots = 0
locks_dir = fc_dir / ".lake" / "locks"
if fcntl is not None and locks_dir.is_dir():
    for lp in locks_dir.glob("lean_slot_*.lock"):
        if lp.is_symlink():
            continue
        try:
            fp = lp.open("a+b")
        except OSError:
            continue
        try:
            fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            active_slots += 1
        else:
            try:
                fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        finally:
            fp.close()

_emit({
    "lake": bool(lake),
    "fc_ok": fc_ok,
    "toolchain_sha256": tc_sha,
    "toolchain_present": bool(tc_sha),
    "ram_gb": ram_gb,
    "cores": max(1, int(cores)),
    "os": sys.platform,
    "arch": platform.machine(),
    "active_slots": active_slots,
    "fcntl_ok": fcntl is not None,
})
'''


_ALLOWED_SSH_OPTION_KEYS: frozenset[str] = frozenset(
    {
        "connecttimeout",
        "serveraliveinterval",
        "serveralivecountmax",
        "identitiesonly",
        "compression",
        "batchmode",
        "port",
        "ipqos",
        "proxyjump",
        "userknownhostsfile",
        "controlmaster",
        "controlpath",
        "controlpersist",
        "identityagent",
        "stricthostkeychecking",
        "forwardagent",
    }
)
_SSH_OPT_PAIR_RE = re.compile(r"^([A-Za-z][A-Za-z0-9]*)\s*(?:=|\s)\s*(.+)\Z")
_SSH_INT_RE = re.compile(r"^[0-9]+\Z")
_SSH_IPQOS_RE = re.compile(r"^[A-Za-z0-9]+(?:\s+[A-Za-z0-9]+)?\Z")
_SSH_CONTROLPERSIST_RE = re.compile(r"^(?:yes|no|[0-9]+[smhdwSMHDW]?(?:[0-9]+[smhdwSMHDW]?)*)\Z")
_SSH_PROXYJUMP_HOP_RE = re.compile(r"^[A-Za-z0-9_.@:\[\]-]+\Z")
_SSH_OPTION_UNSAFE_VAL_CHARS = frozenset(";|&`$<>\x00\"'")
_SSH_BIN_SHELL_META_CHARS = frozenset(";|&`$<>\x00\"'!*?^%{}")


def validate_ssh_options(ssh_options: Any, *, allow_custom_paths: bool = False) -> list[str]:
    """Validate OpenSSH `-o` options against an explicit safe allowlist.

    Rejects command-execution, config-inclusion, env-forwarding, and host-key-disabling
    options (`ProxyCommand`, `LocalCommand`, `PermitLocalCommand`, `KnownHostsCommand`,
    `Match`, `Include`, `SendEnv`, `SetEnv`, `StrictHostKeyChecking=no`, `ForwardAgent=yes`,
    `UserKnownHostsFile=/dev/null`, control chars, leading `-`, or malformed entries).
    Sensitive path/routing options (`UserKnownHostsFile`, `ControlPath`, `IdentityAgent`,
    `ProxyJump`) require `allow_custom_paths=True` for non-default values.
    """
    if ssh_options is None:
        return []
    if not isinstance(ssh_options, (list, tuple)):
        raise ValueError("ssh_options must be a list of 'Key=Value' strings.")

    validated: list[str] = []
    for opt in ssh_options:
        if not isinstance(opt, str):
            raise ValueError(f"SSH option must be a string, got {type(opt).__name__}.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in opt):
            raise ValueError(f"SSH option contains invalid control characters: {opt!r}")
        s = opt.strip()
        if not s:
            raise ValueError("SSH option entry must not be empty.")
        if s.startswith("-"):
            raise ValueError(f"SSH option must not start with '-': {s!r}")
        m = _SSH_OPT_PAIR_RE.fullmatch(s)
        if not m:
            raise ValueError(f"Malformed SSH option {s!r}: expected 'Key=Value'.")
        raw_key, raw_val = m.group(1), m.group(2).strip()
        if not raw_val:
            raise ValueError(f"SSH option {raw_key!r} must have a non-empty value.")
        key_low = raw_key.lower()
        val_low = raw_val.lower()
        if key_low not in _ALLOWED_SSH_OPTION_KEYS:
            raise ValueError(f"Disallowed SSH option {raw_key!r}.")

        if key_low == "stricthostkeychecking":
            if val_low not in ("yes", "accept-new"):
                raise ValueError(
                    f"Disallowed StrictHostKeyChecking value {raw_val!r}: only 'yes' or 'accept-new' are allowed."
                )
        elif key_low == "forwardagent":
            if val_low != "no":
                raise ValueError(f"Disallowed ForwardAgent value {raw_val!r}: only 'no' is allowed.")
        elif key_low == "userknownhostsfile":
            import posixpath

            if any(ch in _SSH_OPTION_UNSAFE_VAL_CHARS for ch in raw_val):
                raise ValueError(f"SSH option {raw_key!r} contains unsafe characters: {raw_val!r}")
            for tok in raw_val.split():
                nt = tok.replace("\\", "/").lower()
                for pref in ("//./", "//?/"):
                    if nt.startswith(pref):
                        nt = nt[len(pref) :]
                nt = posixpath.normpath(nt).rstrip(".:")
                base_nt = nt.rsplit("/", 1)[-1] if "/" in nt else nt
                if nt in ("/dev/null", "dev/null", "//dev/null", "none", "nul") or base_nt == "nul":
                    raise ValueError(f"Disallowed UserKnownHostsFile value {raw_val!r}: cannot disable known_hosts.")
                if not allow_custom_paths:
                    if "%" in tok or not nt.startswith("~/.ssh/"):
                        raise ValueError(
                            f"Custom UserKnownHostsFile {raw_val!r} requires a trusted workspace."
                        )
        elif key_low in ("identitiesonly", "compression", "batchmode"):
            if val_low not in ("yes", "no"):
                raise ValueError(f"SSH option {raw_key!r} must be 'yes' or 'no', got {raw_val!r}.")
        elif key_low == "controlmaster":
            if val_low not in ("yes", "no", "ask", "auto", "autoask"):
                raise ValueError(f"Disallowed ControlMaster value {raw_val!r}.")
        elif key_low == "controlpersist":
            if not _SSH_CONTROLPERSIST_RE.fullmatch(raw_val):
                raise ValueError(f"Disallowed ControlPersist value {raw_val!r}.")
        elif key_low == "connecttimeout":
            if not _SSH_INT_RE.fullmatch(raw_val) or not (1 <= int(raw_val) <= 3600):
                raise ValueError(f"SSH option ConnectTimeout must be an integer 1..3600, got {raw_val!r}.")
        elif key_low == "serveraliveinterval":
            if not _SSH_INT_RE.fullmatch(raw_val) or not (0 <= int(raw_val) <= 3600):
                raise ValueError(f"SSH option ServerAliveInterval must be an integer 0..3600, got {raw_val!r}.")
        elif key_low == "serveralivecountmax":
            if not _SSH_INT_RE.fullmatch(raw_val) or not (1 <= int(raw_val) <= 100):
                raise ValueError(f"SSH option ServerAliveCountMax must be an integer 1..100, got {raw_val!r}.")
        elif key_low == "port":
            if not _SSH_INT_RE.fullmatch(raw_val) or not (1 <= int(raw_val) <= 65535):
                raise ValueError(f"SSH option Port must be an integer 1..65535, got {raw_val!r}.")
        elif key_low == "ipqos":
            if not _SSH_IPQOS_RE.fullmatch(raw_val):
                raise ValueError(f"Disallowed IPQoS value {raw_val!r}.")
        elif key_low == "proxyjump":
            if val_low != "none":
                if not allow_custom_paths:
                    raise ValueError(f"Custom ProxyJump {raw_val!r} requires a trusted workspace.")
                hops = raw_val.split(",")
                if not hops or any(
                    (not hop) or hop.startswith("-") or not _SSH_PROXYJUMP_HOP_RE.fullmatch(hop)
                    for hop in hops
                ):
                    raise ValueError(f"Disallowed ProxyJump value {raw_val!r}.")
        elif key_low in ("controlpath", "identityagent"):
            if raw_val.startswith("-") or any(ch in _SSH_OPTION_UNSAFE_VAL_CHARS for ch in raw_val):
                raise ValueError(f"SSH option {raw_key!r} contains unsafe characters: {raw_val!r}")
            if not allow_custom_paths and val_low != "none":
                raise ValueError(f"Custom {raw_key} value {raw_val!r} requires a trusted workspace.")

        validated.append(f"{raw_key}={raw_val}")
    return validated


def validate_remote_python(remote_python: Any, *, allow_custom: bool = False) -> str:
    """Validate `remote_python`, restricting untrusted workspaces to `python3` or `python`."""
    if remote_python is None:
        return "python3"
    if not isinstance(remote_python, str):
        raise ValueError(f"remote_python must be a string, got {type(remote_python).__name__}.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in remote_python):
        raise ValueError(f"remote_python contains invalid control characters: {remote_python!r}")
    val = remote_python.strip()
    if not val:
        return "python3"
    if val.startswith("-"):
        raise ValueError(f"remote_python must not start with '-': {val!r}")
    if any(ch.isspace() or ch in _SSH_BIN_SHELL_META_CHARS or ch in "~()[]" for ch in val):
        raise ValueError(f"remote_python contains disallowed characters: {val!r}")
    if val not in ("python3", "python") and not allow_custom:
        raise ValueError(
            f"Custom remote_python override {val!r} is not permitted in an untrusted workspace; "
            "only 'python3' or 'python' is allowed."
        )
    return val


def validate_remote_git_bin(remote_git_bin: Any, *, allow_custom: bool = False) -> str:
    """Validate `remote_git_bin`, restricting untrusted workspaces to `git`."""
    if remote_git_bin is None:
        return ""
    if not isinstance(remote_git_bin, str):
        raise ValueError(f"remote_git_bin must be a string, got {type(remote_git_bin).__name__}.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in remote_git_bin):
        raise ValueError(f"remote_git_bin contains invalid control characters: {remote_git_bin!r}")
    val = remote_git_bin.strip()
    if not val:
        return ""
    if val.startswith("-"):
        raise ValueError(f"remote_git_bin must not start with '-': {val!r}")
    if any(ch.isspace() or ch in _SSH_BIN_SHELL_META_CHARS or ch in "~()[]" for ch in val):
        raise ValueError(f"remote_git_bin contains disallowed characters: {val!r}")
    if val != "git" and not allow_custom:
        raise ValueError(
            f"Custom remote_git_bin override {val!r} is not permitted in an untrusted workspace; "
            "only 'git' is allowed."
        )
    return val


def validate_ssh_bin(ssh_bin: Any, *, allow_custom: bool = False) -> str:
    """Validate an SSH executable name or path, disallowing custom overrides unless `allow_custom=True`."""
    if ssh_bin is None:
        return "ssh"
    if not isinstance(ssh_bin, str):
        raise ValueError(f"ssh_bin must be a string, got {type(ssh_bin).__name__}.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in ssh_bin):
        raise ValueError(f"ssh_bin contains invalid control characters: {ssh_bin!r}")
    val = ssh_bin.strip()
    if not val:
        return "ssh"
    if val.startswith("-"):
        raise ValueError(f"ssh_bin must not start with '-': {val!r}")
    if any(ch in _SSH_BIN_SHELL_META_CHARS for ch in val):
        raise ValueError(f"ssh_bin contains disallowed shell metacharacters: {val!r}")
    if val != "ssh" and not allow_custom:
        raise ValueError(
            f"Custom ssh_bin override {val!r} is not permitted; only 'ssh' is allowed."
        )
    return val


def _validate_ssh_host(raw_host: Any) -> str:
    if not isinstance(raw_host, str) or not raw_host:
        raise ValueError("SSH host must be a non-empty string.")
    if raw_host.startswith("-"):
        raise ValueError(f"SSH host must not start with '-': {raw_host!r}")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_host):
        raise ValueError(f"SSH host contains invalid whitespace or control characters: {raw_host!r}")
    if "@" in raw_host:
        if raw_host.count("@") != 1:
            raise ValueError(f"SSH host contains invalid '@' syntax: {raw_host!r}")
        u_part, h_part = raw_host.split("@", 1)
        if not u_part or u_part.startswith("-") or not h_part or h_part.startswith("-"):
            raise ValueError(f"SSH user@host target is invalid: {raw_host!r}")
    return raw_host


def _validate_ssh_user(raw_user: Any) -> str:
    if raw_user is None or raw_user == "":
        return ""
    if not isinstance(raw_user, str):
        raise ValueError(f"SSH user must be a string, got {type(raw_user).__name__}.")
    if raw_user.startswith("-"):
        raise ValueError(f"SSH user must not start with '-': {raw_user!r}")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_user):
        raise ValueError(f"SSH user contains invalid whitespace or control characters: {raw_user!r}")
    if "@" in raw_user:
        raise ValueError(f"SSH user must not contain '@': {raw_user!r}")
    return raw_user


class SSHCompileBackend:
    """Single-roundtrip SSH remote compile & verification offload backend.

    Targets POSIX/Linux (and macOS) hosts, using Linux `/proc` RSS capping,
    `os.killpg` process-group cleanup, and `fcntl` locking. Uses `remote_fc_dir`
    and `remote_oma_dir` as canonical path keys (keeping deprecated `remote_root`
    fallback with a warning) and falls back to 16.0 GiB if host RAM probing is
    unavailable.
    """

    name = "ssh"
    offline_check_only_verify: bool = True

    def __init__(
        self,
        cfg: FleetConfig,
        options: dict[str, Any] | None = None,
        *,
        node_cfg: dict[str, Any] | None = None,
    ):
        self.cfg = cfg
        self.options = dict(options or {})
        self.node_cfg = self._resolve_node_cfg(node_cfg)
        self.node_id = str(self.node_cfg.get("id") or self.options.get("id") or "ssh").strip() or "ssh"
        raw_host = (
            self.node_cfg["host"]
            if ("host" in self.node_cfg and self.node_cfg["host"] is not None)
            else self.options.get("host")
        )
        raw_user = (
            self.node_cfg["user"]
            if ("user" in self.node_cfg and self.node_cfg["user"] is not None)
            else self.options.get("user")
        )
        self.host = _validate_ssh_host(raw_host)
        self.user = _validate_ssh_user(raw_user)
        raw_port = _resolve_node_value(self.node_cfg, self.options, "port")
        if raw_port is None:
            self.port = 22
        elif isinstance(raw_port, bool):
            raise ValueError("SSH port must be an integer in 1..65535, not bool.")
        elif isinstance(raw_port, float) and not math.isfinite(raw_port):
            raise ValueError(f"SSH port must be finite integer in 1..65535, got {raw_port!r}.")
        else:
            try:
                parsed_port = int(raw_port)
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError(f"SSH port must be an integer in 1..65535, got {raw_port!r}.") from exc
            if not (1 <= parsed_port <= 65535):
                raise ValueError(f"SSH port must be in 1..65535, got {parsed_port}.")
            self.port = parsed_port
        raw_target_os = (
            _resolve_node_value(self.node_cfg, self.options, "target_os")
            or _resolve_node_value(self.node_cfg, self.options, "os")
        )
        if _is_windows_os_label(raw_target_os):
            raise ValueError(
                "SSH offload supports Linux/macOS (POSIX) targets only. "
                "For Windows remote machines, use the Paired Helper (HTTP) backend (`lts-fleet compile-worker`)."
            )
        self.remote_fc_dir = str(
            self.node_cfg.get("remote_fc_dir") or self.options.get("remote_fc_dir") or ""
        ).strip()
        self.remote_oma_dir = str(
            self.node_cfg.get("remote_oma_dir") or self.options.get("remote_oma_dir") or ""
        ).strip()
        legacy_root = str(
            self.node_cfg.get("remote_root") or self.options.get("remote_root") or ""
        ).strip()
        if legacy_root and (not self.remote_fc_dir or not self.remote_oma_dir):
            base_root = legacy_root.rstrip("/")
            derived = False
            if not self.remote_fc_dir:
                self.remote_fc_dir = f"{base_root}/formal-conjectures"
                derived = True
            if not self.remote_oma_dir:
                self.remote_oma_dir = f"{base_root}/open-math-agents"
                derived = True
            warn_key = (self.node_id, legacy_root)
            if derived and warn_key not in _LEGACY_REMOTE_ROOT_WARNED:
                _LEGACY_REMOTE_ROOT_WARNED.add(warn_key)
                sys.stderr.write(
                    f"[lts-fleet] warning: SSH node '{self.node_id}' uses legacy 'remote_root'; "
                    f"derived remote_fc_dir={self.remote_fc_dir!r} and remote_oma_dir={self.remote_oma_dir!r}. "
                    "Please configure 'remote_fc_dir' and 'remote_oma_dir' explicitly.\n"
                )
                sys.stderr.flush()
        if any(ch in self.remote_fc_dir for ch in ("\x00", "\r", "\n")):
            raise ValueError(f"remote_fc_dir contains invalid control characters: {self.remote_fc_dir!r}")
        if any(ch in self.remote_oma_dir for ch in ("\x00", "\r", "\n")):
            raise ValueError(f"remote_oma_dir contains invalid control characters: {self.remote_oma_dir!r}")
        trusted_ws = self.cfg.is_trusted_for_plugins()
        raw_remote_py = (
            self.node_cfg["remote_python"]
            if ("remote_python" in self.node_cfg and self.node_cfg["remote_python"] is not None)
            else self.options.get("remote_python")
        )
        self.remote_python = validate_remote_python(raw_remote_py, allow_custom=trusted_ws)
        raw_ssh_bin = (
            self.node_cfg["ssh_bin"]
            if ("ssh_bin" in self.node_cfg and self.node_cfg["ssh_bin"] is not None)
            else self.options.get("ssh_bin")
        )
        cleaned_ssh_bin = validate_ssh_bin(
            raw_ssh_bin,
            allow_custom=trusted_ws,
        )
        if raw_ssh_bin is not None and str(raw_ssh_bin).strip() and cleaned_ssh_bin != "ssh":
            self.ssh_bin = cleaned_ssh_bin
        else:
            self.ssh_bin = shutil.which("ssh") or "ssh"
        self.identity_file = str(
            self.node_cfg.get("identity_file")
            or self.node_cfg.get("ssh_key_path")
            or self.options.get("identity_file")
            or self.options.get("ssh_key_path")
            or ""
        ).strip()
        if self.identity_file:
            if self.identity_file.startswith("-"):
                raise ValueError(f"SSH identity_file must not start with '-': {self.identity_file!r}")
            ok_key, key_reason = is_safe_ssh_key_path(self.identity_file)
            if not ok_key:
                raise ValueError(f"Invalid SSH identity_file: {key_reason}")
        raw_ssh_opts = (
            self.node_cfg["ssh_options"]
            if ("ssh_options" in self.node_cfg and self.node_cfg["ssh_options"] is not None)
            else self.options.get("ssh_options")
        )
        self.ssh_options: list[str] = validate_ssh_options(raw_ssh_opts, allow_custom_paths=trusted_ws)
        raw_aggr = self.node_cfg.get("aggressiveness") or self.options.get("aggressiveness") or "max"
        cand_aggr = raw_aggr.strip().lower() if isinstance(raw_aggr, str) else ""
        self.aggressiveness = cand_aggr if cand_aggr in ("quiet", "balanced", "max") else "max"
        raw_ram = _resolve_node_value(self.node_cfg, self.options, "ram_gb")
        self.ram_gb: float | None = None
        if raw_ram is not None and not isinstance(raw_ram, bool):
            try:
                parsed_ram = float(raw_ram)
                if math.isfinite(parsed_ram) and parsed_ram > 0:
                    self.ram_gb = parsed_ram
            except (TypeError, ValueError, OverflowError):
                pass
        raw_max_slots = _resolve_node_value(self.node_cfg, self.options, "max_slots")
        self.max_slots_override: int | None = None
        if raw_max_slots is not None and not isinstance(raw_max_slots, bool):
            try:
                if int(raw_max_slots) > 0:
                    self.max_slots_override = int(raw_max_slots)
            except (TypeError, ValueError, OverflowError):
                pass
        if self.max_slots_override is not None:
            self.max_slots: int | None = self.max_slots_override
        elif self.ram_gb is not None:
            self.max_slots = compute_remote_slots(self.ram_gb, aggressiveness=self.aggressiveness)
        else:
            self.max_slots = None

        # Only forward explicit node/options sizing overrides so coordinator resources never throttle remotes.
        remote_limit_sources = (self.node_cfg, self.options)
        resolved_limits = resolve_remote_compile_limits(self.cfg, self.node_cfg, self.options)
        self.lean_threads: int | None = (
            resolved_limits["lean_threads"]
            if _has_explicit_setting(remote_limit_sources, ("lean_threads",), skip_auto=True)
            else None
        )
        self.lean_memory_mb: int | None = (
            resolved_limits["lean_memory_mb"]
            if _has_explicit_setting(remote_limit_sources, ("lean_memory_mb",), skip_auto=True)
            else None
        )
        self.rss_cap_mb: int | None = (
            resolved_limits["rss_cap_mb"]
            if _has_explicit_setting(remote_limit_sources, ("rss_cap_mb",), skip_auto=True)
            else None
        )
        raw_verify_rss = None
        for src in (self.node_cfg, self.options):
            if isinstance(src, dict) and "verify_rss_cap_mb" in src and src["verify_rss_cap_mb"] is not None:
                v = src["verify_rss_cap_mb"]
                if not (isinstance(v, str) and v.strip().lower() == "auto"):
                    raw_verify_rss = v
                    break
        self.verify_rss_cap_mb: int | None = None
        if raw_verify_rss is not None and not isinstance(raw_verify_rss, bool):
            try:
                if not (isinstance(raw_verify_rss, float) and not math.isfinite(raw_verify_rss)):
                    parsed_vrss = int(raw_verify_rss)
                    if parsed_vrss > 0:
                        self.verify_rss_cap_mb = max(512, min(_MEM_MAX_MB + 2048, parsed_vrss))
            except (TypeError, ValueError, OverflowError):
                pass
        self.slot_wait_timeout_sec: float = float(resolved_limits["slot_wait_timeout_sec"])
        self.compile_timeout_sec: int = int(resolved_limits["compile_timeout_sec"])
        self.remote_git_bin: str = validate_remote_git_bin(
            _resolve_node_value(self.node_cfg, self.options, "remote_git_bin"),
            allow_custom=trusted_ws,
        )
        raw_sandbox = _resolve_node_value(self.node_cfg, self.options, "remote_oma_sandbox")
        self.remote_oma_sandbox: str = (
            str(raw_sandbox).strip().lower()
            if isinstance(raw_sandbox, str) and raw_sandbox.strip().lower() in ("on", "off", "auto")
            else ""
        )
        self.connect_timeout_sec = _bounded_node_int(
            _resolve_node_value(self.node_cfg, self.options, "connect_timeout_sec"),
            default=10,
            lo=2,
            hi=3600,
        )
        self.retries = _bounded_node_int(
            _resolve_node_value(self.node_cfg, self.options, "retries"),
            default=2,
            lo=0,
            hi=5,
        )
        self.fallback_local = _fallback_local_enabled(cfg, self.options, self.node_cfg)
        raw_tags = self.node_cfg.get("tags") or self.options.get("tags") or []
        self.tags: tuple[str, ...] = tuple(str(t).strip() for t in raw_tags if str(t).strip()) if isinstance(raw_tags, list) else ()

    def _resolve_node_cfg(self, explicit: dict[str, Any] | None) -> dict[str, Any]:
        if isinstance(explicit, dict):
            return dict(explicit)
        if self.options.get("host"):
            return dict(self.options)
        bcfg = self.cfg.data.get("backend") if isinstance(self.cfg.data, dict) else {}
        nodes = bcfg.get("nodes") if isinstance(bcfg, dict) else None
        if isinstance(nodes, list):
            for node in nodes:
                if isinstance(node, dict) and str(node.get("transport") or "").strip().lower() == "ssh":
                    return dict(node)
        return {}

    def _ssh_target(self) -> str:
        host = _validate_ssh_host(self.host)
        user = _validate_ssh_user(self.user)
        if "@" in host or not user:
            return host
        return f"{user}@{host}"

    def _build_ssh_cmd(
        self,
        remote_args: list[str],
        *,
        connect_timeout_sec: int | None = None,
    ) -> list[str]:
        target = self._ssh_target()
        trusted_ws = self.cfg.is_trusted_for_plugins()
        ssh_bin = validate_ssh_bin(self.ssh_bin, allow_custom=True)
        extra_opts = (
            self.node_cfg["ssh_options"]
            if ("ssh_options" in self.node_cfg and self.node_cfg["ssh_options"] is not None)
            else self.options.get("ssh_options")
        )
        validated_opts = (
            validate_ssh_options(extra_opts, allow_custom_paths=trusted_ws)
            if extra_opts is not None
            else validate_ssh_options(self.ssh_options, allow_custom_paths=trusted_ws)
        )
        has_user_ct = any(opt.lower().startswith("connecttimeout=") for opt in validated_opts)
        eff_connect_timeout = (
            self.connect_timeout_sec
            if connect_timeout_sec is None
            else max(1, min(int(self.connect_timeout_sec), int(connect_timeout_sec)))
        )
        # First-match-wins hardening prevents ~/.ssh/config from forwarding agent or running local commands.
        cmd = [
            ssh_bin,
            "-o",
            "ForwardAgent=no",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
        ]
        if connect_timeout_sec is not None or not has_user_ct:
            cmd.extend(["-o", f"ConnectTimeout={eff_connect_timeout}"])
        if self.port and self.port != 22:
            cmd.extend(["-p", str(self.port)])
        if self.identity_file:
            if self.identity_file.startswith("-"):
                raise ValueError(f"SSH identity_file must not start with '-': {self.identity_file!r}")
            ok_key, key_reason = is_safe_ssh_key_path(self.identity_file)
            if not ok_key:
                raise ValueError(f"Invalid SSH identity_file: {key_reason}")
            cmd.extend(["-i", self.identity_file])
        for opt in validated_opts:
            cmd.extend(["-o", opt])
        cmd.append("--")
        cmd.append(target)
        cmd.extend(shlex.quote(str(arg)) for arg in remote_args)
        return cmd

    def _parse_sentinel_result(self, stdout: str, sentinel: str = _RESULT_SENTINEL) -> dict[str, Any] | None:
        for line in reversed(stdout.splitlines()):
            if sentinel not in line:
                continue
            _, raw_json = line.split(sentinel, 1)
            try:
                parsed = json.loads(raw_json.strip(), parse_constant=_reject_json_constant)
            except (json.JSONDecodeError, ValueError, TypeError):
                continue
            if isinstance(parsed, dict):
                return parsed
        return None

    def _emit_fallback_notice(self, action: str, reason: str) -> None:
        sys.stderr.write(
            f"[lts-fleet] remote fallback to local {action} (node={self.node_id}): {reason}\n"
        )
        sys.stderr.flush()

    def _mark_local_fallback(self, res: Any) -> Any:
        """Preserve local execution identity while recording fallback provenance."""
        if is_dataclass(res) and not isinstance(res, type):
            updates: dict[str, Any] = {}
            if hasattr(res, "backend_name"):
                updates["backend_name"] = "local"
            if hasattr(res, "node_id"):
                updates["node_id"] = "local"
            if hasattr(res, "fallback_from"):
                updates["fallback_from"] = self.name
            return replace(res, **updates) if updates else res
        try:
            if hasattr(res, "backend_name"):
                res.backend_name = "local"
            if hasattr(res, "node_id"):
                res.node_id = "local"
            if hasattr(res, "fallback_from"):
                res.fallback_from = self.name
        except Exception:
            pass
        return res

    def _invoke_remote_bundle(
        self,
        bundle: dict[str, Any],
        *,
        timeout_sec: float,
        retries: int | None = None,
    ) -> tuple[dict[str, Any] | None, str]:
        target = self._ssh_target()
        if not target:
            return None, "SSH host is not configured."

        max_retries = self.retries if retries is None else max(0, int(retries))
        payload_json = json.dumps(bundle, separators=(",", ":"), allow_nan=False)
        script_bytes = (
            f"PAYLOAD_JSON = {json.dumps(payload_json)}\n" + _REMOTE_SSH_DRIVER
        ).encode("utf-8")
        cmd = self._build_ssh_cmd([self.remote_python, "-"])

        last_err = "unknown SSH error"
        for attempt in range(max_retries + 1):
            try:
                proc = subprocess.run(
                    cmd,
                    input=script_bytes,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=max(15.0, float(timeout_sec) + 30.0),
                    check=False,
                    **hidden_subprocess_kwargs(),
                )
            except FileNotFoundError:
                return None, sanitize_error_for_client(f"SSH binary not found: {self.ssh_bin}")
            except subprocess.TimeoutExpired:
                # Never auto-retry full-call timeouts to avoid multiplying timeout storms.
                return None, f"REMOTE_TIMEOUT: SSH command exceeded {int(timeout_sec)}s"
            except OSError as exc:
                last_err = sanitize_error_for_client(f"SSH execution error: {exc}")
                if attempt < max_retries:
                    time.sleep(min(5.0, 0.5 * (2**attempt)))
                    continue
                return None, last_err

            stdout = proc.stdout.decode("utf-8", errors="replace")
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            parsed = self._parse_sentinel_result(stdout)
            if parsed is not None:
                return parsed, ""

            if _WINDOWS_REMOTE_HINT_RE.search(stdout + "\n" + stderr):
                return (
                    None,
                    "SSH offload supports Linux/macOS (POSIX) targets only; remote appears to be Windows. "
                    "Use the Paired Helper (HTTP) backend (`lts-fleet compile-worker`).",
                )

            saw_sentinel = _RESULT_SENTINEL in stdout
            if proc.returncode == 0:
                detail = "malformed/truncated result sentinel" if saw_sentinel else "exited 0 without result sentinel"
                snippet = sanitize_error_for_client((stderr or stdout)[:4096], max_len=200)
                last_err = f"SSH response incomplete ({detail}): {snippet}"
                if attempt < max_retries:
                    time.sleep(min(5.0, 0.5 * (2**attempt)))
                    continue
                return None, last_err

            if proc.returncode in _TRANSIENT_SSH_EXIT_CODES or saw_sentinel:
                snippet = sanitize_error_for_client((stderr or stdout)[:4096], max_len=240)
                last_err = f"SSH transport failed (exit {proc.returncode}): {snippet}"
                if attempt < max_retries:
                    time.sleep(min(5.0, 0.5 * (2**attempt)))
                    continue
                return None, last_err

            detail = sanitize_error_for_client((stdout + "\n" + stderr).strip()[:4096], max_len=240)
            return None, f"Remote SSH driver crashed without result sentinel (exit {proc.returncode}): {detail}"

        return None, last_err

    def compile(self, req: CompileRequest) -> CompileResult:
        t0 = time.monotonic()
        if not self.remote_fc_dir:
            return CompileResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: SSH node '{self.node_id}' is missing required 'remote_fc_dir' configuration.",
                diagnostics=[],
                backend_name=self.name,
                node_id=self.node_id,
            )
        if not req.file_path.is_file():
            return CompileResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: Target file not found: {req.file_path}",
                diagnostics=[],
                backend_name=self.name,
                node_id=self.node_id,
            )

        local_tc = _local_toolchain_sha256(self.cfg, req.fc_dir)
        timeout_sec = int(req.timeout_sec or self.compile_timeout_sec)
        rpc_timeout_sec = float(timeout_sec) + float(self.slot_wait_timeout_sec) + 120.0
        bundle = _collect_compile_bundle(
            req,
            lean_threads=self.lean_threads,
            lean_memory_mb=self.lean_memory_mb,
            rss_cap_mb=self.rss_cap_mb,
            slot_wait_timeout_sec=self.slot_wait_timeout_sec,
            remote_fc_dir=self.remote_fc_dir,
            remote_oma_dir=self.remote_oma_dir,
        )
        bundle["worker"] = str(req.worker or "")
        bundle["aggressiveness"] = self.aggressiveness
        if self.max_slots_override is not None:
            bundle["max_slots"] = int(self.max_slots_override)
        if local_tc:
            bundle["expected_toolchain_sha256"] = local_tc
        res, transport_err = self._invoke_remote_bundle(bundle, timeout_sec=rpc_timeout_sec)
        if res is None:
            if self.fallback_local and has_functional_local_lake(req.fc_dir):
                self._emit_fallback_notice("compile", transport_err)
                return self._mark_local_fallback(LocalBackend(self.cfg, options=self.options).compile(req))
            return make_compile_result(
                exit_code=75,
                elapsed_sec=round(time.monotonic() - t0, 2),
                wait_sec=0.0,
                output=f"REMOTE_UNAVAILABLE ({self.node_id}): {sanitize_error_for_client(transport_err)}",
                diagnostics=[],
                backend_name=self.name,
                node_id=self.node_id,
            )

        rc = int(res.get("exit_code", 1))
        out = redact_text_secrets(str(res.get("output") or ""))
        raw_diags = res.get("diagnostics")
        if not isinstance(raw_diags, list):
            diags = _extract_diagnostics(out)
        else:
            diags = [redact_text_secrets(str(d)) for d in raw_diags]
        isolated_path: str | None = None

        if rc == 0 and req.olean_out is not None:
            omitted_reason = res.get("olean_omitted_reason") or res.get("olean_error")
            olean_b64 = res.get("olean_b64")
            if omitted_reason:
                rc = 1
                out = f"ERROR: remote .olean artifact unavailable: {omitted_reason}\n{out}".strip()
            elif not isinstance(olean_b64, str) or not olean_b64:
                rc = 1
                out = f"ERROR: remote compile exited 0 without returning requested .olean artifact for {req.olean_out.name}\n{out}".strip()
            else:
                remote_os = str(res.get("os") or "").strip()
                remote_arch = str(res.get("arch") or "").strip()
                remote_tc = str(res.get("toolchain_sha256") or "").strip()
                trace_b64 = res.get("trace_b64") if isinstance(res.get("trace_b64"), str) else None
                try:
                    src_bytes = req.file_path.read_bytes()
                except OSError:
                    src_bytes = None
                dst_ol, platform_mismatch, remote_subdir, trace_tc = resolve_remote_olean_dest(
                    req.fc_dir,
                    req.olean_out,
                    local_os=sys.platform,
                    local_arch=platform.machine(),
                    local_tc=local_tc,
                    remote_os=remote_os,
                    remote_arch=remote_arch,
                    remote_tc=remote_tc,
                )
                try:
                    write_olean_and_trace(
                        dst_ol,
                        olean_b64,
                        trace_b64=trace_b64,
                        src_bytes=src_bytes,
                        toolchain_sha256=trace_tc,
                        max_bytes=MAX_OLEAN_TRANSFER_BYTES,
                    )
                    if platform_mismatch:
                        isolated_path = str(dst_ol)
                        note = (
                            f"[lts-fleet] remote .olean ({remote_subdir}) isolated from local cache at {dst_ol}"
                        )
                        out = f"{out}\n{note}".strip()
                except (ValueError, OSError) as exc:
                    rc = 1
                    out = (
                        f"ERROR: failed to write remote .olean/.trace artifact for {dst_ol.name}: "
                        f"{sanitize_error_for_client(exc)}\n{out}"
                    ).strip()

        return make_compile_result(
            exit_code=rc,
            elapsed_sec=round(float(res.get("elapsed_sec") or (time.monotonic() - t0)), 2),
            wait_sec=round(float(res.get("wait_sec") or 0.0), 2),
            output=out,
            diagnostics=diags,
            backend_name=self.name,
            node_id=self.node_id,
            olean_isolated_path=isolated_path,
        )

    def verify(self, req: VerifyRequest) -> VerifyResult:
        t0 = time.monotonic()
        if not self.remote_fc_dir:
            return VerifyResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: SSH node '{self.node_id}' is missing required 'remote_fc_dir' configuration.",
                backend_name=self.name,
                node_id=self.node_id,
            )
        raw_oma = Path(req.oma_dir)
        raw_proof = Path(req.proof_path)
        proof_cand = raw_proof if raw_proof.is_absolute() else (raw_oma / raw_proof)
        if is_link_or_junction(raw_oma) or is_link_or_junction(proof_cand):
            return VerifyResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: invalid request: refusing to verify proof through symlink/junction: {req.proof_path}",
                backend_name=self.name,
                node_id=self.node_id,
            )
        try:
            if proof_cand.is_relative_to(raw_oma):
                cur = raw_oma
                for part in proof_cand.relative_to(raw_oma).parts:
                    cur = cur / part
                    if part not in ("", ".", "..") and is_link_or_junction(cur):
                        raise ValueError(
                            f"Symlinks/junctions are not allowed under oma_dir: {req.proof_path!r}"
                        )
            proof_resolved = ensure_contained_path(
                raw_proof,
                raw_oma,
                allow_missing=False,
                require_file=True,
            )
            oma_resolved = raw_oma.resolve()
            target_rel = proof_resolved.relative_to(oma_resolved).as_posix()
        except ValueError as exc:
            return VerifyResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: invalid request: {exc}",
                backend_name=self.name,
                node_id=self.node_id,
            )
        if is_link_or_junction(proof_resolved):
            return VerifyResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: invalid request: refusing to verify proof through symlink/junction: {req.proof_path}",
                backend_name=self.name,
                node_id=self.node_id,
            )
        try:
            proof_bytes = proof_resolved.read_bytes()
        except OSError as exc:
            return VerifyResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: invalid request: could not read proof file {req.proof_path}: {exc}",
                backend_name=self.name,
                node_id=self.node_id,
            )

        local_tc = _local_toolchain_sha256(self.cfg, req.fc_dir)
        timeout_sec = int(req.timeout_sec or 1800)
        bundle: dict[str, Any] = {
            "action": "verify",
            "target_rel": target_rel,
            "target_b64": base64.b64encode(proof_bytes).decode("ascii"),
            "prereqs": _collect_verify_prereqs(req.oma_dir, req.fc_dir, proof_resolved),
            "max_heartbeats": 0,
            "timeout_sec": timeout_sec,
            "slot_wait_timeout_sec": float(self.slot_wait_timeout_sec),
            "aggressiveness": self.aggressiveness,
            "olean_out_rel": None,
            "check_only": bool(req.check_only),
            "problem_id": str(req.problem_id),
            "remote_fc_dir": self.remote_fc_dir,
            "remote_oma_dir": self.remote_oma_dir,
        }
        if self.lean_threads is not None:
            bundle["lean_threads"] = int(self.lean_threads)
        if self.lean_memory_mb is not None:
            bundle["lean_memory_mb"] = int(self.lean_memory_mb)
        if self.rss_cap_mb is not None:
            bundle["rss_cap_mb"] = int(self.rss_cap_mb)
        raw_req_vrss = getattr(req, "rss_cap_mb", None)
        if isinstance(raw_req_vrss, int) and not isinstance(raw_req_vrss, bool) and raw_req_vrss > 0:
            eff_vrss = (
                min(int(raw_req_vrss), int(self.verify_rss_cap_mb))
                if self.verify_rss_cap_mb is not None
                else int(raw_req_vrss)
            )
            bundle["verify_rss_cap_mb"] = max(512, min(_MEM_MAX_MB + 2048, eff_vrss))
        elif self.verify_rss_cap_mb is not None:
            bundle["verify_rss_cap_mb"] = int(self.verify_rss_cap_mb)
        if self.max_slots_override is not None:
            bundle["max_slots"] = int(self.max_slots_override)
        cat_p = req.oma_dir / "data" / "catalog.json"
        try:
            if (
                not is_link_or_junction(req.oma_dir / "data")
                and not is_link_or_junction(cat_p)
                and cat_p.is_file()
            ):
                cat_st = cat_p.stat()
                if 0 < cat_st.st_size <= 16 * 1024 * 1024:
                    cat_bytes = cat_p.read_bytes()
                    bundle["catalog_sha256"] = hashlib.sha256(cat_bytes).hexdigest()
                    bundle["catalog_gz_b64"] = base64.b64encode(zlib.compress(cat_bytes, level=6)).decode("ascii")
        except OSError:
            pass
        base_data_files = _collect_verify_data_files(
            req.oma_dir,
            include_longtail=False,
            problem_id=req.problem_id,
        )
        if base_data_files:
            bundle["data_files"] = base_data_files
        if local_tc:
            bundle["expected_toolchain_sha256"] = local_tc
        if self.remote_git_bin:
            bundle["remote_git_bin"] = self.remote_git_bin
        if self.remote_oma_sandbox:
            bundle["remote_oma_sandbox"] = self.remote_oma_sandbox

        rpc_timeout_sec = float(timeout_sec) + float(self.slot_wait_timeout_sec) + 120.0
        # Do not auto-retry non-idempotent verify(check_only=False) submissions.
        verify_retries = None if req.check_only else 0
        res, transport_err = self._invoke_remote_bundle(
            bundle,
            timeout_sec=rpc_timeout_sec,
            retries=verify_retries,
        )
        if res is None:
            if self.fallback_local and has_functional_local_lake(req.fc_dir):
                self._emit_fallback_notice("verify", transport_err)
                return self._mark_local_fallback(LocalBackend(self.cfg, options=self.options).verify(req))
            return VerifyResult(
                exit_code=75,
                elapsed_sec=round(time.monotonic() - t0, 2),
                wait_sec=0.0,
                output=f"REMOTE_UNAVAILABLE ({self.node_id}): {sanitize_error_for_client(transport_err)}",
                backend_name=self.name,
                node_id=self.node_id,
            )

        rc = int(res.get("exit_code", 1))
        out = redact_text_secrets(str(res.get("output") or ""))
        if _should_retry_verify_with_longtail_data(rc, out):
            full_data_files = _collect_verify_data_files(
                req.oma_dir,
                include_longtail=True,
                problem_id=req.problem_id,
            )
            base_names = {d["name"] for d in base_data_files}
            if any(d["name"] not in base_names for d in full_data_files):
                bundle["data_files"] = full_data_files
                res2, transport_err2 = self._invoke_remote_bundle(
                    bundle,
                    timeout_sec=rpc_timeout_sec,
                    retries=0,
                )
                if res2 is None:
                    if self.fallback_local and has_functional_local_lake(req.fc_dir):
                        self._emit_fallback_notice("verify", f"longtail retry failed: {transport_err2}")
                        return self._mark_local_fallback(LocalBackend(self.cfg, options=self.options).verify(req))
                    return VerifyResult(
                        exit_code=75,
                        elapsed_sec=round(time.monotonic() - t0, 2),
                        wait_sec=0.0,
                        output=f"REMOTE_UNAVAILABLE ({self.node_id}): longtail retry failed: {sanitize_error_for_client(transport_err2)}",
                        backend_name=self.name,
                        node_id=self.node_id,
                    )
                res = res2
                rc = int(res.get("exit_code", 1))
                out = redact_text_secrets(str(res.get("output") or ""))
        transfer_batch = res.get("transfer_batch") if isinstance(res.get("transfer_batch"), dict) else None

        if rc == 0 and not req.check_only:
            raw_qrows = (
                transfer_batch.get("queue_rows")
                if (transfer_batch is not None and transfer_batch.get("queue_rows") is not None)
                else (transfer_batch.get("queue_lines") if transfer_batch is not None else None)
            )
            has_qrows = isinstance(raw_qrows, list) and any(isinstance(r, str) and r.strip() for r in raw_qrows)
            if _ALREADY_QUEUED_RE.search(out) and not has_qrows:
                return VerifyResult(
                    exit_code=1,
                    elapsed_sec=round(float(res.get("elapsed_sec") or (time.monotonic() - t0)), 2),
                    wait_sec=round(float(res.get("wait_sec") or 0.0), 2),
                    output=(
                        "TRANSFER_BATCH_INJECT_FAILED: REMOTE_ALREADY_QUEUED_WITHOUT_TRANSFER: "
                        f"remote reported already queued without a queue_rows entry\n{out}"
                    ).strip(),
                    backend_name=self.name,
                    node_id=self.node_id,
                    transfer_batch=None,
                )
            if not has_qrows:
                return VerifyResult(
                    exit_code=1,
                    elapsed_sec=round(float(res.get("elapsed_sec") or (time.monotonic() - t0)), 2),
                    wait_sec=round(float(res.get("wait_sec") or 0.0), 2),
                    output=(
                        "TRANSFER_BATCH_EMPTY: remote submit exited 0 without returning queue_rows\n"
                        f"{out}"
                    ).strip(),
                    backend_name=self.name,
                    node_id=self.node_id,
                    transfer_batch=None,
                )
            if transfer_batch is not None and (req.oma_dir / ".git").exists():
                git_bin = self.cfg.tool_bin("git_bin", ("git",)) or "git"
                try:
                    inject_transfer_batch_blobs(
                        req.oma_dir,
                        transfer_batch,
                        git_bin=git_bin,
                        expected_problem_id=req.problem_id,
                    )
                except Exception as exc:
                    return VerifyResult(
                        exit_code=1,
                        elapsed_sec=round(time.monotonic() - t0, 2),
                        wait_sec=0.0,
                        output=f"TRANSFER_BATCH_INJECT_FAILED: {sanitize_error_for_client(exc)}\n{out}".strip(),
                        backend_name=self.name,
                        node_id=self.node_id,
                        transfer_batch=None,
                    )
                # Remove packaged rows on the remote host only after verified local receipt.
                ack_bundle = {
                    "action": "verify_ack",
                    "remote_fc_dir": self.remote_fc_dir,
                    "remote_oma_dir": self.remote_oma_dir,
                    "queue_rows": list(raw_qrows),
                }
                self._invoke_remote_bundle(ack_bundle, timeout_sec=30.0, retries=1)
                transfer_batch = None

        return VerifyResult(
            exit_code=rc,
            elapsed_sec=round(float(res.get("elapsed_sec") or (time.monotonic() - t0)), 2),
            wait_sec=round(float(res.get("wait_sec") or 0.0), 2),
            output=out,
            backend_name=self.name,
            node_id=self.node_id,
            transfer_batch=transfer_batch,
        )

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        return LocalBackend(self.cfg, options=self.options).refresh_queues(req)

    def health_check(self, *, timeout_sec: float | None = None) -> BackendHealth:
        eff_timeout = min(float(self.connect_timeout_sec) + 2.0, _HEALTH_PROBE_MAX_TIMEOUT_SEC)
        if timeout_sec is not None and not isinstance(timeout_sec, bool):
            try:
                req_t = float(timeout_sec)
                if math.isfinite(req_t) and req_t > 0.0:
                    eff_timeout = max(0.1, min(req_t, _HEALTH_PROBE_MAX_TIMEOUT_SEC))
            except (TypeError, ValueError, OverflowError):
                pass
        eff_connect_timeout = max(1, min(self.connect_timeout_sec, max(1, int(math.ceil(eff_timeout)) - 1)))
        t0 = time.monotonic()
        target = self._ssh_target()
        if not target:
            msg = f"ssh node '{self.node_id}' has no host configured"
            return BackendHealth(
                ok=False,
                backend_name=self.name,
                message=msg,
                latency_ms=round((time.monotonic() - t0) * 1000.0, 1),
                total_slots=0,
                free_slots=0,
                nodes=[
                    {
                        "id": self.node_id,
                        "transport": "ssh",
                        "tags": list(self.tags),
                        "ok": False,
                        "max_slots": 0,
                        "free_slots": 0,
                        "latency_ms": 0.0,
                        "message": "host not configured",
                    }
                ],
            )
        if not self.remote_fc_dir:
            msg = f"ssh node '{self.node_id}' is missing required 'remote_fc_dir' configuration"
            return BackendHealth(
                ok=False,
                backend_name=self.name,
                message=msg,
                latency_ms=round((time.monotonic() - t0) * 1000.0, 1),
                total_slots=0,
                free_slots=0,
                nodes=[
                    {
                        "id": self.node_id,
                        "transport": "ssh",
                        "tags": list(self.tags),
                        "ok": False,
                        "max_slots": 0,
                        "free_slots": 0,
                        "latency_ms": 0.0,
                        "message": msg,
                    }
                ],
            )

        probe_bytes = (
            f"REMOTE_FC_DIR = {json.dumps(self.remote_fc_dir)}\n" + _REMOTE_HEALTH_PROBE
        ).encode("utf-8")
        cmd = self._build_ssh_cmd([self.remote_python, "-"], connect_timeout_sec=eff_connect_timeout)
        try:
            proc = subprocess.run(
                cmd,
                input=probe_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=eff_timeout,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
            stdout = proc.stdout.decode("utf-8", errors="replace").strip()
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            if _WINDOWS_REMOTE_HINT_RE.search(stdout + "\n" + stderr):
                msg = (
                    "SSH offload supports Linux/macOS (POSIX) targets only; remote appears to be Windows. "
                    "Use the Paired Helper (HTTP) backend (`lts-fleet compile-worker`)."
                )
                return BackendHealth(
                    ok=False,
                    backend_name=self.name,
                    message=msg,
                    latency_ms=latency_ms,
                    total_slots=0,
                    free_slots=0,
                    nodes=[
                        {
                            "id": self.node_id,
                            "transport": "ssh",
                            "tags": list(self.tags),
                            "ok": False,
                            "max_slots": 0,
                            "free_slots": 0,
                            "latency_ms": latency_ms,
                            "message": msg,
                        }
                    ],
                )
            if proc.returncode != 0 or not stdout:
                stderr_snip = sanitize_error_for_client(stderr[:4096], max_len=200) or "empty response"
                msg = f"ssh probe failed (rc={proc.returncode}): {stderr_snip}"
                return BackendHealth(
                    ok=False,
                    backend_name=self.name,
                    message=msg,
                    latency_ms=latency_ms,
                    total_slots=0,
                    free_slots=0,
                    nodes=[
                        {
                            "id": self.node_id,
                            "transport": "ssh",
                            "tags": list(self.tags),
                            "ok": False,
                            "max_slots": 0,
                            "free_slots": 0,
                            "latency_ms": latency_ms,
                            "message": msg,
                        }
                    ],
                )
            info = self._parse_sentinel_result(stdout, sentinel=_HEALTH_SENTINEL)
            if not isinstance(info, dict):
                raise ValueError("missing or malformed health probe sentinel JSON")
        except subprocess.TimeoutExpired:
            latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
            msg = f"ssh probe timed out after {eff_timeout:.1f}s"
            return BackendHealth(
                ok=False,
                backend_name=self.name,
                message=msg,
                latency_ms=latency_ms,
                total_slots=0,
                free_slots=0,
                nodes=[
                    {
                        "id": self.node_id,
                        "transport": "ssh",
                        "tags": list(self.tags),
                        "ok": False,
                        "max_slots": 0,
                        "free_slots": 0,
                        "latency_ms": latency_ms,
                        "message": msg,
                    }
                ],
            )
        except Exception as exc:
            latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
            msg = f"ssh probe error: {sanitize_error_for_client(exc)}"
            return BackendHealth(
                ok=False,
                backend_name=self.name,
                message=msg,
                latency_ms=latency_ms,
                total_slots=0,
                free_slots=0,
                nodes=[
                    {
                        "id": self.node_id,
                        "transport": "ssh",
                        "tags": list(self.tags),
                        "ok": False,
                        "max_slots": 0,
                        "free_slots": 0,
                        "latency_ms": latency_ms,
                        "message": msg,
                    }
                ],
            )

        remote_os = str(info.get("os") or "")
        if _is_windows_os_label(remote_os):
            msg = (
                "SSH offload supports Linux/macOS (POSIX) targets only; remote OS is Windows. "
                "Use the Paired Helper (HTTP) backend (`lts-fleet compile-worker`)."
            )
            return BackendHealth(
                ok=False,
                backend_name=self.name,
                message=msg,
                latency_ms=latency_ms,
                total_slots=0,
                free_slots=0,
                nodes=[
                    {
                        "id": self.node_id,
                        "transport": "ssh",
                        "tags": list(self.tags),
                        "ok": False,
                        "os": remote_os,
                        "arch": str(info.get("arch") or ""),
                        "max_slots": 0,
                        "free_slots": 0,
                        "latency_ms": latency_ms,
                        "message": msg,
                    }
                ],
            )

        lake_ok = bool(info.get("lake"))
        fc_ok = bool(info.get("fc_ok"))
        fcntl_ok = bool(info.get("fcntl_ok", True))
        remote_tc = str(info.get("toolchain_sha256") or "")
        local_tc = _local_toolchain_sha256(self.cfg)
        local_missing_only = bool(remote_tc) and not bool(local_tc)
        tc_match = (
            (local_tc == remote_tc)
            if (bool(local_tc) and bool(remote_tc))
            else local_missing_only
        )

        raw_probed_ram = info.get("ram_gb")
        # Fall back to 16.0 GiB if neither configured ram_gb nor a remote host RAM probe is available.
        ram_gb = self.ram_gb if self.ram_gb is not None else 16.0
        if raw_probed_ram is not None and not isinstance(raw_probed_ram, bool):
            try:
                pr = float(raw_probed_ram)
                if math.isfinite(pr) and pr > 0:
                    ram_gb = pr
            except (TypeError, ValueError, OverflowError):
                pass
        cores = max(0, int(info.get("cores") or 0))
        total_slots = compute_remote_slots(
            ram_gb,
            max_slots_override=self.max_slots_override,
            logical_cpus=cores or None,
            aggressiveness=self.aggressiveness,
        )
        active = max(0, int(info.get("active_slots") or 0))
        free_slots = max(0, total_slots - active)

        ok = lake_ok and fc_ok and fcntl_ok and tc_match
        reasons: list[str] = []
        if info.get("error"):
            reasons.append(sanitize_error_for_client(info["error"]))
        if not fcntl_ok:
            reasons.append("remote POSIX fcntl unavailable")
        if not lake_ok:
            reasons.append("remote lake not found")
        if not fc_ok:
            reasons.append(f"remote_fc_dir missing lakefile ({self.remote_fc_dir or 'unset'})")
        if not remote_tc:
            reasons.append("remote lean-toolchain missing or empty")
        elif local_tc and local_tc != remote_tc:
            reasons.append(f"lean-toolchain mismatch (local={local_tc[:10]} vs remote={remote_tc[:10]})")
        if ok:
            suffix = "; local lean-toolchain not provisioned yet" if local_missing_only else ""
            msg = f"ssh ready ({free_slots}/{total_slots} slots free, {ram_gb:.1f} GiB RAM, {latency_ms:.0f}ms{suffix})"
        else:
            msg = "; ".join(reasons)
        return BackendHealth(
            ok=ok,
            backend_name=self.name,
            message=msg,
            latency_ms=latency_ms,
            total_slots=total_slots if ok else 0,
            free_slots=free_slots if ok else 0,
            nodes=[
                {
                    "id": self.node_id,
                    "transport": "ssh",
                    "tags": list(self.tags),
                    "ok": ok,
                    "os": remote_os,
                    "arch": str(info.get("arch") or ""),
                    "cores": cores,
                    "ram_gb": ram_gb,
                    "active_slots": active,
                    "max_slots": total_slots,
                    "free_slots": free_slots if ok else 0,
                    "toolchain_sha256": remote_tc,
                    "toolchain_match": tc_match,
                    "latency_ms": latency_ms,
                    "message": msg,
                }
            ],
        )

    def status(self) -> dict[str, Any]:
        return self.health_check().to_dict()
