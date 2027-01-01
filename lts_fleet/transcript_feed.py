"""Strictly read-only, bounded-seek session transcript reader for Overseer & Solver side rails.

Supports:
  - Live CLI pool logs (`logs/daemons/pool_<pool>_<worker>.log`, `overseer_<harness>.log`)
    from Codex, Claude Code, Gemini CLI, and Grok Build, parsed into structured
    assistant/thinking/tool/session entries with secret redaction.
  - Native external session transcripts (Codex JSONL, Claude Code JSONL, Antigravity JSONL,
    Gemini CLI JSON) matched strictly to the active workspace root via structured workspace
    metadata or path-boundary checks, excluding subagent sessions, using bounded head/tail
    seeks (never loading whole files), and redacting secrets on all returned fields.
"""
from __future__ import annotations

from collections import deque
import json
import os
import posixpath
import re
import stat
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import (
    FleetConfig,
    is_link_or_junction,
    is_unc_or_network_path,
    normalize_worker_id,
    redact_text_secrets,
)
from .harnesses.dispatch import CLI_DISPATCH_HARNESSES
from .harnesses.registry import _HARNESS_SPECS

HARNESS_LABELS: dict[str, str] = {
    **{hid: str(spec.get("display_name") or hid.title()) for hid, spec in _HARNESS_SPECS.items()},
    "generic-mcp": "Any AI App (MCP)",
}
_HARNESS_LABELS = HARNESS_LABELS

_OVERSEER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_SESSION_BANNER_RE = re.compile(r"^===\s*lts-fleet\s+pool\s+start\s*@\s*([^|\s=]+)(?:\s*\|\s*(.*?))?\s*===$", re.I)
_OVERSEER_CYCLE_RE = re.compile(r"^===\s*lts-fleet\s+overseer\s+cycle\s+complete\s*@\s*([^|\s=]+)(?:\s*\|\s*(.*?))?\s*===$", re.I)
_OVERSEER_CHECKIN_RE = re.compile(r"^===\s*lts-fleet\s+overseer\s+check-in\s*@\s*([^|\s=]+)(?:\s*\|\s*(.*?))?\s*===$", re.I)
_OVERSEER_INTERRUPTED_RE = re.compile(r"^===\s*lts-fleet\s+overseer\s+interrupted\s*@\s*([^|\s=]+)(?:\s*\|\s*(.*?))?\s*===$", re.I)
_OVERSEER_GENERIC_BANNER_RE = re.compile(r"^===\s*lts-fleet\s+overseer\s+([^@=]{1,64}?)\s*@\s*([^|\s=]+)(?:\s*\|\s*(.*?))?\s*===$", re.I)
_MODEL_HDR_RE = re.compile(r"^model:\s*(.+?)\s*$", re.I)
_EFFORT_HDR_RE = re.compile(r"^(?:reasoning\s+)?effort:\s*(.+?)\s*$", re.I)
_SESSION_ID_HDR_RE = re.compile(r"^session\s+id:\s*(.+?)\s*$", re.I)
_EXEC_STATUS_RE = re.compile(r"^\s*(succeeded|failed|exited\s+-?\d+|killed|timed\s+out)\s+in\s+([\d.]+(?:ms|s)):\s*$", re.I)
_THINKING_LINE_RE = re.compile(r"^\*\*([^*\n]{2,200})\*\*$")
_EXIT_CODE_RE = re.compile(r"\bEXIT=(-?\d+)\b")
_PWSH_BOILERPLATE = "Attempting to perform the InitializeDefaultDrives operation on the 'FileSystem' provider failed."
_WRAPPER_CMD_RE = re.compile(
    r'^\s*"?[^"]*(?:pwsh|powershell|bash|sh|zsh|cmd)(?:\.exe)?"?\s+(?:-[A-Za-z]+\s+)*?(?:-Command|-c|/c)\s+',
    re.I,
)
_EXEC_CWD_SUFFIX_RE = re.compile(r"\s+in\s+(?:[A-Za-z]:\\|/)[^\n]+$")
_PWSH_PREAMBLE_RE = re.compile(
    r"^(?:\[Console\]::OutputEncoding\s*=\s*[^;]+;\s*|\$OutputEncoding\s*=\s*[^;]+;\s*|chcp\s+\d+[^;]*;\s*)+",
    re.I,
)
_MCP_TOOL_LINE_RE = re.compile(
    r"^mcp:\s+(\S+)\s+(started|\(completed\)|completed|failed|error)(?:\s|$)",
    re.I,
)
_WEB_SEARCH_LINE_RE = re.compile(r"^web\s+search:\s*(.*)$", re.I)
_NOISE_PREFIXES = (
    "hook:",
    "reading additional input from stdin",
    "openai codex v",
    "warning: under-development features enabled",
    "warning: untrusted project-local configuration",
    "provider:",
    "approval:",
    "sandbox:",
    "reasoning summaries:",
    "workdir:",
    "tokens used",
)

_HEAD_SCAN_BYTES = 24576
_HEAD_LINE1_RETRY_CAP = 262144
_SINGLE_LINE_RETRY_CAP = 1024 * 1024
_GEMINI_MAX_BYTES = 8 * 1024 * 1024
_GEMINI_TAIL_BYTES = 1024 * 1024
_GEMINI_RECOVERY_TAIL_BYTES = 512 * 1024
_GEMINI_RECOVERY_MAX_PROBES = 4000
_TOOL_CMD_MAX_LINES = 20
_TOOL_CMD_MAX_CHARS = 2000
_CODEX_SCAN_LIMIT = 40
_CLAUDE_SCAN_LIMIT = 48
_CLAUDE_PROJECT_DIR_LIMIT = 40
_ANTIGRAVITY_SCAN_LIMIT = 15
_GEMINI_SCAN_LIMIT = 10

_ENTRY_REDACT_FIELDS: frozenset[str] = frozenset(
    {"title", "body", "text", "command", "output", "meta", "summary"}
)
_STRUCTURED_PATH_KEYS: frozenset[str] = frozenset(
    {
        "cwd",
        "workdir",
        "working_directory",
        "workingdirectory",
        "workspace",
        "workspace_root",
        "workspaceroot",
        "workspace_path",
        "workspacepath",
        "workspace_uri",
        "workspaceuri",
        "workspace_uris",
        "workspaceuris",
        "project_path",
        "projectpath",
        "project_root",
        "projectroot",
    }
)
_GEMINI_JSON_PATH_FIELD_RE = re.compile(
    r'"(?:cwd|workdir|workingDirectory|working_directory|workspace|'
    r'projectPath|project_path|projectRoot|project_root|'
    r'workspacePath|workspace_path|workspaceRoot|workspace_root|'
    r'workspaceUri|workspace_uri)"\s*:\s*"((?:\\.|[^"\\])*)"'
    r'|"(?:workspaceUris|workspace_uris)"\s*:\s*\[([^\]]{0,4096})\]'
)
_GEMINI_JSON_SUBAGENT_RE = re.compile(
    r'"(?:isSubagent|is_subagent|isSidechain|is_sidechain|subagent)"\s*:\s*(?:true\b|"[^"]+"|\{)'
    r'|"(?:parentSessionId|parent_session_id|parentConversationId|parent_conversation_id|subagentType|subagent_type)"\s*:\s*"[^"]+"'
    r'|"(?:agentType|agent_type|sessionType|session_type|kind|role)"\s*:\s*"subagent"',
    re.I,
)
_SOLVER_PROMPT_RE = re.compile(
    r"(?:"
    r"#\s*lefttosolve\s+solver\s+agent\s+prompt"
    r"|ready-to-paste\s+prompt\s+for\s+solver\s+[`'\"]?[a-z0-9][a-z0-9_-]*[`'\"]?"
    r"|generated\s+by\s+[`'\"]?lts-fleet\s+prompts[`'\"]?\s+for\s+worker\s+[`'\"]?[a-z0-9][a-z0-9_-]*[`'\"]?"
    r"|you\s+are\s+\*{0,2}solver\s+[`'\"]?[a-z0-9][a-z0-9_-]*[`'\"]?\*{0,2}"
    r"|run\s+as\s+solver\s+worker\s+[`'\"]?[a-z0-9][a-z0-9_-]*[`'\"]?(?![a-z0-9_-])"
    r"|fetch\s+mcp\s+prompt\s+[`'\"]?solver-[a-z0-9][a-z0-9_-]*[`'\"]?(?![a-z0-9_-])"
    r"|read\s+[`'\"]?[^`'\"]*prompts[/\\]+ready[/\\]+solver-[a-z0-9][a-z0-9_-]*\.md\b"
    r"|\brole\s*=\s*solver\b"
    r"|\blts_role[\"'=:\s]+solver\b"
    r")",
    re.I,
)
_OVERSEER_PROMPT_RE = re.compile(
    r"(?:"
    r"#\s*lefttosolve\s+fleet\s+overseer\s+prompt"
    r"|you\s+are\s+the\s+\*{0,2}active\s+fleet\s+overseer\*{0,2}"
    r"|generated\s+by\s+[`'\"]?lts-fleet\s+prompts[`'\"]?\s+for\s+(?:the\s+)?overseer"
    r"|\boverseer(?:-[a-z0-9][a-z0-9_-]*)?\.md\b"
    r"|\brole\s*=\s*overseer\b"
    r"|\blts_role[\"'=:\s]+overseer\b"
    r")",
    re.I,
)
_EXPLICIT_SOLVER_ID_RE = re.compile(
    r"(?:ready-to-paste\s+prompt\s+for\s+solver|you\s+are\s+\*{0,2}solver|run\s+as\s+solver\s+worker)\s+[`'\"]?([a-z0-9][a-z0-9_-]*)[`'\"]?(?![a-z0-9_-])"
    r"|prompts[/\\]+ready[/\\]+solver-([a-z0-9][a-z0-9_-]*)\.md\b"
    r"|fetch\s+mcp\s+prompt\s+[`'\"]?solver-([a-z0-9][a-z0-9_-]*)[`'\"]?(?![a-z0-9_-])",
    re.I,
)


def _extract_explicit_solver_id(txt: str) -> str:
    m_exp = _EXPLICIT_SOLVER_ID_RE.search(txt)
    if not m_exp:
        return ""
    for grp in m_exp.groups():
        if grp:
            return grp.lower()
    return ""

_MATCH_CACHE_TTL_SEC = 10.0
_MATCH_CACHE_MAX_ENTRIES = 128
_CLAUDE_SCAN_CACHE_TTL_SEC = 15.0
_CLAUDE_SCAN_CACHE_MAX_ENTRIES = 16
_HARNESS_SCAN_CACHE_TTL_SEC = 15.0
_HARNESS_SCAN_CACHE_MAX_ENTRIES = 16
_PARSED_TX_CACHE_MAX_ENTRIES = 64
_RUNTIME_STATUS_CACHE_TTL_SEC = 6.5
_RUNTIME_STATUS_CACHE_MAX_ENTRIES = 32
_MATCH_CACHE_LOCK = threading.Lock()
_MATCH_INFLIGHT: dict[tuple[str, str, str, str], threading.Event] = {}
_MATCH_CACHE: dict[tuple[str, str, str, str], tuple[float, tuple[str, Path] | None, dict[str, Any]]] = {}
_CLAUDE_SCAN_CACHE: dict[tuple[str, ...], tuple[float, list[tuple[float, int, Path]]]] = {}
_HARNESS_SCAN_CACHE: dict[tuple[str, tuple[str, ...]], tuple[float, list[tuple[float, int, Path]]]] = {}
_PARSED_TX_CACHE_LOCK = threading.Lock()
_PARSED_TX_CACHE: dict[tuple[Any, ...], tuple[list[dict[str, Any]], dict[str, str], bool]] = {}
_RUNTIME_STATUS_CACHE_LOCK = threading.Lock()
_RUNTIME_STATUS_INFLIGHT: dict[tuple[str, str, str], threading.Event] = {}
_RUNTIME_STATUS_CACHE: dict[tuple[str, str, str], tuple[float, Any, dict[str, Any]]] = {}


def _canonical_path(raw: str) -> str:
    """Normalize a path or `file://` URI into slash-separated `normcase(normpath(...))` without trailing slash."""
    s = str(raw or "").strip()
    if not s:
        return ""
    if s.lower().startswith("file://"):
        parsed = urllib.parse.urlparse(s)
        netloc = (parsed.netloc or "").strip()
        path_part = urllib.parse.unquote(parsed.path or "")
        if netloc and netloc.lower() not in ("localhost",):
            return os.path.normcase(f"//{netloc}{posixpath.normpath('/' + path_part.lstrip('/'))}").replace("\\", "/").rstrip("/")
        s = path_part
        if len(s) >= 3 and s[0] == "/" and s[2] == ":" and s[1].isalpha():
            s = s[1:]
    # Preserve UNC/network prefixes BEFORE unescaping JSON double backslashes
    if is_unc_or_network_path(s):
        norm_unc = s.replace("\\", "/")
        return os.path.normcase(norm_unc.rstrip("/")).replace("\\", "/")
    s = s.replace("\\\\", "\\")
    if is_unc_or_network_path(s):
        return os.path.normcase(s.replace("\\", "/").rstrip("/")).replace("\\", "/")
    try:
        p = Path(s)
        if p.is_absolute() and not is_link_or_junction(p):
            s = str(p.resolve())
    except (OSError, RuntimeError, ValueError):
        pass
    s = s.replace("\\", "/")
    if len(s) >= 2 and s[1] == ":" and s[0].isalpha():
        drive = s[:2]
        rest = posixpath.normpath("/" + s[2:].lstrip("/"))
        out = drive + ("" if rest == "/" else rest)
    else:
        out = posixpath.normpath(s)
    out = out.rstrip("/")
    return os.path.normcase(out).replace("\\", "/")


def _norm_path_key(raw: str) -> str:
    return _canonical_path(raw)


def _redact_entry(entry: dict[str, Any]) -> dict[str, Any]:
    out = dict(entry)
    for k in _ENTRY_REDACT_FIELDS:
        v = out.get(k)
        if isinstance(v, str) and v:
            out[k] = redact_text_secrets(v)
    return out


def _redact_entries_and_meta(
    entries: list[dict[str, Any]],
    meta: dict[str, str],
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    clean_entries = [_redact_entry(e) for e in entries]
    clean_meta = {
        k: (redact_text_secrets(v) if isinstance(v, str) and v else v)
        for k, v in meta.items()
    }
    return clean_entries, clean_meta


def _parse_ts_epoch(raw: Any) -> float:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    s = str(raw or "").strip()
    if not s:
        return 0.0
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return 0.0


def _safe_stat_reg_file(path: Path) -> os.stat_result | None:
    """Return `lstat()` for a non-link regular file without following symlinks/junctions, or None."""
    try:
        if is_link_or_junction(path):
            return None
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    return st


def _open_reg_file_nofollow(
    path: Path,
    expected_stat: os.stat_result | None = None,
) -> Any | None:
    """Open a non-link regular file for binary reading without following symlinks or junctions."""
    try:
        if is_link_or_junction(path):
            return None
    except OSError:
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            os.close(fd)
            return None
        if expected_stat is not None:
            exp_dev = int(getattr(expected_stat, "st_dev", 0) or 0)
            exp_ino = int(getattr(expected_stat, "st_ino", 0) or 0)
            cur_dev = int(getattr(fst, "st_dev", 0) or 0)
            cur_ino = int(getattr(fst, "st_ino", 0) or 0)
            if exp_dev and exp_ino and cur_dev and cur_ino and (cur_dev, cur_ino) != (exp_dev, exp_ino):
                os.close(fd)
                return None
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    try:
        return os.fdopen(fd, "rb")
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _safe_stat_dir(path: Path) -> os.stat_result | None:
    """Return `stat()` for a non-link directory in a single TOCTOU-safe call, or None."""
    try:
        if is_link_or_junction(path):
            return None
        st = path.stat()
    except OSError:
        return None
    if not stat.S_ISDIR(st.st_mode):
        return None
    return st


def _read_head_bytes(path: Path, max_bytes: int = 24576) -> bytes:
    st = _safe_stat_reg_file(path)
    if st is None:
        return b""
    fh = _open_reg_file_nofollow(path, expected_stat=st)
    if fh is None:
        return b""
    try:
        with fh:
            return fh.read(max(0, int(max_bytes)))
    except OSError:
        return b""


def _read_jsonl_head_text(path: Path, max_bytes: int = _HEAD_SCAN_BYTES) -> tuple[str, bool]:
    """Read JSONL header bytes, retrying line 1 up to `_HEAD_LINE1_RETRY_CAP` if truncated.

    Returns `(head_text, line1_still_truncated)`.
    """
    st = _safe_stat_reg_file(path)
    if st is None:
        return "", False
    fh = _open_reg_file_nofollow(path, expected_stat=st)
    if fh is None:
        return "", False
    try:
        with fh:
            fsize = int(os.fstat(fh.fileno()).st_size)
            cap = max(1024, int(max_bytes))
            raw = fh.read(cap)
            if not raw:
                return "", False
            if b"\n" not in raw and fsize > len(raw):
                retry_cap = min(fsize, max(cap, _HEAD_LINE1_RETRY_CAP))
                if retry_cap > len(raw):
                    fh.seek(0, os.SEEK_SET)
                    raw = fh.read(retry_cap)
            line1_trunc = (b"\n" not in raw and fsize > len(raw))
            return raw.decode("utf-8", errors="replace"), line1_trunc
    except OSError:
        return "", False


def _read_tail_bytes(path: Path, max_bytes: int = 131072) -> tuple[bytes, int, float]:
    """Read at most `max_bytes` from EOF via `seek()`. Returns `(data, file_size, mtime_epoch)`."""
    st = _safe_stat_reg_file(path)
    if st is None:
        return b"", 0, 0.0
    fh = _open_reg_file_nofollow(path, expected_stat=st)
    if fh is None:
        return b"", 0, 0.0
    try:
        with fh:
            fst = os.fstat(fh.fileno())
            size = int(fst.st_size)
            mtime = float(fst.st_mtime)
            if size <= 0:
                return b"", 0, mtime
            cap = max(1024, int(max_bytes))
            start = max(0, size - cap)
            fh.seek(start, os.SEEK_SET)
            raw = fh.read(cap)
        if start > 0:
            nl = raw.find(b"\n")
            if nl >= 0 and nl + 1 < len(raw):
                raw = raw[nl + 1 :]
        return raw, size, mtime
    except OSError:
        return b"", 0, 0.0


def _read_tail_bytes_checked(
    path: Path,
    max_bytes: int = 131072,
    *,
    retry_cap: int | None = None,
    allow_partial_line: bool = False,
) -> tuple[bytes, int, float, bool]:
    """Read EOF tail, retrying up to `retry_cap` when a single line spans past `max_bytes`.

    Returns `(data, file_size, mtime_epoch, truncated_single_line)`.
    """
    st = _safe_stat_reg_file(path)
    if st is None:
        return b"", 0, 0.0, False
    fh = _open_reg_file_nofollow(path, expected_stat=st)
    if fh is None:
        return b"", 0, 0.0, False
    try:
        with fh:
            fst = os.fstat(fh.fileno())
            size = int(fst.st_size)
            mtime = float(fst.st_mtime)
            if size <= 0:
                return b"", 0, mtime, False
            cap = max(1024, int(max_bytes))
            eff_retry = _SINGLE_LINE_RETRY_CAP if retry_cap is None else int(retry_cap)
            start = max(0, size - cap)
            fh.seek(start, os.SEEK_SET)
            raw = fh.read(cap)
            if start > 0:
                nl = raw.find(b"\n")
                if nl >= 0 and nl + 1 < len(raw):
                    return raw[nl + 1 :], size, mtime, False
                big_cap = min(size, max(cap, eff_retry))
                if big_cap > cap:
                    start = max(0, size - big_cap)
                    fh.seek(start, os.SEEK_SET)
                    raw = fh.read(big_cap)
                if start > 0:
                    nl2 = raw.find(b"\n")
                    if nl2 >= 0 and nl2 + 1 < len(raw):
                        return raw[nl2 + 1 :], size, mtime, False
                    if allow_partial_line:
                        return raw, size, mtime, True
                    # Seek backward past the oversized trailing line so earlier valid lines stay visible
                    line_end = start
                    chunk_sz = 65536
                    prev_end = -1
                    while line_end > 0 and prev_end < 0:
                        rstart = max(0, line_end - chunk_sz)
                        fh.seek(rstart, os.SEEK_SET)
                        buf = fh.read(line_end - rstart)
                        if not buf:
                            break
                        pos_nl = buf.rfind(b"\n")
                        if pos_nl >= 0:
                            prev_end = rstart + pos_nl + 1
                            break
                        line_end = rstart
                    if prev_end > 0:
                        p_start = max(0, prev_end - cap)
                        fh.seek(p_start, os.SEEK_SET)
                        p_raw = fh.read(prev_end - p_start)
                        if p_start > 0:
                            p_nl = p_raw.find(b"\n")
                            if p_nl >= 0 and p_nl + 1 < len(p_raw):
                                p_raw = p_raw[p_nl + 1 :]
                        return p_raw, size, mtime, True
                    return b"", size, mtime, True
        return raw, size, mtime, False
    except OSError:
        return b"", 0, 0.0, False


def _read_gemini_json_file(
    path: Path,
    *,
    max_bytes: int | None = None,
    tail_bytes: int | None = None,
) -> tuple[bytes, int, float, bool]:
    """Read a Gemini CLI session JSON file up to `max_bytes`, or tail `tail_bytes` if over cap.

    Returns `(data, file_size, mtime_epoch, over_cap)`.
    """
    st = _safe_stat_reg_file(path)
    if st is None:
        return b"", 0, 0.0, False
    fh = _open_reg_file_nofollow(path, expected_stat=st)
    if fh is None:
        return b"", 0, 0.0, False
    try:
        with fh:
            fst = os.fstat(fh.fileno())
            size = int(fst.st_size)
            mtime = float(fst.st_mtime)
            if size <= 0:
                return b"", 0, mtime, False
            eff_max = _GEMINI_MAX_BYTES if max_bytes is None else int(max_bytes)
            eff_tail = _GEMINI_TAIL_BYTES if tail_bytes is None else int(tail_bytes)
            cap = max(1024, eff_max)
            if size <= cap:
                return fh.read(cap), size, mtime, False
            tcap = min(size, max(1024, eff_tail))
            fh.seek(max(0, size - tcap), os.SEEK_SET)
            return fh.read(tcap), size, mtime, True
    except OSError:
        return b"", 0, 0.0, False


def _clean_tool_output(raw: str, max_chars: int = 2400) -> str:
    if not raw:
        return ""
    lines = [
        ln.rstrip()
        for ln in str(raw).replace("\r\n", "\n").replace("\r", "\n").splitlines()
        if _PWSH_BOILERPLATE not in ln
    ]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    text = "\n".join(lines)
    if len(text) > max_chars:
        return text[:max_chars].rstrip() + "\n… (truncated)"
    return text


def _summarize_exec_command(cmd: str) -> str:
    raw = " ".join(str(cmd or "").replace("\r", " ").replace("\n", " ").split()).strip()
    if not raw:
        return "exec"
    raw = _EXEC_CWD_SUFFIX_RE.sub("", raw).strip()
    inner = _WRAPPER_CMD_RE.sub("", raw).strip()
    if len(inner) >= 2 and inner[0] == inner[-1] and inner[0] in ('"', "'"):
        inner = inner[1:-1].strip()
    inner = _PWSH_PREAMBLE_RE.sub("", inner).strip()
    if not inner:
        inner = raw
    # Highlight common fleet / solver commands concisely
    m_fleet = re.search(r"\blts-fleet\s+([a-z-]+(?:\s+[a-z-]+)?)", inner, re.I)
    if m_fleet and len(inner) > 90:
        return f"lts-fleet {m_fleet.group(1)}"
    if "python" in inner.lower() and "@'" in inner:
        return "python inline script"
    if len(inner) > 92:
        return inner[:91].rstrip() + "…"
    return inner


def _format_duration_token(tok: str) -> str:
    t = str(tok or "").strip().lower()
    if t.endswith("ms"):
        try:
            ms = float(t[:-2])
            if ms >= 1000:
                return f"{ms / 1000.0:.1f}s"
            return f"{int(round(ms))}ms"
        except ValueError:
            return t
    return t


def _is_noise_line(stripped: str) -> bool:
    if not stripped:
        return False
    low = stripped.lower()
    if low == "--------":
        return True
    if low.startswith("<frozen runpy>:"):
        return True
    if "runtimewarning:" in low and "lts_fleet.harnesses.dispatch" in low:
        return True
    if any(low.startswith(pfx) for pfx in _NOISE_PREFIXES):
        return True
    return False


def _is_standalone_marker(stripped: str) -> str | None:
    if stripped in ("codex", "claude", "assistant", "gemini", "grok"):
        return "assistant"
    if stripped == "user":
        return "user"
    if stripped == "exec":
        return "tool"
    return None


def _format_overseer_banner_meta(raw_meta: str) -> str:
    txt = str(raw_meta or "").strip()
    if not txt:
        return ""
    m_cyc = re.search(r"\bcycle=(\d+)\b", txt, re.I)
    if m_cyc:
        return f"cycle {m_cyc.group(1)}"
    return ""


def _mark_tool_interrupted(entry: dict[str, Any]) -> None:
    if entry.get("kind") != "tool" or entry.get("status") != "running":
        return
    entry["status"] = "warn"
    meta_str = str(entry.get("meta") or "").strip()
    if "interrupted" not in meta_str.lower():
        entry["meta"] = f"{meta_str} · interrupted" if meta_str else "interrupted"


def _extract_header_metadata_from_lines(lines: list[str], meta: dict[str, str]) -> None:
    """Populate missing `model`, `effort`, and `session_id` fields from startup header lines."""
    for raw_ln in lines:
        st = raw_ln.strip()
        if not st:
            continue
        if not meta.get("model"):
            m_mod = _MODEL_HDR_RE.match(st)
            if m_mod:
                meta["model"] = m_mod.group(1).strip()[:80]
        if not meta.get("effort"):
            m_eff = _EFFORT_HDR_RE.match(st)
            if m_eff:
                meta["effort"] = m_eff.group(1).strip().lower()[:32]
        if not meta.get("session_id"):
            m_sid = _SESSION_ID_HDR_RE.match(st)
            if m_sid:
                meta["session_id"] = m_sid.group(1).strip()[:80]
        if meta.get("model") and meta.get("effort") and meta.get("session_id"):
            break


_AGY_CLI_EFFORT_SUFFIX_RE = re.compile(r"^(.*?)-(low|medium|high|xhigh|max)$", re.I)


def _parse_agy_stream_json_log(
    lines: list[str],
    *,
    h_label: str,
    max_entries: int,
    match_session_banner: Any,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Parse `agy -p --output-format stream-json` NDJSON logs (with interleaved banners/stderr)."""
    entries: list[dict[str, Any]] = []
    meta: dict[str, str] = {"model": "", "effort": "", "session_id": ""}
    resp_bufs: dict[str, list[str]] = {}
    tool_entries: dict[str, dict[str, Any]] = {}
    saw_resp_in_session = False

    def _flush_pending_responses() -> None:
        nonlocal saw_resp_in_session
        for key in list(resp_bufs.keys()):
            txt = "".join(resp_bufs.pop(key)).strip()
            if txt:
                entries.append(
                    {
                        "kind": "assistant",
                        "ts": "",
                        "title": h_label,
                        "body": txt[:2400],
                        "meta": "",
                        "status": "",
                    }
                )
                saw_resp_in_session = True

    def _fmt_dur(raw_dur: Any) -> str:
        if isinstance(raw_dur, (int, float)) and not isinstance(raw_dur, bool) and raw_dur >= 0:
            return f"{float(raw_dur):.1f}s" if float(raw_dur) < 60 else f"{float(raw_dur) / 60.0:.1f}m"
        return ""

    for raw_ln in lines:
        st = raw_ln.strip()
        if not st:
            continue
        banner = match_session_banner(st)
        if banner is not None:
            _flush_pending_responses()
            tool_entries.clear()
            saw_resp_in_session = False
            entries.append(banner)
            continue
        if st.startswith("{"):
            try:
                obj = json.loads(st)
            except ValueError:
                obj = None
            if isinstance(obj, dict) and obj.get("event") in ("init", "step_update", "result"):
                ev_type = obj.get("event")
                if ev_type == "init":
                    cid = obj.get("conversation_id")
                    if isinstance(cid, str) and cid.strip():
                        meta["session_id"] = cid.strip()[:80]
                    init_obj = obj.get("init") if isinstance(obj.get("init"), dict) else {}
                    raw_m = init_obj.get("model")
                    if isinstance(raw_m, str) and raw_m.strip():
                        rm = raw_m.strip()[:80]
                        m_suf = _AGY_CLI_EFFORT_SUFFIX_RE.match(rm)
                        if m_suf and m_suf.group(1).strip():
                            meta["model"] = m_suf.group(1).strip()[:80]
                            meta["effort"] = m_suf.group(2).strip().lower()[:32]
                        else:
                            meta["model"] = rm
                    continue
                if ev_type == "step_update":
                    su = obj.get("step_update") if isinstance(obj.get("step_update"), dict) else {}
                    step_type = str(su.get("step_type") or "").strip().lower()
                    state_tok = str(su.get("state") or "").strip().upper()
                    step_key = str(su.get("step_index") if su.get("step_index") is not None else "")
                    if step_type == "agent_response":
                        delta = su.get("text_delta")
                        if isinstance(delta, str) and delta:
                            resp_bufs.setdefault(step_key, []).append(delta)
                        if state_tok == "DONE":
                            txt = "".join(resp_bufs.pop(step_key, [])).strip()
                            if txt:
                                dur_s = _fmt_dur(su.get("duration_seconds"))
                                entries.append(
                                    {
                                        "kind": "assistant",
                                        "ts": "",
                                        "title": h_label,
                                        "body": txt[:2400],
                                        "meta": dur_s,
                                        "status": "",
                                    }
                                )
                                saw_resp_in_session = True
                    elif step_type == "tool":
                        tinfo = su.get("tool_info") if isinstance(su.get("tool_info"), dict) else {}
                        tname = str(su.get("tool_name") or tinfo.get("name") or "tool").strip()
                        params = tinfo.get("parameters")
                        params_s = params if isinstance(params, str) else (
                            json.dumps(params, ensure_ascii=False) if params is not None else ""
                        )
                        out_raw = str(tinfo.get("output") or "")
                        err_obj = tinfo.get("error") if isinstance(tinfo.get("error"), dict) else None
                        if err_obj and not out_raw:
                            err_msg = str(err_obj.get("message") or err_obj.get("type") or "error")
                            out_raw = err_msg
                        meta_parts: list[str] = []
                        dur_s = _fmt_dur(su.get("duration_seconds"))
                        if dur_s:
                            meta_parts.append(dur_s)
                        if err_obj:
                            status = "err"
                            etype = str(err_obj.get("type") or "").strip()
                            if etype:
                                meta_parts.append(etype[:40])
                        elif state_tok == "DONE":
                            status = "ok"
                        else:
                            status = "running"
                        rec = {
                            "kind": "tool",
                            "ts": "",
                            "title": _summarize_exec_command(f"{tname}: {params_s}" if params_s else tname),
                            "command": params_s[:1500],
                            "output": _clean_tool_output(out_raw),
                            "body": "",
                            "meta": " · ".join(meta_parts),
                            "status": status,
                        }
                        if step_key and step_key in tool_entries:
                            tool_entries[step_key].update(rec)
                        else:
                            entries.append(rec)
                            if step_key:
                                tool_entries[step_key] = rec
                    continue
                if ev_type == "result":
                    _flush_pending_responses()
                    res_obj = obj.get("result") if isinstance(obj.get("result"), dict) else {}
                    cid = res_obj.get("conversation_id")
                    if isinstance(cid, str) and cid.strip() and not meta["session_id"]:
                        meta["session_id"] = cid.strip()[:80]
                    res_status = str(res_obj.get("status") or "").strip().upper()
                    err_txt = str(res_obj.get("error") or "").strip()
                    resp_txt = str(res_obj.get("response") or "").strip()
                    if res_status and res_status != "SUCCESS":
                        entries.append(
                            {
                                "kind": "assistant",
                                "ts": "",
                                "title": f"{h_label} error",
                                "body": (err_txt or f"Session ended with status {res_status}")[:2400],
                                "meta": res_status,
                                "status": "err",
                            }
                        )
                    elif resp_txt and not saw_resp_in_session:
                        entries.append(
                            {
                                "kind": "assistant",
                                "ts": "",
                                "title": h_label,
                                "body": resp_txt[:2400],
                                "meta": _fmt_dur(res_obj.get("duration_seconds")),
                                "status": "",
                            }
                        )
                        saw_resp_in_session = True
                    continue
        if _is_noise_line(st):
            continue
        low_st = st.lower()
        is_err_ln = any(tok in low_st for tok in ("error:", "failed", "authentication required", "rate limit", "quota", "429"))
        entries.append(
            {
                "kind": "assistant",
                "ts": "",
                "title": f"{h_label} error" if is_err_ln else h_label,
                "body": st[:2400],
                "meta": "",
                "status": "err" if is_err_ln else "",
            }
        )

    _flush_pending_responses()
    return _redact_entries_and_meta(entries[-max_entries:], meta)


def parse_cli_session_log(
    text: str,
    *,
    harness: str = "codex",
    max_entries: int = 80,
    role: str = "solver",
    is_running: bool | None = True,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Parse streaming CLI pool output into structured session transcript entries + metadata."""
    h_low = str(harness or "").strip().lower()
    h_label = HARNESS_LABELS.get(h_low, str(harness or "CLI").title())
    lines = str(text or "").replace("\r\n", "\n").replace("\r", "\n").splitlines()
    entries: list[dict[str, Any]] = []
    meta: dict[str, str] = {"model": "", "effort": "", "session_id": ""}

    # Enable Codex-style structured parsing only for Codex logs or when Codex startup headers + exec pair appear.
    has_exec_pair = False
    has_codex_header = False
    if h_low != "codex":
        for idx, ln in enumerate(lines[:60]):
            sl = ln.strip().lower()
            if sl.startswith(("workdir:", "session id:", "model:", "reasoning summaries:", "openai codex v")):
                has_codex_header = True
                break
        if has_codex_header:
            for idx, ln in enumerate(lines):
                if ln.strip() == "exec":
                    for next_ln in lines[idx + 1 : idx + 25]:
                        if _EXEC_STATUS_RE.match(next_ln):
                            has_exec_pair = True
                            break
                    if has_exec_pair:
                        break
    has_structured = (h_low == "codex") or (has_codex_header and has_exec_pair)

    def _emit_thinking(title: str) -> None:
        t = title.strip()
        if not t:
            return
        if entries and entries[-1]["kind"] == "thinking" and entries[-1]["title"] == t:
            return
        entries.append({"kind": "thinking", "ts": "", "title": t, "body": "", "meta": "", "status": ""})

    def _emit_text(kind: str, title: str, buf: list[str], cap: int = 2400) -> None:
        cleaned = [ln for ln in buf if not _is_noise_line(ln.strip())]
        while cleaned and not cleaned[0].strip():
            cleaned.pop(0)
        while cleaned and not cleaned[-1].strip():
            cleaned.pop()
        if not cleaned:
            return
        body = "\n".join(cleaned)
        if len(body) > cap:
            body = body[:cap].rstrip() + "\n… (truncated)"
        entries.append({"kind": kind, "ts": "", "title": title, "body": body, "meta": "", "status": ""})

    def _emit_tool(cmd_lines: list[str], status_word: str, dur_tok: str, out_lines: list[str]) -> None:
        cmd_text = "\n".join(cmd_lines).strip()
        out_text = _clean_tool_output("\n".join(out_lines))
        status = "running"
        meta_parts: list[str] = []
        if status_word:
            sw = status_word.lower()
            if sw == "succeeded":
                status = "ok"
            elif sw.startswith(("failed", "exited", "killed", "timed")):
                status = "err"
            if dur_tok:
                meta_parts.append(_format_duration_token(dur_tok))
            if sw.startswith("exited"):
                meta_parts.append(sw)
        # Highlight Lean compile exit status directly when present in command output
        m_exit = _EXIT_CODE_RE.search(out_text)
        if m_exit:
            code_val = m_exit.group(1)
            meta_parts.append(f"EXIT={code_val}")
            status = "ok" if code_val == "0" else "err"
        entries.append(
            {
                "kind": "tool",
                "ts": "",
                "title": _summarize_exec_command(cmd_text),
                "command": cmd_text[:1500],
                "output": out_text,
                "body": "",
                "meta": " · ".join(meta_parts),
                "status": status,
            }
        )

    def _match_session_banner(st: str) -> dict[str, Any] | None:
        m_chk = _OVERSEER_CHECKIN_RE.match(st)
        if m_chk:
            return {
                "kind": "session",
                "ts": m_chk.group(1),
                "title": "Check-in",
                "body": "",
                "meta": _format_overseer_banner_meta(m_chk.group(2) or ""),
                "status": "ok",
            }
        m_ban = _SESSION_BANNER_RE.match(st)
        if m_ban:
            banner_meta = (m_ban.group(2) or "").strip()
            is_ov_banner = role == "overseer" or bool(re.search(r"\brole=overseer\b", banner_meta, re.I))
            return {
                "kind": "session",
                "ts": m_ban.group(1),
                "title": "Check-in" if is_ov_banner else "Session started",
                "body": "",
                "meta": _format_overseer_banner_meta(banner_meta) if is_ov_banner else banner_meta[:80],
                "status": "ok",
            }
        m_int = _OVERSEER_INTERRUPTED_RE.match(st)
        if m_int:
            return {
                "kind": "session",
                "ts": m_int.group(1),
                "title": "Check-in stopped",
                "body": "",
                "meta": _format_overseer_banner_meta(m_int.group(2) or ""),
                "status": "warn",
            }
        m_cyc = _OVERSEER_CYCLE_RE.match(st)
        if m_cyc:
            return {
                "kind": "session",
                "ts": m_cyc.group(1),
                "title": "Cycle complete",
                "body": "",
                "meta": (m_cyc.group(2) or "").strip()[:80],
                "status": "ok",
            }
        m_gen = _OVERSEER_GENERIC_BANNER_RE.match(st)
        if m_gen:
            label = re.sub(r"\s+", " ", m_gen.group(1)).strip().title()
            low_l = label.lower()
            st_kind = "err" if any(k in low_l for k in ("error", "fail")) else (
                "warn" if any(k in low_l for k in ("warn", "quota", "exit", "stop", "skip", "pause")) else "ok"
            )
            return {
                "kind": "session",
                "ts": m_gen.group(2),
                "title": f"Overseer {label}"[:80],
                "body": "",
                "meta": (m_gen.group(3) or "").strip()[:80],
                "status": st_kind,
            }
        return None

    if h_low == "antigravity":
        for ln in lines:
            st = ln.strip()
            if st.startswith('{"event"'):
                try:
                    ev_obj = json.loads(st)
                except ValueError:
                    continue
                if isinstance(ev_obj, dict) and ev_obj.get("event") in ("init", "step_update", "result"):
                    return _parse_agy_stream_json_log(
                        lines,
                        h_label=h_label,
                        max_entries=max_entries,
                        match_session_banner=_match_session_banner,
                    )

    if not has_structured:
        # Plain streaming CLI output (e.g. `claude -p`, `gemini -p`, `grok-build -p`)
        block: list[str] = []
        in_header = True
        for ln in lines:
            st = ln.strip()
            banner = _match_session_banner(st)
            if banner is not None:
                if block:
                    _emit_text("assistant", h_label, block)
                    block = []
                entries.append(banner)
                in_header = True
                continue
            if in_header and not block and st:
                m_mod = _MODEL_HDR_RE.match(st)
                if m_mod:
                    meta["model"] = m_mod.group(1).strip()[:80]
                    continue
                m_eff = _EFFORT_HDR_RE.match(st)
                if m_eff:
                    meta["effort"] = m_eff.group(1).strip().lower()[:32]
                    continue
                m_sid = _SESSION_ID_HDR_RE.match(st)
                if m_sid:
                    meta["session_id"] = m_sid.group(1).strip()[:80]
                    continue
            if _is_noise_line(st):
                continue
            if not st:
                if block:
                    _emit_text("assistant", h_label, block)
                    block = []
                    in_header = False
                continue
            in_header = False
            block.append(ln.rstrip())
            if len(block) >= 24:
                _emit_text("assistant", h_label, block)
                block = []
        if block:
            _emit_text("assistant", h_label, block)
        return _redact_entries_and_meta(entries[-max_entries:], meta)

    mode = "none"  # none | assistant | user | tool_cmd | tool_cmd_wait | tool_out
    saw_boundary_in_tool_out = False
    cur_buf: list[str] = []
    tool_cmd: list[str] = []
    tool_cmd_chars = 0
    tool_cmd_truncated = False
    tool_status = ""
    tool_dur = ""
    tool_out: list[str] = []

    def _bump_repeat_meta(entry: dict[str, Any]) -> None:
        meta_s = str(entry.get("meta") or "").strip()
        m_rep = re.search(r"×(\d+)", meta_s)
        if m_rep:
            new_n = int(m_rep.group(1)) + 1
            entry["meta"] = re.sub(r"×\d+", f"×{new_n}", meta_s, count=1)
        else:
            entry["meta"] = f"{meta_s} · ×2" if meta_s else "×2"

    def _handle_mcp_line(raw_tool: str, state_tok: str) -> None:
        short_name = raw_tool.split("/", 1)[-1] if "/" in raw_tool else raw_tool
        title = f"MCP: {short_name}"
        state_low = state_tok.lower()
        if state_low == "started":
            entries.append(
                {
                    "kind": "tool",
                    "ts": "",
                    "title": title,
                    "command": raw_tool[:500],
                    "output": "",
                    "body": "",
                    "meta": "",
                    "status": "running",
                }
            )
            return
        new_st = "err" if state_low in ("failed", "error") else "ok"
        matched_idx = -1
        for idx in range(len(entries) - 1, max(-1, len(entries) - 13), -1):
            cand = entries[idx]
            if (
                cand.get("kind") == "tool"
                and cand.get("command") == raw_tool[:500]
                and cand.get("status") == "running"
            ):
                matched_idx = idx
                break
        if matched_idx >= 0:
            entries[matched_idx]["status"] = new_st
            def _can_fold_mcp(a: dict[str, Any], b: dict[str, Any]) -> bool:
                return (
                    a.get("kind") == "tool"
                    and b.get("kind") == "tool"
                    and a.get("title") == title
                    and b.get("title") == title
                    and a.get("status") == new_st
                    and b.get("status") == new_st
                    and not a.get("output")
                    and not b.get("output")
                )

            if matched_idx > 0 and _can_fold_mcp(entries[matched_idx - 1], entries[matched_idx]):
                _bump_repeat_meta(entries[matched_idx - 1])
                entries.pop(matched_idx)
                matched_idx -= 1
            if matched_idx + 1 < len(entries) and _can_fold_mcp(entries[matched_idx], entries[matched_idx + 1]):
                _bump_repeat_meta(entries[matched_idx])
                entries.pop(matched_idx + 1)
            return
        if (
            entries
            and entries[-1].get("kind") == "tool"
            and entries[-1].get("title") == title
            and entries[-1].get("status") == new_st
            and not entries[-1].get("output")
        ):
            _bump_repeat_meta(entries[-1])
            return
        entries.append(
            {
                "kind": "tool",
                "ts": "",
                "title": title,
                "command": raw_tool[:500],
                "output": "",
                "body": "",
                "meta": "",
                "status": new_st,
            }
        )

    def _flush(*, interrupted: bool = False) -> None:
        nonlocal mode, saw_boundary_in_tool_out, cur_buf, tool_cmd, tool_cmd_chars, tool_cmd_truncated, tool_status, tool_dur, tool_out
        if mode == "assistant":
            _emit_text("assistant", h_label, cur_buf)
        elif mode == "user":
            _emit_text("user", "Session Prompt", cur_buf, cap=1500)
        elif mode in ("tool_cmd", "tool_cmd_wait", "tool_out"):
            _emit_tool(tool_cmd, tool_status, tool_dur, tool_out)
            if interrupted and entries:
                _mark_tool_interrupted(entries[-1])
        mode = "none"
        saw_boundary_in_tool_out = False
        cur_buf = []
        tool_cmd = []
        tool_cmd_chars = 0
        tool_cmd_truncated = False
        tool_status = ""
        tool_dur = ""
        tool_out = []

    for raw_ln in lines:
        ln = raw_ln.rstrip()
        st = ln.strip()

        banner = _match_session_banner(st)
        if banner is not None:
            _flush(interrupted=True)
            entries.append(banner)
            continue

        # Capture startup model/effort/session metadata cleanly
        m_mod = _MODEL_HDR_RE.match(st)
        if m_mod and mode in ("none",):
            meta["model"] = m_mod.group(1).strip()[:80]
            continue
        m_eff = _EFFORT_HDR_RE.match(st)
        if m_eff and mode in ("none",):
            meta["effort"] = m_eff.group(1).strip().lower()[:32]
            continue
        m_sid = _SESSION_ID_HDR_RE.match(st)
        if m_sid and mode in ("none",):
            meta["session_id"] = m_sid.group(1).strip()[:80]
            continue

        if _is_noise_line(st):
            # Noise lines like `hook: PostToolUse` terminate open blocks cleanly
            if mode in ("assistant", "user", "tool_out") and st.lower().startswith(("hook:", "tokens used")):
                _flush()
            continue

        # Keep waiting through long tool commands until status marker rather than leaking into assistant mode
        if mode in ("tool_cmd", "tool_cmd_wait"):
            m_st = _EXEC_STATUS_RE.match(ln)
            if m_st:
                tool_status = m_st.group(1).strip()
                tool_dur = m_st.group(2).strip()
                mode = "tool_out"
                saw_boundary_in_tool_out = False
                continue
            if not st and tool_cmd:
                _flush()
                continue
            mk_cmd = _is_standalone_marker(st)
            if mk_cmd is not None and tool_cmd:
                _flush()
                mode = "tool_cmd" if mk_cmd == "tool" else mk_cmd
                continue
            m_th_cmd = _THINKING_LINE_RE.match(st)
            if m_th_cmd and tool_cmd:
                _flush()
                _emit_thinking(m_th_cmd.group(1))
                continue
            if mode == "tool_cmd":
                tool_cmd.append(ln)
                tool_cmd_chars += len(ln) + 1
                if len(tool_cmd) >= _TOOL_CMD_MAX_LINES or tool_cmd_chars >= _TOOL_CMD_MAX_CHARS:
                    if not tool_cmd_truncated:
                        tool_cmd.append("… (command truncated)")
                        tool_cmd_truncated = True
                    mode = "tool_cmd_wait"
            continue

        mk = _is_standalone_marker(st)
        if mk is not None:
            # Skip single-word marker inside literal command output unless preceded by a blank line
            if mode != "tool_out" or saw_boundary_in_tool_out:
                _flush()
                mode = "tool_cmd" if mk == "tool" else mk
                continue

        if mode != "tool_out":
            m_mcp = _MCP_TOOL_LINE_RE.match(st)
            if m_mcp:
                _flush()
                _handle_mcp_line(m_mcp.group(1), m_mcp.group(2))
                continue
            m_ws = _WEB_SEARCH_LINE_RE.match(st)
            if m_ws:
                _flush()
                q = m_ws.group(1).strip()
                if q:
                    entries.append(
                        {
                            "kind": "tool",
                            "ts": "",
                            "title": f"Web search: {q[:84]}",
                            "command": q[:500],
                            "output": "",
                            "body": "",
                            "meta": "",
                            "status": "ok",
                        }
                    )
                continue

        m_th = _THINKING_LINE_RE.match(st)
        if m_th and mode in ("none", "assistant"):
            _flush()
            _emit_thinking(m_th.group(1))
            continue

        if mode == "assistant":
            cur_buf.append(ln)
        elif mode == "user":
            cur_buf.append(ln)
        elif mode == "tool_out":
            saw_boundary_in_tool_out = not st
            tool_out.append(ln)
        elif st:
            # Fallback for non-headered lines between blocks
            mode = "assistant"
            cur_buf.append(ln)

    _flush(interrupted=(is_running is False))
    last_session_idx = max((i for i, e in enumerate(entries) if e.get("kind") == "session"), default=-1)
    for i, e in enumerate(entries):
        if e.get("kind") == "tool" and e.get("status") == "running" and ((is_running is False) or i < last_session_idx):
            _mark_tool_interrupted(e)
    return _redact_entries_and_meta(entries[-max_entries:], meta)


def _extract_content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                txt = item.get("text") or item.get("output") or item.get("content")
                if isinstance(txt, str) and txt.strip():
                    parts.append(txt)
        return "\n".join(parts)
    if isinstance(content, dict):
        return str(content.get("text") or content.get("output") or "")
    return ""


def parse_codex_jsonl_tail(raw_text: str, *, max_entries: int = 80) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Parse bounded tail of a Codex rollout JSONL file into structured transcript entries."""
    entries: list[dict[str, Any]] = []
    meta: dict[str, str] = {"model": "", "effort": "", "session_id": ""}
    pending_tools: dict[str, dict[str, Any]] = {}
    last_turn_text: dict[str, str] = {}

    def _emit_dedup(kind: str, ts: str, title: str, text: str, *, cap: int = 2400) -> None:
        norm = " ".join(text.split())
        if not norm:
            return
        if last_turn_text.get(kind) == norm:
            return
        last_turn_text[kind] = norm
        if kind == "thinking":
            entries.append({"kind": "thinking", "ts": ts, "title": text[:200], "body": "", "meta": "", "status": ""})
        else:
            entries.append({"kind": kind, "ts": ts, "title": title, "body": text[:cap], "meta": "", "status": ""})

    for ln in str(raw_text or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        t = str(obj.get("type") or "")
        ts = str(obj.get("timestamp") or "")
        p = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}

        if t == "session_meta":
            if p.get("id"):
                meta["session_id"] = str(p["id"])[:80]
            if p.get("model"):
                meta["model"] = str(p["model"])[:80]
            continue
        if t == "turn_context":
            if p.get("model"):
                meta["model"] = str(p["model"])[:80]
            if p.get("reasoning_effort") or p.get("effort"):
                meta["effort"] = str(p.get("reasoning_effort") or p.get("effort"))[:32]
            continue

        if t == "event_msg":
            pt = str(p.get("type") or "")
            if pt == "agent_message":
                txt = str(p.get("message") or p.get("text") or "").strip()
                if txt:
                    _emit_dedup("assistant", ts, "Codex", txt)
            elif pt == "agent_reasoning":
                txt = str(p.get("text") or p.get("summary") or "").strip()
                if txt:
                    _emit_dedup("thinking", ts, "", txt)
            continue

        if t != "response_item":
            continue
        pt = str(p.get("type") or "")
        if pt == "message":
            role = str(p.get("role") or "").lower()
            if role == "developer":
                continue
            txt = _extract_content_text(p.get("content")).strip()
            if not txt or txt.startswith("<command_sessions>"):
                continue
            if role == "assistant":
                _emit_dedup("assistant", ts, "Codex", txt)
            elif role == "user":
                last_turn_text.clear()
                entries.append({"kind": "user", "ts": ts, "title": "User Prompt", "body": txt[:1500], "meta": "", "status": ""})
        elif pt == "reasoning":
            sm = p.get("summary")
            txt = _extract_content_text(sm).strip() if sm else str(p.get("text") or "").strip()
            if txt:
                _emit_dedup("thinking", ts, "", txt)
        elif pt in ("function_call", "custom_tool_call"):
            last_turn_text.clear()
            call_id = str(p.get("call_id") or "")
            name = str(p.get("name") or "tool")
            raw_args = p.get("arguments") if p.get("arguments") is not None else p.get("input")
            cmd_str = raw_args if isinstance(raw_args, str) else json.dumps(raw_args, ensure_ascii=False)
            rec = {
                "kind": "tool",
                "ts": ts,
                "title": _summarize_exec_command(f"{name}: {cmd_str}" if name != "exec" else cmd_str),
                "command": str(cmd_str or "")[:1500],
                "output": "",
                "body": "",
                "meta": "",
                "status": "running",
            }
            entries.append(rec)
            if call_id:
                pending_tools[call_id] = rec
        elif pt in ("function_call_output", "custom_tool_call_output"):
            last_turn_text.clear()
            call_id = str(p.get("call_id") or "")
            raw_output_field = p.get("output")
            out_raw = _extract_content_text(raw_output_field)
            out_clean = _clean_tool_output(out_raw)
            exit_val: int | None = None
            raw_ec = p.get("exit_code")
            if isinstance(raw_ec, int) and not isinstance(raw_ec, bool):
                exit_val = raw_ec
            is_err_flag = bool(p.get("is_error") is True)
            if isinstance(raw_output_field, str) and raw_output_field.lstrip().startswith("{"):
                try:
                    parsed_out = json.loads(raw_output_field)
                except ValueError:
                    parsed_out = None
                if isinstance(parsed_out, dict):
                    if exit_val is None:
                        md_out = parsed_out.get("metadata") if isinstance(parsed_out.get("metadata"), dict) else {}
                        cand_ec = parsed_out.get("exit_code", md_out.get("exit_code"))
                        if isinstance(cand_ec, int) and not isinstance(cand_ec, bool):
                            exit_val = cand_ec
                    if parsed_out.get("is_error") is True:
                        is_err_flag = True
            m_exit = _EXIT_CODE_RE.search(out_clean)
            status = "ok"
            meta_txt = ""
            if exit_val is not None:
                meta_txt = f"EXIT={exit_val}"
                status = "ok" if exit_val == 0 and not is_err_flag else "err"
            elif m_exit:
                meta_txt = f"EXIT={m_exit.group(1)}"
                status = "ok" if m_exit.group(1) == "0" and not is_err_flag else "err"
            elif is_err_flag:
                status = "err"
            target = pending_tools.get(call_id)
            if target is not None:
                target["output"] = out_clean
                target["status"] = status
                if meta_txt:
                    target["meta"] = meta_txt
            elif out_clean:
                entries.append(
                    {
                        "kind": "tool",
                        "ts": ts,
                        "title": "tool output",
                        "command": "",
                        "output": out_clean,
                        "body": "",
                        "meta": meta_txt,
                        "status": status,
                    }
                )

    return _redact_entries_and_meta(entries[-max_entries:], meta)


def parse_claude_jsonl_tail(raw_text: str, *, max_entries: int = 80) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Parse bounded tail of a Claude Code project JSONL file into structured transcript entries."""
    entries: list[dict[str, Any]] = []
    meta: dict[str, str] = {"model": "", "effort": "", "session_id": ""}
    pending_tools: dict[str, dict[str, Any]] = {}

    for ln in str(raw_text or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        t = str(obj.get("type") or "").lower()
        ts = str(obj.get("timestamp") or "")
        if t == "system":
            subtype = str(obj.get("subtype") or "").strip().lower()
            ref_cat = str(obj.get("apiRefusalCategory") or "").strip()
            if subtype == "model_refusal_no_fallback" or ref_cat:
                entries.append(
                    {
                        "kind": "session",
                        "ts": ts,
                        "title": "API Safeguard Refusal",
                        "body": str(obj.get("apiRefusalExplanation") or "").strip()[:400],
                        "meta": ref_cat,
                        "status": "err",
                    }
                )
            elif subtype == "informational" and "safeguard" in str(obj.get("content") or "").lower():
                entries.append(
                    {
                        "kind": "session",
                        "ts": ts,
                        "title": "Safeguard Notice",
                        "body": str(obj.get("content") or "").strip()[:400],
                        "meta": "",
                        "status": "warn",
                    }
                )
            continue
        msg = obj.get("message") if isinstance(obj.get("message"), dict) else {}
        if msg.get("model"):
            cand_model = str(msg["model"]).strip()
            if cand_model and cand_model.lower() != "<synthetic>":
                meta["model"] = cand_model[:80]
        if t not in ("assistant", "user"):
            continue
        content = msg.get("content")
        if isinstance(content, str):
            txt = content.strip()
            if txt:
                entries.append(
                    {
                        "kind": "assistant" if t == "assistant" else "user",
                        "ts": ts,
                        "title": "Claude Code" if t == "assistant" else "User Prompt",
                        "body": txt[:2400 if t == "assistant" else 1500],
                        "meta": "",
                        "status": "",
                    }
                )
            continue
        if not isinstance(content, list):
            continue
        for item in content:
            if not isinstance(item, dict):
                continue
            itype = str(item.get("type") or "")
            if itype == "thinking":
                txt = str(item.get("thinking") or "").strip()
                if txt:
                    entries.append({"kind": "thinking", "ts": ts, "title": txt.splitlines()[0][:200], "body": "", "meta": "", "status": ""})
            elif itype == "text":
                txt = str(item.get("text") or "").strip()
                if txt:
                    entries.append(
                        {
                            "kind": "assistant" if t == "assistant" else "user",
                            "ts": ts,
                            "title": "Claude Code" if t == "assistant" else "User Prompt",
                            "body": txt[:2400 if t == "assistant" else 1500],
                            "meta": "",
                            "status": "",
                        }
                    )
            elif itype == "tool_use":
                tid = str(item.get("id") or "")
                tname = str(item.get("name") or "tool")
                tinp = item.get("input")
                cmd_str = tinp.get("command") if (isinstance(tinp, dict) and isinstance(tinp.get("command"), str)) else json.dumps(tinp, ensure_ascii=False)
                rec = {
                    "kind": "tool",
                    "ts": ts,
                    "title": _summarize_exec_command(cmd_str if tname.lower() == "bash" else f"{tname}: {cmd_str}"),
                    "command": str(cmd_str or "")[:1500],
                    "output": "",
                    "body": "",
                    "meta": "",
                    "status": "running",
                }
                entries.append(rec)
                if tid:
                    pending_tools[tid] = rec
            elif itype == "tool_result":
                tid = str(item.get("tool_use_id") or "")
                out_clean = _clean_tool_output(_extract_content_text(item.get("content")))
                is_err = bool(item.get("is_error"))
                target = pending_tools.get(tid)
                if target is not None:
                    target["output"] = out_clean
                    target["status"] = "err" if is_err else "ok"
                elif out_clean:
                    entries.append(
                        {
                            "kind": "tool",
                            "ts": ts,
                            "title": "tool result",
                            "command": "",
                            "output": out_clean,
                            "body": "",
                            "meta": "",
                            "status": "err" if is_err else "ok",
                        }
                    )

    return _redact_entries_and_meta(entries[-max_entries:], meta)


def parse_antigravity_jsonl_tail(raw_text: str, *, max_entries: int = 80) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Parse bounded tail of an Antigravity `transcript.jsonl` into structured transcript entries."""
    entries: list[dict[str, Any]] = []
    meta: dict[str, str] = {"model": "", "effort": "", "session_id": ""}
    pending_queue: deque[dict[str, Any]] = deque()
    pending_by_id: dict[str, dict[str, Any]] = {}

    for ln in str(raw_text or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        t = str(obj.get("type") or "").upper()
        ts = str(obj.get("created_at") or obj.get("timestamp") or "")
        if obj.get("model") and not meta["model"]:
            meta["model"] = str(obj["model"])[:80]

        if t == "USER_INPUT":
            txt = _extract_content_text(obj.get("content")).strip()
            if txt:
                entries.append({"kind": "user", "ts": ts, "title": "User Prompt", "body": txt[:1500], "meta": "", "status": ""})
        elif t == "PLANNER_RESPONSE":
            think = str(obj.get("thinking") or "").strip()
            if think:
                entries.append({"kind": "thinking", "ts": ts, "title": think.splitlines()[0][:200], "body": "", "meta": "", "status": ""})
            txt = _extract_content_text(obj.get("content") if obj.get("content") is not None else obj.get("text")).strip()
            if txt:
                entries.append({"kind": "assistant", "ts": ts, "title": "Antigravity", "body": txt[:2400], "meta": "", "status": ""})
            tcs = obj.get("tool_calls")
            if isinstance(tcs, list):
                for tc in tcs[:64]:
                    if not isinstance(tc, dict):
                        continue
                    tc_id = str(tc.get("tool_call_id") or tc.get("call_id") or tc.get("id") or "").strip()
                    tname = str(tc.get("name") or tc.get("toolName") or "tool")
                    args = tc.get("args") or tc.get("arguments") or ""
                    arg_str = args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)
                    rec = {
                        "kind": "tool",
                        "ts": ts,
                        "title": _summarize_exec_command(f"{tname}: {arg_str}"),
                        "command": arg_str[:1500],
                        "output": "",
                        "body": "",
                        "meta": "",
                        "status": "running",
                    }
                    entries.append(rec)
                    pending_queue.append(rec)
                    if tc_id:
                        pending_by_id[tc_id] = rec
        elif t == "GENERIC":
            exit_code = obj.get("exit_code")
            has_exit = isinstance(exit_code, int) and not isinstance(exit_code, bool)
            out_clean = _clean_tool_output(_extract_content_text(obj.get("content")))
            status = "err" if (has_exit and exit_code != 0) else "ok"
            meta_txt = f"exit {exit_code}" if has_exit else ""
            res_id = str(obj.get("tool_call_id") or obj.get("call_id") or "").strip()
            target: dict[str, Any] | None = None
            if res_id and res_id in pending_by_id:
                target = pending_by_id.pop(res_id)
                try:
                    pending_queue.remove(target)
                except ValueError:
                    pass
            elif not res_id and pending_queue:
                target = pending_queue.popleft()
                for k, v in list(pending_by_id.items()):
                    if v is target:
                        pending_by_id.pop(k, None)
                        break
            if target is not None:
                target["output"] = out_clean
                target["status"] = status
                if meta_txt:
                    target["meta"] = meta_txt
            elif out_clean:
                entries.append(
                    {
                        "kind": "tool",
                        "ts": ts,
                        "title": "tool output",
                        "command": "",
                        "output": out_clean,
                        "body": "",
                        "meta": meta_txt,
                        "status": status,
                    }
                )

    return _redact_entries_and_meta(entries[-max_entries:], meta)


_GEMINI_MSG_ROLES = frozenset({"user", "gemini", "model", "assistant", "info", "warning", "warn", "error", "system"})


def _extract_trailing_gemini_messages(raw_text: str, *, max_entries: int) -> list[dict[str, Any]]:
    """Bounded recovery of trailing top-level message objects from a truncated Gemini JSON tail."""
    slice_text = raw_text[-_GEMINI_RECOVERY_TAIL_BYTES:] if len(raw_text) > _GEMINI_RECOVERY_TAIL_BYTES else raw_text
    m_arr = re.search(r'"messages"\s*:\s*\[', slice_text)
    if m_arr:
        slice_text = slice_text[m_arr.end() :]
    decoder = json.JSONDecoder()
    found: list[dict[str, Any]] = []
    pos = 0
    length = len(slice_text)
    probes = 0
    while pos < length and probes < _GEMINI_RECOVERY_MAX_PROBES:
        idx = slice_text.find("{", pos)
        if idx < 0:
            break
        probes += 1
        try:
            obj, end = decoder.raw_decode(slice_text, idx)
        except ValueError:
            pos = idx + 1
            continue
        if isinstance(obj, dict):
            role = str(obj.get("type") or obj.get("role") or "").strip().lower()
            has_body = obj.get("content") is not None or obj.get("text") is not None
            if role in _GEMINI_MSG_ROLES and has_body:
                found.append(obj)
            # Advance past decoded object so nested dicts inside messages are never emitted as top-level messages
            pos = max(idx + 1, end)
        else:
            pos = idx + 1
    return found[-max_entries:]


def _parse_gemini_json_tail(raw_text: str, *, max_entries: int = 80) -> tuple[list[dict[str, Any]], dict[str, str]]:
    meta: dict[str, str] = {"model": "", "effort": "", "session_id": ""}
    msgs: list[Any] | None = None
    try:
        obj = json.loads(raw_text)
        if isinstance(obj, dict):
            if obj.get("model"):
                meta["model"] = str(obj["model"])[:80]
            if obj.get("effort"):
                meta["effort"] = str(obj["effort"])[:32]
            sid = obj.get("sessionId") or obj.get("session_id") or obj.get("id")
            if sid:
                meta["session_id"] = str(sid)[:80]
            raw_msgs = obj.get("messages")
            if isinstance(raw_msgs, list):
                msgs = raw_msgs
        elif isinstance(obj, list):
            msgs = obj
    except ValueError:
        msgs = _extract_trailing_gemini_messages(raw_text, max_entries=max_entries)
    if not isinstance(msgs, list):
        return [], meta
    entries: list[dict[str, Any]] = []
    for m in msgs[-max_entries:]:
        if not isinstance(m, dict):
            continue
        if m.get("model") and not meta["model"]:
            meta["model"] = str(m["model"])[:80]
        role = str(m.get("type") or m.get("role") or "").strip().lower()
        txt = _extract_content_text(m.get("content") or m.get("text")).strip()
        if not txt:
            continue
        if role == "user":
            kind = "user"
            title = "User Prompt"
            status = ""
            cap = 1500
        elif role in ("info", "warning", "warn", "error", "system"):
            kind = "session"
            title = {"info": "Info", "warning": "Warning", "warn": "Warning", "error": "Error", "system": "System"}[role]
            status = "err" if role == "error" else ("warn" if role in ("warning", "warn") else "ok")
            cap = 1500
        else:
            kind = "assistant"
            title = "Gemini CLI"
            status = ""
            cap = 2400
        entries.append(
            {
                "kind": kind,
                "ts": str(m.get("timestamp") or ""),
                "title": title,
                "body": txt[:cap],
                "meta": "",
                "status": status,
            }
        )
    return _redact_entries_and_meta(entries[-max_entries:], meta)


def _unique_existing_dirs(dirs: list[Path]) -> list[Path]:
    seen: set[str] = set()
    out: list[Path] = []
    for d in dirs:
        try:
            key = _norm_path_key(str(d))
            if key in seen or not d.is_dir() or is_link_or_junction(d):
                continue
            seen.add(key)
            out.append(d)
        except OSError:
            continue
    return out


def _path_matches_workspace(
    candidate_raw: str,
    ws_norm: str,
    *,
    role: str = "",
    worker: str = "",
) -> bool:
    """Return True only when `candidate_raw` equals `ws_norm` or is a strict child path inside `ws_norm/`."""
    cand = _canonical_path(candidate_raw)
    if not cand or not ws_norm:
        return False
    if cand == ws_norm:
        return True
    if not cand.startswith(ws_norm + "/"):
        return False
    rel = cand[len(ws_norm) + 1 :]
    parts = [p for p in rel.split("/") if p]
    if len(parts) >= 2 and parts[0].lower() == "workers":
        wdir = parts[1].lower()
        if wdir.startswith("solver-"):
            if role == "overseer":
                return False
            if role == "solver" and worker and wdir != f"solver-{worker.lower()}":
                return False
    return True


def _build_ws_boundary_re(ws_key: str) -> re.Pattern[str]:
    flags = re.IGNORECASE if sys.platform == "win32" else 0
    return re.compile(
        r"(?<![A-Za-z0-9._-])" + re.escape(ws_key) + r"(?=$|[/\\\"'`\s,;:\)\]}])",
        flags,
    )


def _normalize_text_for_ws_match(head_txt: str) -> str:
    txt = str(head_txt or "").replace("\\\\", "/").replace("\\", "/")
    if "file://" in txt.lower():
        txt = re.sub(
            r"file:///([A-Za-z])(?:%3A|%3a|:)/",
            lambda m: f"{m.group(1)}:/",
            txt,
            flags=re.I,
        )
        txt = txt.replace("%20", " ")
    return txt


def _extract_structured_paths(obj: Any, *, _depth: int = 0) -> list[str]:
    if _depth > 4:
        return []
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _STRUCTURED_PATH_KEYS:
                if isinstance(v, str) and v.strip():
                    found.append(v.strip())
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, str) and item.strip():
                            found.append(item.strip())
            elif isinstance(v, (dict, list)) and kl in (
                "payload",
                "metadata",
                "meta",
                "context",
                "session",
                "environment",
                "env",
            ):
                found.extend(_extract_structured_paths(v, _depth=_depth + 1))
    elif isinstance(obj, list):
        for item in obj[:16]:
            if isinstance(item, dict):
                found.extend(_extract_structured_paths(item, _depth=_depth + 1))
    return found


def _is_subagent_json_obj(obj: Any, *, harness: str, _depth: int = 0) -> bool:
    if _depth > 3 or not isinstance(obj, dict):
        return False
    if obj.get("isSubagent") is True or obj.get("is_subagent") is True:
        return True
    sub_val = obj.get("subagent")
    if isinstance(sub_val, bool) and sub_val:
        return True
    if isinstance(sub_val, (dict, str)) and sub_val:
        return True
    for pkey in ("parentSessionId", "parent_session_id", "parentConversationId", "parent_conversation_id", "subagentType", "subagent_type"):
        pv = obj.get(pkey)
        if isinstance(pv, str) and pv.strip():
            return True
    for rkey in ("sessionType", "session_type", "agentType", "agent_type", "role"):
        if str(obj.get(rkey) or "").strip().lower() == "subagent":
            return True
    if harness == "claude-code":
        if obj.get("isSidechain") is True or obj.get("is_sidechain") is True:
            return True
        if str(obj.get("type") or "").strip().lower() == "subagent":
            return True
    if harness == "codex":
        src = obj.get("source")
        if isinstance(src, dict) and "subagent" in src:
            return True
        if isinstance(src, str) and "subagent" in src.lower():
            return True
    if harness == "gemini-cli":
        if str(obj.get("kind") or "").strip().lower() == "subagent":
            return True
    for nested_k in ("payload", "metadata", "meta", "session"):
        nv = obj.get(nested_k)
        if isinstance(nv, dict) and _is_subagent_json_obj(nv, harness=harness, _depth=_depth + 1):
            return True
    return False


def _header_matches_workspace(
    head_txt: str,
    ws_key: str,
    *,
    harness: str,
    role: str,
    worker: str,
    parsed_objs: list[dict[str, Any]] | None = None,
    extra_structured_paths: list[str] | None = None,
) -> bool:
    """Match workspace via structured metadata when present; fall back to path-boundary regex otherwise."""
    structured: list[str] = []
    for obj in (parsed_objs or []):
        structured.extend(_extract_structured_paths(obj))
    if extra_structured_paths:
        structured.extend(extra_structured_paths)
    if structured:
        return any(
            _path_matches_workspace(p, ws_key, role=role, worker=worker)
            for p in structured
        )
    norm_txt = _normalize_text_for_ws_match(head_txt)
    ws_re = _build_ws_boundary_re(ws_key)
    matched_any = False
    for m in ws_re.finditer(norm_txt):
        matched_any = True
        tail = norm_txt[m.end() :]
        m_sub = re.match(r"/workers/(solver-[a-z0-9_-]+)(?=$|[/\\\"'`\s,;:\)\]}])", tail, re.I)
        if m_sub:
            wdir = m_sub.group(1).lower()
            if role == "overseer":
                return False
            if role == "solver" and worker and wdir != f"solver-{worker.lower()}":
                return False
    return matched_any


def _matches_role(head_low: str, *, role: str, worker: str = "") -> bool:
    txt = str(head_low or "").replace('\\"', '"').lower()
    if role == "overseer":
        if _SOLVER_PROMPT_RE.search(txt):
            return False
        return bool(_OVERSEER_PROMPT_RE.search(txt))
    w_low = str(worker or "").strip().lower()
    if not w_low:
        return False
    exp_id = _extract_explicit_solver_id(txt)
    own_identity = bool(exp_id and exp_id == w_low)
    if exp_id and not own_identity:
        return False
    if _OVERSEER_PROMPT_RE.search(txt) and not own_identity:
        return False
    worker_re = re.compile(
        rf"(?:"
        rf"\bsolver-{re.escape(w_low)}\.md\b"
        rf"|generated\s+by\s+[`'\"]?lts-fleet\s+prompts[`'\"]?\s+for\s+worker\s+[`'\"]?{re.escape(w_low)}[`'\"]?(?![a-z0-9_-])"
        rf"|\brole[ \t]*=[ \t]*solver\b[^\n]{{0,64}}\bsolver-{re.escape(w_low)}(?![a-z0-9_-])"
        rf"|\blts_role[\"'=:\s]+solver\b[^\n]{{0,64}}\bsolver-{re.escape(w_low)}(?![a-z0-9_-])"
        rf"|ready-to-paste\s+prompt\s+for\s+solver\s+[`'\"]?{re.escape(w_low)}[`'\"]?(?![a-z0-9_-])"
        rf"|you\s+are\s+\*{{0,2}}solver\s+[`'\"]?{re.escape(w_low)}[`'\"]?\*{{0,2}}(?![a-z0-9_-])"
        rf")",
        re.I,
    )
    return bool(worker_re.search(txt))


def _parse_jsonl_head_objects(head_txt: str) -> list[dict[str, Any]]:
    objs: list[dict[str, Any]] = []
    for ln in head_txt.splitlines():
        s = ln.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if isinstance(obj, dict):
            objs.append(obj)
    return objs


def _safe_mtime(path: Path) -> float:
    try:
        return float(path.stat().st_mtime)
    except OSError:
        return 0.0


def _safe_size(path: Path) -> int:
    try:
        return int(path.stat().st_size)
    except OSError:
        return 0


def _get_cached_harness_files(
    harness_key: str,
    roots: list[Path],
    scan_fn: Any,
) -> list[tuple[float, int, Path]]:
    cache_key = (harness_key, tuple(_norm_path_key(str(r)) for r in roots))
    now = time.monotonic()
    with _MATCH_CACHE_LOCK:
        cached = _HARNESS_SCAN_CACHE.get(cache_key)
        if cached is not None and (now - cached[0]) < _HARNESS_SCAN_CACHE_TTL_SEC:
            return list(cached[1])
    files: list[tuple[float, int, Path]] = scan_fn()
    with _MATCH_CACHE_LOCK:
        expired = [k for k, v in _HARNESS_SCAN_CACHE.items() if (now - v[0]) >= _HARNESS_SCAN_CACHE_TTL_SEC]
        for k in expired:
            _HARNESS_SCAN_CACHE.pop(k, None)
        while len(_HARNESS_SCAN_CACHE) >= _HARNESS_SCAN_CACHE_MAX_ENTRIES:
            oldest_k = min(_HARNESS_SCAN_CACHE, key=lambda k: _HARNESS_SCAN_CACHE[k][0])
            _HARNESS_SCAN_CACHE.pop(oldest_k, None)
        _HARNESS_SCAN_CACHE[cache_key] = (now, list(files))
    return files


def _is_truncated_session_meta(head_txt: str, line1_trunc: bool) -> bool:
    if not line1_trunc:
        return False
    first_ln = head_txt.splitlines()[0].lower() if head_txt else ""
    return "session_meta" in first_ln or '"type":"session_meta"' in first_ln.replace(" ", "")


def _match_codex_session(
    ws_key: str,
    *,
    role: str,
    worker: str,
    workspace_root: Path | None = None,
) -> tuple[tuple[str, Path] | None, dict[str, Any]]:
    ws_key = _canonical_path(ws_key) or ws_key
    fleet_roots: list[Path] = []
    if workspace_root is not None:
        fleet_roots.append(Path(workspace_root) / ".codex_fleet" / "sessions")
    global_roots: list[Path] = []
    codex_home = os.environ.get("CODEX_HOME")
    if codex_home:
        global_roots.append(Path(codex_home) / "sessions")
    global_roots.append(Path.home() / ".codex" / "sessions")

    uniq_fleet = _unique_existing_dirs(fleet_roots)
    uniq_global = _unique_existing_dirs(global_roots)
    all_roots = uniq_fleet + [r for r in uniq_global if r not in uniq_fleet]
    scan_errors: list[str] = []

    def _scan_codex_root(root: Path) -> list[tuple[float, int, Path]]:
        out: list[tuple[float, int, Path]] = []
        try:
            year_dirs = sorted(
                (d for d in root.iterdir() if _safe_stat_dir(d) is not None),
                reverse=True,
            )[:4]
            for yd in year_dirs:
                month_dirs = sorted(
                    (d for d in yd.iterdir() if _safe_stat_dir(d) is not None),
                    reverse=True,
                )[:6]
                for md in month_dirs:
                    day_dirs = sorted(
                        (d for d in md.iterdir() if _safe_stat_dir(d) is not None),
                        reverse=True,
                    )[:14]
                    for dd in day_dirs:
                        for fp in dd.glob("*.jsonl"):
                            st = _safe_stat_reg_file(fp)
                            if st is None:
                                continue
                            out.append((float(st.st_mtime), int(st.st_size), fp))
        except OSError as exc:
            scan_errors.append(f"{root.name}: {exc}")
        out.sort(key=lambda item: item[0], reverse=True)
        return out

    fleet_files = _get_cached_harness_files("codex-fleet", uniq_fleet, lambda: [x for r in uniq_fleet for x in _scan_codex_root(r)]) if uniq_fleet else []
    global_files = _get_cached_harness_files("codex-global", uniq_global, lambda: [x for r in uniq_global for x in _scan_codex_root(r)]) if uniq_global else []
    # Prioritize workspace-local .codex_fleet/sessions ahead of global stores
    files = list(fleet_files) + list(global_files)
    if not all_roots:
        files = []

    checked = 0
    any_header_truncated = False
    for _, fsize, fp in files[:_CODEX_SCAN_LIMIT]:
        checked += 1
        if fsize > _HEAD_SCAN_BYTES:
            any_header_truncated = True
        head_txt, line1_trunc = _read_jsonl_head_text(fp, _HEAD_SCAN_BYTES)
        if not head_txt:
            continue
        if _is_truncated_session_meta(head_txt, line1_trunc):
            # Fail closed instead of falling back to loose regex when session_meta is truncated
            continue
        objs = _parse_jsonl_head_objects(head_txt)
        if any(_is_subagent_json_obj(o, harness="codex") for o in objs):
            continue
        if not _header_matches_workspace(
            head_txt, ws_key, harness="codex", role=role, worker=worker, parsed_objs=objs
        ):
            continue
        if _matches_role(head_txt.lower(), role=role, worker=worker):
            return ("codex_jsonl", fp), {
                "files_found": len(files),
                "files_checked": checked,
                "file_limit": _CODEX_SCAN_LIMIT,
                "header_bytes": _HEAD_SCAN_BYTES,
                "truncated_file_list": len(files) > _CODEX_SCAN_LIMIT,
                "any_header_truncated": any_header_truncated,
                "scan_errors": scan_errors,
            }
    return None, {
        "files_found": len(files),
        "files_checked": checked,
        "file_limit": _CODEX_SCAN_LIMIT,
        "header_bytes": _HEAD_SCAN_BYTES,
        "truncated_file_list": len(files) > _CODEX_SCAN_LIMIT,
        "any_header_truncated": any_header_truncated,
        "scan_errors": scan_errors,
    }


def _scan_claude_project_files(roots: list[Path], ws_key: str = "") -> list[tuple[float, int, Path]]:
    cache_key = tuple(_norm_path_key(str(r)) for r in roots) + ((f"ws:{ws_key}",) if ws_key else ())
    now = time.monotonic()
    with _MATCH_CACHE_LOCK:
        if not _MATCH_CACHE:
            _CLAUDE_SCAN_CACHE.clear()
        cached = _CLAUDE_SCAN_CACHE.get(cache_key)
        if cached is not None and (now - cached[0]) < _CLAUDE_SCAN_CACHE_TTL_SEC:
            return list(cached[1])

    ws_slug = re.sub(r"[^a-z0-9]+", "-", (ws_key or "").lower()).strip("-")
    proj_dirs: list[tuple[int, float, Path]] = []
    for root in roots:
        try:
            for pdir in root.iterdir():
                if "subagent" in pdir.name.lower():
                    continue
                dst = _safe_stat_dir(pdir)
                if dst is None:
                    continue
                p_slug = re.sub(r"[^a-z0-9]+", "-", pdir.name.lower()).strip("-")
                ws_match = 1 if (ws_slug and ws_slug in p_slug) else 0
                proj_dirs.append((ws_match, float(dst.st_mtime), pdir))
        except OSError:
            continue
    proj_dirs.sort(key=lambda item: (item[0], item[1]), reverse=True)

    ranked_files: list[tuple[int, float, int, Path]] = []
    for ws_match, _, pdir in proj_dirs[:_CLAUDE_PROJECT_DIR_LIMIT]:
        try:
            for fp in pdir.glob("*.jsonl"):
                if fp.name.lower().startswith("agent-"):
                    continue
                st = _safe_stat_reg_file(fp)
                if st is None:
                    continue
                ranked_files.append((ws_match, float(st.st_mtime), int(st.st_size), fp))
        except OSError:
            continue
    ranked_files.sort(key=lambda item: (item[0], item[1]), reverse=True)
    files: list[tuple[float, int, Path]] = [(mt, sz, fp) for _, mt, sz, fp in ranked_files]

    with _MATCH_CACHE_LOCK:
        expired = [k for k, v in _CLAUDE_SCAN_CACHE.items() if (now - v[0]) >= _CLAUDE_SCAN_CACHE_TTL_SEC]
        for k in expired:
            _CLAUDE_SCAN_CACHE.pop(k, None)
        while len(_CLAUDE_SCAN_CACHE) >= _CLAUDE_SCAN_CACHE_MAX_ENTRIES:
            oldest_k = min(_CLAUDE_SCAN_CACHE, key=lambda k: _CLAUDE_SCAN_CACHE[k][0])
            _CLAUDE_SCAN_CACHE.pop(oldest_k, None)
        _CLAUDE_SCAN_CACHE[cache_key] = (now, list(files))
    return files


def _match_claude_session(
    ws_key: str,
    *,
    role: str,
    worker: str,
) -> tuple[tuple[str, Path] | None, dict[str, Any]]:
    ws_key = _canonical_path(ws_key) or ws_key
    cands: list[Path] = []
    cl_home = os.environ.get("CLAUDE_CONFIG_DIR")
    if cl_home:
        cands.append(Path(cl_home) / "projects")
    cands.append(Path.home() / ".claude" / "projects")

    roots = _unique_existing_dirs(cands)
    files = _scan_claude_project_files(roots, ws_key=ws_key) if roots else []
    checked = 0
    any_header_truncated = False
    for _, fsize, fp in files[:_CLAUDE_SCAN_LIMIT]:
        checked += 1
        if fsize > _HEAD_SCAN_BYTES:
            any_header_truncated = True
        head_txt, line1_trunc = _read_jsonl_head_text(fp, _HEAD_SCAN_BYTES)
        if not head_txt or _is_truncated_session_meta(head_txt, line1_trunc):
            continue
        objs = _parse_jsonl_head_objects(head_txt)
        if any(_is_subagent_json_obj(o, harness="claude-code") for o in objs):
            continue
        if not _header_matches_workspace(
            head_txt, ws_key, harness="claude-code", role=role, worker=worker, parsed_objs=objs
        ):
            continue
        if _matches_role(head_txt.lower(), role=role, worker=worker):
            return ("claude_jsonl", fp), {
                "files_found": len(files),
                "files_checked": checked,
                "file_limit": _CLAUDE_SCAN_LIMIT,
                "header_bytes": _HEAD_SCAN_BYTES,
                "truncated_file_list": len(files) > _CLAUDE_SCAN_LIMIT,
                "any_header_truncated": any_header_truncated,
                "scan_errors": [],
            }
    return None, {
        "files_found": len(files),
        "files_checked": checked,
        "file_limit": _CLAUDE_SCAN_LIMIT,
        "header_bytes": _HEAD_SCAN_BYTES,
        "truncated_file_list": len(files) > _CLAUDE_SCAN_LIMIT,
        "any_header_truncated": any_header_truncated,
        "scan_errors": [],
    }


def _match_antigravity_session(
    ws_key: str,
    *,
    role: str,
    worker: str,
) -> tuple[tuple[str, Path] | None, dict[str, Any]]:
    ws_key = _canonical_path(ws_key) or ws_key
    gemini_dir = Path.home() / ".gemini"
    agy_dir = gemini_dir / "antigravity"
    root = agy_dir / "brain"
    empty_stats = {
        "files_found": 0,
        "files_checked": 0,
        "file_limit": _ANTIGRAVITY_SCAN_LIMIT,
        "header_bytes": _HEAD_SCAN_BYTES,
        "truncated_file_list": False,
        "any_header_truncated": False,
        "scan_errors": [],
    }
    if (
        _safe_stat_dir(gemini_dir) is None
        or _safe_stat_dir(agy_dir) is None
        or _safe_stat_dir(root) is None
    ):
        return None, empty_stats
    scan_errors: list[str] = []

    def _scan_agy() -> list[tuple[float, int, Path]]:
        out: list[tuple[float, int, Path]] = []
        try:
            for conv_dir in root.iterdir():
                if _safe_stat_dir(conv_dir) is None:
                    continue
                sys_gen = conv_dir / ".system_generated"
                if _safe_stat_dir(sys_gen) is None:
                    continue
                logs_dir = sys_gen / "logs"
                if _safe_stat_dir(logs_dir) is None:
                    continue
                cand = logs_dir / "transcript.jsonl"
                st = _safe_stat_reg_file(cand)
                if st is not None:
                    out.append((float(st.st_mtime), int(st.st_size), cand))
        except OSError as exc:
            scan_errors.append(f"antigravity: {exc}")
        out.sort(key=lambda item: item[0], reverse=True)
        return out

    files = _get_cached_harness_files("antigravity", [root], _scan_agy)
    checked = 0
    any_header_truncated = False
    for _, fsize, fp in files[:_ANTIGRAVITY_SCAN_LIMIT]:
        checked += 1
        if fsize > _HEAD_SCAN_BYTES:
            any_header_truncated = True
        head_txt, line1_trunc = _read_jsonl_head_text(fp, _HEAD_SCAN_BYTES)
        if not head_txt or _is_truncated_session_meta(head_txt, line1_trunc):
            continue
        head_low = head_txt.lower()
        if "<subagent_reminder>" in head_low or "you are running as a subagent" in head_low:
            continue
        objs = _parse_jsonl_head_objects(head_txt)
        if any(_is_subagent_json_obj(o, harness="antigravity") for o in objs):
            continue
        if not _header_matches_workspace(
            head_txt, ws_key, harness="antigravity", role=role, worker=worker, parsed_objs=objs
        ):
            continue
        if _matches_role(head_low, role=role, worker=worker):
            return ("antigravity_jsonl", fp), {
                "files_found": len(files),
                "files_checked": checked,
                "file_limit": _ANTIGRAVITY_SCAN_LIMIT,
                "header_bytes": _HEAD_SCAN_BYTES,
                "truncated_file_list": len(files) > _ANTIGRAVITY_SCAN_LIMIT,
                "any_header_truncated": any_header_truncated,
                "scan_errors": scan_errors,
            }
    return None, {
        "files_found": len(files),
        "files_checked": checked,
        "file_limit": _ANTIGRAVITY_SCAN_LIMIT,
        "header_bytes": _HEAD_SCAN_BYTES,
        "truncated_file_list": len(files) > _ANTIGRAVITY_SCAN_LIMIT,
        "any_header_truncated": any_header_truncated,
        "scan_errors": scan_errors,
    }


def _match_gemini_cli_session(
    ws_key: str,
    *,
    role: str,
    worker: str,
) -> tuple[tuple[str, Path] | None, dict[str, Any]]:
    ws_key = _canonical_path(ws_key) or ws_key
    gemini_dir = Path.home() / ".gemini"
    root = gemini_dir / "tmp"
    empty_stats = {
        "files_found": 0,
        "files_checked": 0,
        "file_limit": _GEMINI_SCAN_LIMIT,
        "header_bytes": _HEAD_SCAN_BYTES,
        "truncated_file_list": False,
        "any_header_truncated": False,
        "scan_errors": [],
    }
    if _safe_stat_dir(gemini_dir) is None or _safe_stat_dir(root) is None:
        return None, empty_stats
    scan_errors: list[str] = []

    def _scan_gemini() -> list[tuple[float, int, Path]]:
        out: list[tuple[float, int, Path]] = []
        try:
            for proj_dir in root.iterdir():
                if _safe_stat_dir(proj_dir) is None:
                    continue
                chats_dir = proj_dir / "chats"
                if _safe_stat_dir(chats_dir) is None:
                    continue
                for fp in chats_dir.glob("session-*.json"):
                    if "subagent" in fp.name.lower():
                        continue
                    st = _safe_stat_reg_file(fp)
                    if st is not None:
                        out.append((float(st.st_mtime), int(st.st_size), fp))
        except OSError as exc:
            scan_errors.append(f"gemini-cli: {exc}")
        out.sort(key=lambda item: item[0], reverse=True)
        return out

    files = _get_cached_harness_files("gemini-cli", [root], _scan_gemini)
    checked = 0
    any_header_truncated = False
    for _, fsize, fp in files[:_GEMINI_SCAN_LIMIT]:
        checked += 1
        if fsize > _HEAD_SCAN_BYTES:
            any_header_truncated = True
        head_raw = _read_head_bytes(fp, _HEAD_SCAN_BYTES)
        if not head_raw:
            continue
        head_txt = head_raw.decode("utf-8", errors="replace")
        objs: list[dict[str, Any]] = []
        extra_paths: list[str] = []
        if fsize <= _HEAD_SCAN_BYTES:
            try:
                parsed = json.loads(head_txt)
                if isinstance(parsed, dict):
                    objs.append(parsed)
            except ValueError:
                pass
        if not objs:
            for m in _GEMINI_JSON_PATH_FIELD_RE.finditer(head_txt):
                if m.group(1) is not None:
                    try:
                        val = json.loads(f'"{m.group(1)}"')
                        if isinstance(val, str) and val.strip():
                            extra_paths.append(val.strip())
                    except ValueError:
                        pass
                elif m.group(2) is not None:
                    for am in re.finditer(r'"((?:\\.|[^"\\])*)"', m.group(2)):
                        try:
                            val = json.loads(f'"{am.group(1)}"')
                            if isinstance(val, str) and val.strip():
                                extra_paths.append(val.strip())
                        except ValueError:
                            pass
        if any(_is_subagent_json_obj(o, harness="gemini-cli") for o in objs) or _GEMINI_JSON_SUBAGENT_RE.search(head_txt):
            continue
        if not _header_matches_workspace(
            head_txt,
            ws_key,
            harness="gemini-cli",
            role=role,
            worker=worker,
            parsed_objs=objs,
            extra_structured_paths=extra_paths,
        ):
            continue
        if _matches_role(head_txt.lower(), role=role, worker=worker):
            return ("gemini_json", fp), {
                "files_found": len(files),
                "files_checked": checked,
                "file_limit": _GEMINI_SCAN_LIMIT,
                "header_bytes": _HEAD_SCAN_BYTES,
                "truncated_file_list": len(files) > _GEMINI_SCAN_LIMIT,
                "any_header_truncated": any_header_truncated,
                "scan_errors": scan_errors,
            }
    return None, {
        "files_found": len(files),
        "files_checked": checked,
        "file_limit": _GEMINI_SCAN_LIMIT,
        "header_bytes": _HEAD_SCAN_BYTES,
        "truncated_file_list": len(files) > _GEMINI_SCAN_LIMIT,
        "any_header_truncated": any_header_truncated,
        "scan_errors": scan_errors,
    }


def _match_external_session_with_stats(
    cfg: FleetConfig,
    *,
    harness: str,
    role: str,
    worker: str = "",
) -> tuple[tuple[str, Path] | None, dict[str, Any]]:
    ws_key = _norm_path_key(str(cfg.paths.root))
    h = str(harness or "").strip().lower()
    cache_key = (ws_key, h, role, worker.lower())
    while True:
        now = time.monotonic()
        with _MATCH_CACHE_LOCK:
            cached = _MATCH_CACHE.get(cache_key)
            if cached is not None and (now - cached[0]) < _MATCH_CACHE_TTL_SEC:
                return cached[1], dict(cached[2])
            ev = _MATCH_INFLIGHT.get(cache_key)
            if ev is None:
                ev = threading.Event()
                _MATCH_INFLIGHT[cache_key] = ev
                is_leader = True
            else:
                is_leader = False
        if not is_leader:
            ev.wait(timeout=5.0)
            continue
        try:
            found: tuple[str, Path] | None = None
            scan_stats: dict[str, Any] = {}
            if h == "codex":
                found, scan_stats = _match_codex_session(
                    ws_key,
                    role=role,
                    worker=worker,
                    workspace_root=cfg.paths.root,
                )
            elif h == "claude-code":
                found, scan_stats = _match_claude_session(ws_key, role=role, worker=worker)
            elif h == "antigravity":
                found, scan_stats = _match_antigravity_session(ws_key, role=role, worker=worker)
            elif h == "gemini-cli":
                found, scan_stats = _match_gemini_cli_session(ws_key, role=role, worker=worker)

            done_now = time.monotonic()
            with _MATCH_CACHE_LOCK:
                expired = [k for k, v in _MATCH_CACHE.items() if (done_now - v[0]) >= _MATCH_CACHE_TTL_SEC]
                for k in expired:
                    _MATCH_CACHE.pop(k, None)
                while len(_MATCH_CACHE) >= _MATCH_CACHE_MAX_ENTRIES:
                    oldest_k = min(_MATCH_CACHE, key=lambda k: _MATCH_CACHE[k][0])
                    _MATCH_CACHE.pop(oldest_k, None)
                _MATCH_CACHE[cache_key] = (done_now, found, dict(scan_stats))
            return found, scan_stats
        finally:
            with _MATCH_CACHE_LOCK:
                done_ev = _MATCH_INFLIGHT.pop(cache_key, None)
                if done_ev is not None:
                    done_ev.set()


def _match_external_session(
    cfg: FleetConfig,
    *,
    harness: str,
    role: str,
    worker: str = "",
) -> tuple[str, Path] | None:
    found, _ = _match_external_session_with_stats(cfg, harness=harness, role=role, worker=worker)
    return found


def _format_scan_limit_note(scan_stats: dict[str, Any]) -> str:
    checked = int(scan_stats.get("files_checked") or 0)
    total = int(scan_stats.get("files_found") or 0)
    limit = int(scan_stats.get("file_limit") or 0)
    hdr_kb = max(1, int(scan_stats.get("header_bytes") or _HEAD_SCAN_BYTES) // 1024)
    if checked <= 0:
        return ""
    trunc_files = bool(scan_stats.get("truncated_file_list"))
    trunc_hdr = bool(scan_stats.get("any_header_truncated"))
    if trunc_files or trunc_hdr:
        return (
            f" External session scan checked the newest {checked} of {total} session file(s) "
            f"(limit {limit}, first {hdr_kb} KiB per file); older sessions or workspace/role markers "
            f"beyond {hdr_kb} KiB are not scanned."
        )
    return (
        f" External session scan checked the newest {checked} session file(s) "
        f"(limit {limit}, first {hdr_kb} KiB per file)."
    )


def _validate_feed_id(feed_id: str) -> tuple[str, str]:
    raw = str(feed_id or "").strip()
    if ":" not in raw or ".." in raw or "/" in raw or "\\" in raw:
        raise ValueError(f"Invalid feed id {feed_id!r}.")
    prefix, ident = raw.split(":", 1)
    if prefix == "solver":
        return "solver", normalize_worker_id(ident, allow_empty=False)
    if prefix == "overseer":
        low = ident.strip().lower()
        if not _OVERSEER_ID_RE.fullmatch(low):
            raise ValueError(f"Invalid overseer id {ident!r}.")
        return "overseer", low
    raise ValueError(f"Invalid feed id prefix {prefix!r}; expected 'solver:' or 'overseer:'.")


def _safe_read_daemon_log_tail(
    cfg: FleetConfig,
    filename: str,
    tail_bytes: int,
) -> tuple[bytes, int, float, bool, str]:
    """Read tail of a daemon log strictly refusing symlinked/junctioned log directories or files."""
    if is_link_or_junction(cfg.paths.logs_dir) or is_link_or_junction(cfg.paths.daemon_logs_dir):
        return b"", 0, 0.0, False, "Refused to read symlinked or junctioned daemon logs directory."
    log_path = cfg.paths.daemon_logs_dir / filename
    if is_link_or_junction(log_path):
        return b"", 0, 0.0, False, f"Refused to read symlinked or junctioned log file '{filename}'."
    try:
        os.lstat(log_path)
    except FileNotFoundError:
        return b"", 0, 0.0, False, ""
    except OSError as exc:
        return b"", 0, 0.0, False, f"Cannot inspect log file '{filename}': {exc}"
    raw, sz, mtime, trunc = _read_tail_bytes_checked(
        log_path,
        tail_bytes,
        allow_partial_line=True,
    )
    return raw, sz, mtime, trunc, ""


def _prune_runtime_status_cache(now: float) -> None:
    expired = [k for k, v in _RUNTIME_STATUS_CACHE.items() if (now - v[0]) >= _RUNTIME_STATUS_CACHE_TTL_SEC]
    for k in expired:
        _RUNTIME_STATUS_CACHE.pop(k, None)
    while len(_RUNTIME_STATUS_CACHE) >= _RUNTIME_STATUS_CACHE_MAX_ENTRIES:
        oldest_k = min(_RUNTIME_STATUS_CACHE, key=lambda k: _RUNTIME_STATUS_CACHE[k][0])
        _RUNTIME_STATUS_CACHE.pop(oldest_k, None)


def _cached_runtime_call(
    cfg: FleetConfig,
    kind_key: str,
    sub_key: str,
    fn: Any,
    call_fn: Any,
) -> dict[str, Any]:
    """TTL-cached + singleflight wrapper around runtime status probes."""
    ws_key = _norm_path_key(str(cfg.paths.root))
    cache_key = (ws_key, kind_key, sub_key)
    while True:
        now = time.monotonic()
        with _RUNTIME_STATUS_CACHE_LOCK:
            cached = _RUNTIME_STATUS_CACHE.get(cache_key)
            if (
                cached is not None
                and cached[1] is fn
                and (now - cached[0]) < _RUNTIME_STATUS_CACHE_TTL_SEC
            ):
                return cached[2]
            ev = _RUNTIME_STATUS_INFLIGHT.get(cache_key)
            if ev is None:
                ev = threading.Event()
                _RUNTIME_STATUS_INFLIGHT[cache_key] = ev
                is_leader = True
            else:
                is_leader = False
        if not is_leader:
            ev.wait(timeout=5.0)
            continue
        try:
            result = call_fn()
            done_now = time.monotonic()
            with _RUNTIME_STATUS_CACHE_LOCK:
                _prune_runtime_status_cache(done_now)
                _RUNTIME_STATUS_CACHE[cache_key] = (done_now, fn, result)
            return result
        finally:
            with _RUNTIME_STATUS_CACHE_LOCK:
                done_ev = _RUNTIME_STATUS_INFLIGHT.pop(cache_key, None)
                if done_ev is not None:
                    done_ev.set()


def _lookup_worker_runtime(
    cfg: FleetConfig,
    pname: str,
    ident: str,
    *,
    pool_status: dict[str, Any] | None = None,
) -> tuple[bool | None, dict[str, str], str]:
    """Return `(worker_alive_or_none, model_effort_hints, status_error)` using caller status or singleflight TTL cache."""
    p_stat: dict[str, Any] | None = pool_status
    status_error = ""
    if p_stat is None:
        try:
            from .harnesses.dispatch import pool_runtime_status

            p_stat = _cached_runtime_call(
                cfg,
                "pool",
                "",
                pool_runtime_status,
                lambda: pool_runtime_status(cfg),
            )
        except (OSError, ValueError, RuntimeError) as exc:
            return None, {}, str(exc)[:200]

    for p_rec in (p_stat.get("pools") or []) if isinstance(p_stat, dict) else []:
        if not isinstance(p_rec, dict):
            continue
        rec_pname = str(p_rec.get("name") or "").strip().lower()
        if rec_pname and rec_pname != pname:
            continue
        for w_rec in p_rec.get("workers") or []:
            if not isinstance(w_rec, dict):
                continue
            if str(w_rec.get("worker") or "") == ident:
                hints = {
                    "model": str(w_rec.get("detected_model") or w_rec.get("effective_model") or "")[:80],
                    "effort": str(w_rec.get("detected_effort") or w_rec.get("effective_effort") or "")[:32],
                }
                return bool(w_rec.get("running")), hints, status_error
    return None, {}, status_error


def _lookup_overseer_runtime(
    cfg: FleetConfig,
    harness: str,
    *,
    overseer_status: dict[str, Any] | None = None,
) -> tuple[bool | None, dict[str, str], str]:
    """Return `(ov_alive_or_none, model_effort_hints, status_error)` using shared `harness=""` singleflight TTL cache."""
    o_stat: dict[str, Any] | None = overseer_status
    status_error = ""
    if o_stat is None:
        try:
            from .harnesses.dispatch import overseer_runtime_status

            o_stat = _cached_runtime_call(
                cfg,
                "overseer",
                "",
                overseer_runtime_status,
                lambda: overseer_runtime_status(cfg, harness=""),
            )
        except (OSError, ValueError, RuntimeError) as exc:
            return None, {}, str(exc)[:200]

    for o_rec in (o_stat.get("overseers") or []) if isinstance(o_stat, dict) else []:
        if not isinstance(o_rec, dict):
            continue
        if str(o_rec.get("harness") or "").strip().lower() == harness:
            hints = {
                "model": str(o_rec.get("detected_model") or o_rec.get("effective_model") or "")[:80],
                "effort": str(o_rec.get("detected_effort") or o_rec.get("effective_effort") or "")[:32],
            }
            return bool(o_rec.get("running")), hints, status_error
    return None, {}, status_error


def _fill_cli_header_metadata(
    log_path: Path,
    meta: dict[str, str],
    rt_hints: dict[str, str],
    *,
    file_size: int,
    read_bytes: int,
    status_error: str,
) -> None:
    """Apply runtime-status model/effort hints and fall back to session-header scan only when needed."""
    if not meta.get("model") and rt_hints.get("model"):
        meta["model"] = rt_hints["model"]
    if not meta.get("effort") and rt_hints.get("effort"):
        meta["effort"] = rt_hints["effort"]
    if file_size > read_bytes and (status_error or not rt_hints) and (
        not meta.get("model") or not meta.get("effort") or not meta.get("session_id")
    ):
        try:
            from .harnesses.dispatch import _read_latest_session_header

            hdr_lines = _read_latest_session_header(log_path)
            _extract_header_metadata_from_lines(hdr_lines, meta)
        except (OSError, ValueError):
            pass


def _parsed_tx_cache_key(
    fp: Path,
    clamped_kb: int,
    clamped_max: int,
    live_state: Any,
) -> tuple[Any, ...] | None:
    st = _safe_stat_reg_file(fp)
    if st is None:
        return None
    return (
        _norm_path_key(str(fp)),
        int(st.st_size),
        int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))),
        int(getattr(st, "st_ino", 0) or 0),
        int(clamped_kb),
        int(clamped_max),
        live_state,
    )


def _parsed_tx_cache_get(key: tuple[Any, ...] | None) -> tuple[list[dict[str, Any]], dict[str, str], bool] | None:
    if key is None:
        return None
    with _PARSED_TX_CACHE_LOCK:
        hit = _PARSED_TX_CACHE.get(key)
        if hit is None:
            return None
        # Refresh insertion order for simple LRU behavior
        _PARSED_TX_CACHE.pop(key, None)
        _PARSED_TX_CACHE[key] = hit
        entries, meta, trunc = hit
        return [dict(e) for e in entries], dict(meta), bool(trunc)


def _parsed_tx_cache_put(
    key: tuple[Any, ...] | None,
    entries: list[dict[str, Any]],
    meta: dict[str, str],
    trunc: bool,
) -> None:
    if key is None:
        return
    with _PARSED_TX_CACHE_LOCK:
        _PARSED_TX_CACHE.pop(key, None)
        while len(_PARSED_TX_CACHE) >= _PARSED_TX_CACHE_MAX_ENTRIES:
            oldest = next(iter(_PARSED_TX_CACHE))
            _PARSED_TX_CACHE.pop(oldest, None)
        _PARSED_TX_CACHE[key] = ([dict(e) for e in entries], dict(meta), bool(trunc))


def read_feed_transcript(
    cfg: FleetConfig,
    feed_id: str,
    *,
    tail_kb: int = 128,
    max_entries: int = 80,
    pool_status: dict[str, Any] | None = None,
    overseer_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read structured live session transcript for a configured solver or overseer feed (strictly read-only)."""
    kind, ident = _validate_feed_id(feed_id)
    clamped_kb = max(16, min(256, int(tail_kb)))
    clamped_max = max(10, min(150, int(max_entries)))
    tail_bytes = clamped_kb * 1024
    now = time.time()

    def _pack(
        *,
        source: str,
        source_label: str,
        file_name: str = "",
        file_size: int = 0,
        mtime_epoch: float = 0.0,
        meta: dict[str, str] | None = None,
        entries: list[dict[str, Any]] | None = None,
        empty_hint: str = "",
        live_override: bool | None = None,
        status_error: str = "",
        already_redacted: bool = False,
    ) -> dict[str, Any]:
        md = meta or {}
        clean_entries = list(entries or []) if already_redacted else [_redact_entry(e) for e in (entries or [])]
        if status_error:
            live = False
        elif live_override is not None:
            live = bool(live_override)
        else:
            live = bool(mtime_epoch > 0 and (now - mtime_epoch) <= 180.0)
        eff_label = f"{source_label} (status unavailable)" if (status_error and source != "none" and "status unavailable" not in source_label.lower()) else source_label
        return {
            "ok": True,
            "id": f"{kind}:{ident}",
            "source": source,
            "source_label": eff_label,
            "file_name": redact_text_secrets(file_name) if file_name else "",
            "file_size": int(file_size),
            "mtime_epoch": round(float(mtime_epoch), 2) if mtime_epoch > 0 else 0.0,
            "live": live,
            "model": str(md.get("model") or "") if already_redacted else redact_text_secrets(str(md.get("model") or "")),
            "effort": str(md.get("effort") or "") if already_redacted else redact_text_secrets(str(md.get("effort") or "")),
            "entries": clean_entries,
            "empty_hint": empty_hint,
            "status_error": redact_text_secrets(status_error) if status_error else "",
        }

    def _read_external_transcript(fmt: str, fp: Path, h_label: str) -> dict[str, Any]:
        ck = _parsed_tx_cache_key(fp, clamped_kb, clamped_max, fmt)
        cached = _parsed_tx_cache_get(ck)
        if fmt == "gemini_json":
            st_fp = _safe_stat_reg_file(fp)
            if cached is not None and st_fp is not None:
                entries, meta, over_cap = cached
                esz, emtime = int(st_fp.st_size), float(st_fp.st_mtime)
            else:
                eraw, esz, emtime, over_cap = _read_gemini_json_file(
                    fp,
                    tail_bytes=max(tail_bytes, _GEMINI_RECOVERY_TAIL_BYTES),
                )
                txt = eraw.decode("utf-8", errors="replace")
                entries, meta = _parse_gemini_json_tail(txt, max_entries=clamped_max)
                _parsed_tx_cache_put(ck, entries, meta, over_cap)
            hint = ""
            if not entries:
                if over_cap:
                    cap_label = (
                        f"{_GEMINI_MAX_BYTES // (1024 * 1024)} MiB"
                        if _GEMINI_MAX_BYTES >= 1024 * 1024
                        else f"{max(1, _GEMINI_MAX_BYTES // 1024)} KiB"
                    )
                    hint = (
                        f"Gemini CLI session file ({esz // 1024} KiB) exceeds the "
                        f"{cap_label} read cap and no complete "
                        f"trailing messages could be parsed."
                    )
                elif esz > 0:
                    hint = f"Gemini CLI session file ({esz // 1024} KiB) contains no parseable messages yet."
            return _pack(
                source=fmt,
                source_label=f"Session · {h_label}",
                file_name=fp.name,
                file_size=esz,
                mtime_epoch=emtime,
                meta=meta,
                entries=entries,
                empty_hint=hint,
                already_redacted=True,
            )

        st_fp = _safe_stat_reg_file(fp)
        if cached is not None and st_fp is not None:
            entries, meta, truncated_line = cached
            esz, emtime = int(st_fp.st_size), float(st_fp.st_mtime)
        else:
            eraw, esz, emtime, truncated_line = _read_tail_bytes_checked(fp, tail_bytes)
            txt = eraw.decode("utf-8", errors="replace")
            if fmt == "codex_jsonl":
                entries, meta = parse_codex_jsonl_tail(txt, max_entries=clamped_max)
            elif fmt == "claude_jsonl":
                entries, meta = parse_claude_jsonl_tail(txt, max_entries=clamped_max)
            else:
                entries, meta = parse_antigravity_jsonl_tail(txt, max_entries=clamped_max)
            _parsed_tx_cache_put(ck, entries, meta, truncated_line)
        hint = ""
        if truncated_line:
            if not entries:
                hint = (
                    f"Latest {h_label} session line exceeds the {_SINGLE_LINE_RETRY_CAP // 1024} KiB "
                    f"read cap ({esz // 1024} KiB file); waiting for the next complete line."
                )
            else:
                hint = (
                    f"Skipped an oversized trailing {h_label} line (> {_SINGLE_LINE_RETRY_CAP // 1024} KiB); "
                    f"showing earlier complete entries."
                )
        return _pack(
            source=fmt,
            source_label=f"Session · {h_label}",
            file_name=fp.name,
            file_size=esz,
            mtime_epoch=emtime,
            meta=meta,
            entries=entries,
            empty_hint=hint,
            already_redacted=True,
        )

    def _merge_claude_live_transcript(
        *,
        role: str,
        worker: str,
        cli_entries: list[dict[str, Any]],
        cli_meta: dict[str, str],
        cli_mtime: float,
        proc_alive: bool | None,
        rt_hints: dict[str, str],
        h_label: str,
        status_error: str,
    ) -> dict[str, Any] | None:
        if os.environ.get("LTS_FLEET_NO_EXTERNAL_SESSION_PROBE") == "1":
            return None
        ext, _ = _match_external_session_with_stats(
            cfg,
            harness="claude-code",
            role=role,
            worker=worker,
        )
        if ext is None or ext[0] != "claude_jsonl":
            return None
        _, fp = ext
        eff_bytes = max(tail_bytes, 512 * 1024)
        eff_kb = eff_bytes // 1024
        st_fp = _safe_stat_reg_file(fp)
        if st_fp is None:
            return None
        ck_ext = _parsed_tx_cache_key(fp, eff_kb, clamped_max, "claude_jsonl")
        cached_ext = _parsed_tx_cache_get(ck_ext)
        if cached_ext is not None:
            ext_entries, ext_meta, _ = cached_ext
            esz, emtime = int(st_fp.st_size), float(st_fp.st_mtime)
        else:
            eraw, esz, emtime, truncated_line = _read_tail_bytes_checked(fp, eff_bytes)
            ext_entries, ext_meta = parse_claude_jsonl_tail(
                eraw.decode("utf-8", errors="replace"),
                max_entries=clamped_max,
            )
            _parsed_tx_cache_put(ck_ext, ext_entries, ext_meta, truncated_line)
        if not ext_entries:
            return None

        last_session_idx = max(
            (i for i, e in enumerate(cli_entries) if e.get("kind") == "session"),
            default=-1,
        )
        latest_cli_session_ep = (
            _parse_ts_epoch(cli_entries[last_session_idx].get("ts"))
            if last_session_idx >= 0
            else 0.0
        )
        trailing_cli = cli_entries[last_session_idx + 1 :] if last_session_idx >= 0 else list(cli_entries)
        cli_has_substantive = any(e.get("kind") in ("assistant", "tool", "user", "thinking") for e in trailing_cli)
        if not (emtime >= latest_cli_session_ep - 5.0 or not cli_has_substantive):
            return None

        merged_entries = list(ext_entries)
        if cli_mtime > emtime - 2.0 and trailing_cli:
            seen_bodies = {
                (str(e.get("kind") or ""), " ".join(str(e.get("body") or e.get("title") or "").split()))
                for e in merged_entries
                if str(e.get("body") or e.get("title") or "").strip()
            }
            for ce in trailing_cli:
                ce_kind = str(ce.get("kind") or "")
                ce_text = str(ce.get("body") or ce.get("title") or "")
                ce_low = ce_text.lower()
                is_err_or_refusal = (
                    ce.get("status") == "err"
                    or "api error" in ce_low
                    or "safeguards flagged" in ce_low
                    or "cryptanalysis" in ce_low
                    or "details:" in ce_low
                )
                if not is_err_or_refusal:
                    continue
                sig = (ce_kind, " ".join(ce_text.split()))
                if sig[1] and sig not in seen_bodies:
                    merged_entries.append(ce)
                    seen_bodies.add(sig)
            merged_entries = merged_entries[-clamped_max:]

        merged_meta = {
            "model": str(ext_meta.get("model") or cli_meta.get("model") or rt_hints.get("model") or ""),
            "effort": str(ext_meta.get("effort") or cli_meta.get("effort") or rt_hints.get("effort") or ""),
            "session_id": str(ext_meta.get("session_id") or cli_meta.get("session_id") or ""),
        }
        best_mtime = max(emtime, cli_mtime)
        live_ov: bool | None = (
            bool(proc_alive and best_mtime > 0 and (now - best_mtime) <= 300.0)
            if proc_alive is not None
            else None
        )
        return _pack(
            source="claude_jsonl",
            source_label=f"Live · {h_label}",
            file_name=fp.name,
            file_size=esz,
            mtime_epoch=best_mtime,
            meta=merged_meta,
            entries=merged_entries,
            live_override=live_ov,
            status_error=status_error,
            already_redacted=True,
        )

    # Strict feed-ID allowlist: never scan unconfigured workers or unconfigured harness session stores
    if kind == "solver":
        if ident not in set(cfg.worker_names):
            return _pack(
                source="none",
                source_label="Unconfigured",
                empty_hint=f"Solver 'solver-{ident}' is not configured in this workspace.",
            )
        pool = cfg.worker_pool(ident) or {}
        pname = str(pool.get("name") or "default").strip().lower()
        harness = str(pool.get("harness") or cfg.worker_harness(ident) or "generic-mcp").strip().lower()
        h_label = HARNESS_LABELS.get(harness, harness.title())

        # Priority 1: Live CLI pool log
        cli_log_name = f"pool_{pname}_{ident}.log"
        raw, sz, mtime, truncated_line, log_err = _safe_read_daemon_log_tail(cfg, cli_log_name, tail_bytes)
        if log_err:
            return _pack(
                source="none",
                source_label="Log unreadable",
                file_name=cli_log_name,
                empty_hint=log_err,
                live_override=False,
                status_error=log_err,
            )
        if raw and sz > 0:
            worker_alive, rt_hints, status_error = _lookup_worker_runtime(
                cfg, pname, ident, pool_status=pool_status
            )
            log_path = cfg.paths.daemon_logs_dir / cli_log_name
            ck = _parsed_tx_cache_key(log_path, clamped_kb, clamped_max, ("cli", harness, "solver", worker_alive))
            cached = _parsed_tx_cache_get(ck)
            if cached is not None:
                entries, meta, truncated_line = cached
            else:
                entries, meta = parse_cli_session_log(
                    raw.decode("utf-8", errors="replace"),
                    harness=harness,
                    max_entries=clamped_max,
                    role="solver",
                    is_running=worker_alive,
                )
                _fill_cli_header_metadata(
                    log_path,
                    meta,
                    rt_hints,
                    file_size=sz,
                    read_bytes=len(raw),
                    status_error=status_error,
                )
                _parsed_tx_cache_put(ck, entries, meta, truncated_line)
            if harness == "claude-code":
                merged_res = _merge_claude_live_transcript(
                    role="solver",
                    worker=ident,
                    cli_entries=entries,
                    cli_meta=meta,
                    cli_mtime=mtime,
                    proc_alive=worker_alive,
                    rt_hints=rt_hints,
                    h_label=h_label,
                    status_error=status_error,
                )
                if merged_res is not None:
                    return merged_res
            live_ov: bool | None = (
                bool(worker_alive and mtime > 0 and (now - mtime) <= 180.0)
                if worker_alive is not None
                else None
            )
            hint = ""
            if not entries and truncated_line:
                hint = (
                    f"Latest {h_label} log line exceeds the {_SINGLE_LINE_RETRY_CAP // 1024} KiB "
                    f"read cap ({sz // 1024} KiB file)."
                )
            return _pack(
                source="cli_log",
                source_label=f"CLI · {h_label}",
                file_name=cli_log_name,
                file_size=sz,
                mtime_epoch=mtime,
                meta=meta,
                entries=entries,
                empty_hint=hint,
                live_override=live_ov,
                status_error=status_error,
                already_redacted=True,
            )

        # Priority 2: External harness session JSONL/JSON matched strictly to workspace + solver-<w>
        ext, scan_stats = _match_external_session_with_stats(cfg, harness=harness, role="solver", worker=ident)
        if ext is not None:
            fmt, fp = ext
            return _read_external_transcript(fmt, fp, h_label)

        scan_note = _format_scan_limit_note(scan_stats)
        scan_errs = scan_stats.get("scan_errors") or []
        err_msg = "; ".join(str(x) for x in scan_errs[:2]) if scan_errs else ""
        return _pack(
            source="none",
            source_label="Scan error" if err_msg else "Not started",
            empty_hint=(
                f"Unable to scan {h_label} transcripts: {err_msg}.{scan_note}"
                if err_msg
                else (
                    f"No live {h_label} session transcript found for solver-{ident} yet. "
                    f"Start the solver to stream its session here.{scan_note}"
                )
            ),
            status_error=err_msg,
        )

    # kind == "overseer"
    harness = ident
    if harness not in set(cfg.active_harnesses()):
        return _pack(
            source="none",
            source_label="Unconfigured",
            empty_hint=f"Overseer 'overseer:{harness}' is not configured in this workspace.",
        )

    h_label = HARNESS_LABELS.get(harness, harness.title())
    ov_log_name = f"overseer_{harness}.log"
    raw, sz, mtime, truncated_line, log_err = _safe_read_daemon_log_tail(cfg, ov_log_name, tail_bytes)
    if log_err:
        return _pack(
            source="none",
            source_label="Log unreadable",
            file_name=ov_log_name,
            empty_hint=log_err,
            live_override=False,
            status_error=log_err,
        )
    if raw and sz > 0:
        ov_alive, rt_hints, status_error = _lookup_overseer_runtime(
            cfg, harness, overseer_status=overseer_status
        )
        log_path = cfg.paths.daemon_logs_dir / ov_log_name
        ck = _parsed_tx_cache_key(log_path, clamped_kb, clamped_max, ("cli", harness, "overseer", ov_alive))
        cached = _parsed_tx_cache_get(ck)
        if cached is not None:
            entries, meta, truncated_line = cached
        else:
            entries, meta = parse_cli_session_log(
                raw.decode("utf-8", errors="replace"),
                harness=harness,
                max_entries=clamped_max,
                role="overseer",
                is_running=ov_alive,
            )
            _fill_cli_header_metadata(
                log_path,
                meta,
                rt_hints,
                file_size=sz,
                read_bytes=len(raw),
                status_error=status_error,
            )
            _parsed_tx_cache_put(ck, entries, meta, truncated_line)
        if harness == "claude-code":
            merged_res = _merge_claude_live_transcript(
                role="overseer",
                worker="",
                cli_entries=entries,
                cli_meta=meta,
                cli_mtime=mtime,
                proc_alive=ov_alive,
                rt_hints=rt_hints,
                h_label=h_label,
                status_error=status_error,
            )
            if merged_res is not None:
                return merged_res
        live_ov = (
            bool(ov_alive and mtime > 0 and (now - mtime) <= 180.0)
            if ov_alive is not None
            else None
        )
        hint = ""
        if not entries and truncated_line:
            hint = (
                f"Latest {h_label} log line exceeds the {_SINGLE_LINE_RETRY_CAP // 1024} KiB "
                f"read cap ({sz // 1024} KiB file)."
            )
        return _pack(
            source="cli_log",
            source_label=f"CLI · {h_label}",
            file_name=ov_log_name,
            file_size=sz,
            mtime_epoch=mtime,
            meta=meta,
            entries=entries,
            empty_hint=hint,
            live_override=live_ov,
            status_error=status_error,
            already_redacted=True,
        )

    ext, scan_stats = _match_external_session_with_stats(cfg, harness=harness, role="overseer")
    if ext is not None:
        fmt, fp = ext
        return _read_external_transcript(fmt, fp, h_label)

    scan_note = _format_scan_limit_note(scan_stats)
    scan_errs = scan_stats.get("scan_errors") or []
    err_msg = "; ".join(str(x) for x in scan_errs[:2]) if scan_errs else ""
    is_cli_h = harness in CLI_DISPATCH_HARNESSES
    cli_hint = (
        f"Unable to scan {h_label} transcripts: {err_msg}.{scan_note}"
        if err_msg
        else (
            f"No live {h_label} Overseer session running yet. Start Fleet in the top bar launches "
            f"{h_label} Overseer automatically and streams its live transcript here.{scan_note}"
            if is_cli_h
            else f"No live {h_label} Overseer chat detected for this workspace yet. Open a {h_label} session on this workspace and paste overseer.md (or overseer-{harness}.md) to stream its transcript here.{scan_note}"
        )
    )
    return _pack(
        source="none",
        source_label="Scan error" if err_msg else ("Not started" if is_cli_h else "No session"),
        empty_hint=cli_hint,
        status_error=err_msg,
    )
