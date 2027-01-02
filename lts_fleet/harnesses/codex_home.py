"""Workspace-scoped lean `CODEX_HOME` builder for Fleet Codex CLI solvers and overseers.

Isolates Fleet workers inside `<workspace>/.codex_fleet` so they do NOT inherit global
`~/.codex` bloat (multi-gigabyte SQLite history/log DBs, unused browser/computer-use REPLs,
extra global MCP servers, plugins, or per-tool-call hooks).

Global `CODEX_HOME` is read strictly read-only. Never mutates global Codex state.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from ..config import (
    FleetConfig,
    apply_win_private_acl,
    atomic_write_bytes,
    atomic_write_text,
    ensure_contained_path,
    file_lock,
    is_link_or_junction,
    redact_text_secrets,
    redact_url_userinfo,
)
from ..resources import (
    boot_id_matches,
    host_boot_id,
    pid_is_alive,
    process_start_id,
)
from .registry import (
    MCP_SERVER_NAME,
    _format_toml_key,
    _parse_toml_assignment_key,
    _parse_toml_table_header,
    _scan_toml_value_state,
    _split_toml_inline_table_items,
    _toml_format_value,
    build_mcp_server_entry,
)

if sys.version_info >= (3, 11):
    import tomllib  # type: ignore[import-not-found]
else:
    tomllib = None  # type: ignore[assignment]

_LOG = logging.getLogger(__name__)

FLEET_CODEX_HOME_NAME = ".codex_fleet"
_AUTH_SYNC_META_NAME = ".auth_sync_meta.json"
_CODEX_HOME_LOCK_NAME = ".codex_fleet.lock"
_CODEX_HOME_LOCK_TIMEOUT_SEC = 10.0
_MAX_SYNC_FILE_BYTES = 4 * 1024 * 1024  # 4 MiB hard cap (never copy giant DBs)
_PRUNE_SQLITE_BYTES = 16 * 1024 * 1024  # 16 MiB cap when pruning idle .codex_fleet SQLite files

_SAFE_TOP_LEVEL_KEYS: tuple[str, ...] = (
    "model",
    "model_provider",
    "model_reasoning_effort",
    "model_reasoning_summary",
    "model_verbosity",
    "service_tier",
    "web_search",
    "sandbox_mode",
    "approval_policy",
    "personality",
)
_DISALLOWED_FEATURE_SUBSTRS: tuple[str, ...] = (
    "js_repl",
    "browser",
    "computer_use",
    "sky",
    "plugin",
    "app_tools",
    "desktop",
)
_COMPANION_EXACT_NAMES: tuple[str, ...] = (
    "models_cache.json",
    "installation_id",
    "cap_sid",
)
_COMPANION_GLOBS: tuple[str, ...] = (
    "models_cache.*.json",
    "cpa-*.json",
)
_ALLOWED_MODEL_PROVIDER_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "base_url",
        "env_key",
        "wire_api",
        "requires_openai_auth",
        "request_max_retries",
        "stream_max_retries",
        "stream_idle_timeout_ms",
    }
)
_PROVIDER_STR_KEYS: frozenset[str] = frozenset({"name", "base_url", "env_key", "wire_api"})
_PROVIDER_BOOL_KEYS: frozenset[str] = frozenset({"requires_openai_auth"})
_PROVIDER_INT_KEYS: frozenset[str] = frozenset({"request_max_retries", "stream_max_retries"})
_PROVIDER_NUM_KEYS: frozenset[str] = frozenset({"stream_idle_timeout_ms"})
_SENSITIVE_QUERY_KEY_RE = re.compile(
    r"(?i)(?:^|[_-])(?:"
    r"key|api[_-]?key|apikey|token|secret|auth|authorization|bearer|"
    r"password|passwd|pass|pwd|sig|signature|credential|cred|session|"
    r"cookie|lease|jwt|pat|private|access"
    r")(?:$|[_-])|"
    r"(?:apikey|api[_-]?key|token|secret|passwd|password|auth|credential|"
    r"signature|access[_-]?key|subscription[_-]?key)"
)
_SQLITE_SIDECAR_SUFFIXES: tuple[str, ...] = ("-wal", "-shm", "-journal")
_RACILY_CLEAN_NS = 50_000_000  # 50 ms guard against coarse filesystem mtime granularity

# Cache for codex_global_auth_changed keyed by (src_auth, dst_auth, meta_path).
_AUTH_CHANGED_CACHE_LOCK = threading.Lock()
_AUTH_CHANGED_CACHE: dict[
    tuple[str, str, str],
    tuple[tuple[Any, ...], str, bool],
] = {}


def fleet_codex_home_dir(cfg: FleetConfig) -> Path:
    """Return the workspace-scoped lean `CODEX_HOME` directory path."""
    return cfg.paths.root / FLEET_CODEX_HOME_NAME


def _is_non_workspace_dir(cand_raw: str, ws_root: Path) -> Path | None:
    cand_s = (cand_raw or "").strip()
    if not cand_s:
        return None
    cand = Path(cand_s)
    try:
        if cand.is_dir():
            ws_res = ws_root.resolve()
            cand_res = cand.resolve()
            if cand_res != ws_res and ws_res not in cand_res.parents:
                return cand
    except OSError:
        pass
    return None


def resolve_source_codex_home(cfg: FleetConfig) -> Path:
    """Resolve the user's global Codex config directory without recursing into workspace."""
    # Prefer explicit LTS_SOURCE_CODEX_HOME so child Python supervisors keep the operator's real source dir.
    for var in ("LTS_SOURCE_CODEX_HOME", "CODEX_HOME"):
        resolved = _is_non_workspace_dir(os.environ.get(var, ""), cfg.paths.root)
        if resolved is not None:
            return resolved
    return Path.home() / ".codex"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _render_toml_document(doc: dict[str, Any]) -> str:
    """Serialize a nested dict into valid TOML 1.0 text (scalars first, then tables)."""
    lines: list[str] = []
    scalar_items: list[tuple[str, Any]] = []
    table_items: list[tuple[str, dict[str, Any]]] = []
    for k, v in doc.items():
        if v is None:
            continue
        if isinstance(v, dict):
            table_items.append((str(k), v))
        else:
            scalar_items.append((str(k), v))

    for k, v in scalar_items:
        lines.append(f"{_format_toml_key(k)} = {_toml_format_value(v)}")

    def _emit_table(prefix: list[str], tbl: dict[str, Any]) -> None:
        sub_scalars: list[tuple[str, Any]] = []
        sub_tables: list[tuple[str, dict[str, Any]]] = []
        for tk, tv in tbl.items():
            if tv is None:
                continue
            if isinstance(tv, dict):
                # Keep small env/sub-dicts inline inside leaf MCP server entries if nested deep
                if len(prefix) >= 2 and prefix[0] == "mcp_servers" and str(tk) == "env":
                    sub_scalars.append((str(tk), tv))
                else:
                    sub_tables.append((str(tk), tv))
            else:
                sub_scalars.append((str(tk), tv))
        if sub_scalars or not sub_tables:
            if lines:
                lines.append("")
            header = ".".join(_format_toml_key(part) for part in prefix)
            lines.append(f"[{header}]")
            for tk, tv in sub_scalars:
                lines.append(f"{_format_toml_key(tk)} = {_toml_format_value(tv)}")
        for tk, tv in sub_tables:
            _emit_table([*prefix, tk], tv)

    for k, v in table_items:
        _emit_table([k], v)

    return "\n".join(lines).rstrip() + "\n"


def _ensure_safe_target_dir(target_home: Path) -> bool:
    if is_link_or_junction(target_home):
        raise OSError(f"Refusing to use symlink/junction CODEX_HOME: {target_home}")
    target_home.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(target_home):
        raise OSError(f"Refusing to use symlink/junction CODEX_HOME: {target_home}")
    if sys.platform == "win32":
        acl_ok = bool(apply_win_private_acl(target_home))
        if not acl_ok:
            _LOG.warning(
                "Could not harden Windows NTFS ACL on workspace CODEX_HOME directory %s",
                target_home,
            )
        return acl_ok
    try:
        os.chmod(target_home, 0o700)
        return True
    except OSError as exc:
        _LOG.warning("Could not chmod 0700 on %s: %s", target_home, exc)
        return False


def _read_auth_sync_meta(target_home: Path) -> dict[str, Any]:
    meta_path = target_home / _AUTH_SYNC_META_NAME
    if is_link_or_junction(meta_path) or not meta_path.is_file():
        return {}
    try:
        parsed = json.loads(meta_path.read_text(encoding="utf-8", errors="replace"))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _is_disallowed_sync_name(name: str) -> bool:
    low = name.lower()
    return ".sqlite" in low or low.endswith((".db", ".db-wal", ".db-shm", ".jsonl", ".zst"))


def _stat_sig(path: Path) -> tuple[bool, int, int, int, int]:
    try:
        st = os.lstat(path)
        return (True, int(st.st_ino), int(st.st_size), int(st.st_mtime_ns), int(st.st_ctime_ns))
    except OSError:
        return (False, 0, 0, 0, 0)


def _invalidate_auth_changed_cache(dst: Path) -> None:
    dst_auth_s = str(dst / "auth.json")
    meta_s = str(dst / _AUTH_SYNC_META_NAME)
    with _AUTH_CHANGED_CACHE_LOCK:
        for key in list(_AUTH_CHANGED_CACHE):
            if key[1] == dst_auth_s or key[2] == meta_s:
                _AUTH_CHANGED_CACHE.pop(key, None)


def codex_global_auth_changed(
    cfg: FleetConfig,
    *,
    source_home: Path | None = None,
    target_home: Path | None = None,
) -> tuple[bool, str]:
    """Return `(changed, source_sha256)` when global `auth.json` differs from the last synced hash."""
    src = Path(source_home) if source_home is not None else resolve_source_codex_home(cfg)
    dst = Path(target_home) if target_home is not None else fleet_codex_home_dir(cfg)
    src_auth = src / "auth.json"
    dst_auth = dst / "auth.json"
    meta_path = dst / _AUTH_SYNC_META_NAME
    cache_key = (str(src_auth), str(dst_auth), str(meta_path))
    try:
        if is_link_or_junction(src_auth) or is_link_or_junction(dst_auth) or not src_auth.is_file():
            with _AUTH_CHANGED_CACHE_LOCK:
                _AUTH_CHANGED_CACHE.pop(cache_key, None)
            return False, ""
        src_sig = _stat_sig(src_auth)
        if not src_sig[0] or src_sig[2] <= 0 or src_sig[2] > _MAX_SYNC_FILE_BYTES:
            return False, ""
        dst_sig = _stat_sig(dst_auth)
        meta_sig = _stat_sig(meta_path)
        full_sig = (src_sig, dst_sig, meta_sig)
        now_ns = time.time_ns()
        is_racily_fresh = (
            abs(now_ns - src_sig[3]) < _RACILY_CLEAN_NS
            or (meta_sig[0] and abs(now_ns - meta_sig[3]) < _RACILY_CLEAN_NS)
        )
        if not is_racily_fresh:
            with _AUTH_CHANGED_CACHE_LOCK:
                cached = _AUTH_CHANGED_CACHE.get(cache_key)
                if cached is not None and cached[0] == full_sig:
                    return cached[2], cached[1]
        src_sha = _sha256_bytes(src_auth.read_bytes())
        meta = _read_auth_sync_meta(dst)
        changed = (not dst_sig[0]) or (meta.get("source_sha256") != src_sha)
        if not is_racily_fresh:
            with _AUTH_CHANGED_CACHE_LOCK:
                if len(_AUTH_CHANGED_CACHE) >= 32:
                    _AUTH_CHANGED_CACHE.clear()
                _AUTH_CHANGED_CACHE[cache_key] = (full_sig, src_sha, changed)
        return changed, src_sha
    except OSError:
        return False, ""


def _sync_codex_auth_files_unlocked(
    src: Path,
    dst: Path,
) -> dict[str, Any]:
    """Perform auth and companion file sync assuming caller holds `.codex_fleet.lock`."""
    acl_ok = _ensure_safe_target_dir(dst)
    synced: list[str] = []
    removed: list[str] = []
    auth_updated = False
    auth_removed = False
    auth_error = ""
    failed_sha = ""
    file_mode = 0o600 if sys.platform != "win32" else None

    src_auth = src / "auth.json"
    dst_auth = dst / "auth.json"
    meta_path = dst / _AUTH_SYNC_META_NAME
    meta = _read_auth_sync_meta(dst)
    prev_cpa_raw = meta.get("synced_cpa_files")
    prev_cpa = [str(x) for x in prev_cpa_raw if isinstance(x, str) and x] if isinstance(prev_cpa_raw, list) else []

    # 1. Account-switch-safe auth.json sync and logout propagation:
    # Copy only when target auth.json is missing OR source SHA-256 changed since last sync.
    # This propagates global account switches while preserving in-place OAuth refreshes in .codex_fleet.
    src_dir_safe = src.is_dir() and not is_link_or_junction(src)
    if src_dir_safe and not is_link_or_junction(src_auth) and not src_auth.is_file():
        if meta.get("source_sha256"):
            try:
                if not is_link_or_junction(dst_auth) and dst_auth.is_file():
                    dst_auth.unlink(missing_ok=True)
                    removed.append("auth.json")
                if not is_link_or_junction(meta_path) and meta_path.is_file():
                    meta_path.unlink(missing_ok=True)
                for cpa_name in prev_cpa:
                    if not cpa_name.startswith("cpa-") or "/" in cpa_name or "\\" in cpa_name:
                        continue
                    cpa_dst = dst / cpa_name
                    if not is_link_or_junction(cpa_dst) and cpa_dst.is_file():
                        cpa_dst.unlink(missing_ok=True)
                        removed.append(cpa_name)
                auth_removed = True
                meta = {}
                _invalidate_auth_changed_cache(dst)
            except OSError as exc:
                auth_error = f"remove_failed:{type(exc).__name__}:{exc}"
                _LOG.warning("Failed removing logged-out Codex auth from %s: %s", dst, exc)
    elif src_auth.is_file() and not is_link_or_junction(src_auth) and not is_link_or_junction(dst_auth):
        cur_sha = ""
        try:
            st_auth = src_auth.stat()
            if 0 < st_auth.st_size <= _MAX_SYNC_FILE_BYTES:
                src_bytes = src_auth.read_bytes()
                cur_sha = _sha256_bytes(src_bytes)
                if not dst_auth.is_file() or meta.get("source_sha256") != cur_sha:
                    atomic_write_bytes(dst_auth, src_bytes, mode=file_mode)
                    new_meta = dict(meta)
                    new_meta["source_sha256"] = cur_sha
                    new_meta["synced_epoch"] = time.time()
                    atomic_write_text(
                        meta_path,
                        json.dumps(new_meta, indent=2) + "\n",
                        mode=file_mode,
                    )
                    meta = new_meta
                    synced.append("auth.json")
                    auth_updated = True
                    _invalidate_auth_changed_cache(dst)
        except OSError as exc:
            auth_error = f"{type(exc).__name__}:{exc}"
            failed_sha = cur_sha
            _LOG.warning("Failed syncing Codex auth.json into %s: %s", dst, exc)

    # 2. Small companion caches/ids (strictly <= 4 MiB, never SQLite/history/plugins/skills)
    candidates: dict[str, Path] = {}
    if src_dir_safe:
        for exact in _COMPANION_EXACT_NAMES:
            p = src / exact
            if p.is_file():
                candidates[exact] = p
        for pattern in _COMPANION_GLOBS:
            try:
                for p in sorted(src.glob(pattern)):
                    if p.is_file() and not _is_disallowed_sync_name(p.name):
                        candidates[p.name] = p
            except OSError:
                continue

    present_cpa = sorted(name for name in candidates if name.startswith("cpa-") and name.endswith(".json"))
    for fname, src_p in sorted(candidates.items()):
        if _is_disallowed_sync_name(fname) or is_link_or_junction(src_p):
            continue
        dst_p = dst / fname
        if is_link_or_junction(dst_p):
            continue
        try:
            src_st = src_p.stat()
            if src_st.st_size <= 0 or src_st.st_size > _MAX_SYNC_FILE_BYTES:
                continue
            need_copy = True
            if dst_p.is_file():
                dst_st = dst_p.stat()
                if dst_st.st_size == src_st.st_size and abs(dst_st.st_mtime - src_st.st_mtime) < 1.0:
                    need_copy = False
            if need_copy:
                data = src_p.read_bytes()
                atomic_write_bytes(dst_p, data, mode=file_mode)
                try:
                    os.utime(dst_p, (src_st.st_atime, src_st.st_mtime))
                except OSError:
                    pass
                synced.append(fname)
        except OSError:
            continue

    if src_dir_safe and not auth_removed and meta.get("source_sha256"):
        stale_cpa = [c for c in prev_cpa if c not in present_cpa]
        for cpa_name in stale_cpa:
            if not cpa_name.startswith("cpa-") or "/" in cpa_name or "\\" in cpa_name:
                continue
            cpa_dst = dst / cpa_name
            try:
                if not is_link_or_junction(cpa_dst) and cpa_dst.is_file():
                    cpa_dst.unlink(missing_ok=True)
                    removed.append(cpa_name)
            except OSError:
                continue
        if present_cpa != prev_cpa:
            new_meta = dict(meta)
            new_meta["synced_cpa_files"] = present_cpa
            try:
                atomic_write_text(meta_path, json.dumps(new_meta, indent=2) + "\n", mode=file_mode)
            except OSError:
                pass

    return {
        "source_home": str(src),
        "target_home": str(dst),
        "auth_updated": auth_updated,
        "auth_removed": auth_removed,
        "auth_error": auth_error,
        "failed_sha": failed_sha,
        "source_sha256": str(meta.get("source_sha256") or ""),
        "acl_hardened": acl_ok,
        "synced_files": synced,
        "removed_files": removed,
    }


def sync_codex_auth_files(
    cfg: FleetConfig,
    *,
    source_home: Path | None = None,
    target_home: Path | None = None,
) -> dict[str, Any]:
    """Copy `auth.json` (account-switch safe) and small non-DB companion files into `.codex_fleet`."""
    src = Path(source_home) if source_home is not None else resolve_source_codex_home(cfg)
    dst = Path(target_home) if target_home is not None else fleet_codex_home_dir(cfg)
    if is_link_or_junction(dst):
        raise OSError(f"Refusing to use symlink/junction CODEX_HOME: {dst}")
    _ensure_safe_target_dir(dst)
    lock_path = dst / _CODEX_HOME_LOCK_NAME
    if is_link_or_junction(lock_path):
        raise OSError(f"Refusing to lock symlink/junction: {lock_path}")
    with file_lock(lock_path, timeout_sec=_CODEX_HOME_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            return {
                "source_home": str(src),
                "target_home": str(dst),
                "auth_updated": False,
                "auth_removed": False,
                "auth_error": "lock_timeout",
                "failed_sha": "",
                "source_sha256": "",
                "acl_hardened": False,
                "synced_files": [],
                "removed_files": [],
            }
        return _sync_codex_auth_files_unlocked(src, dst)


# ---------- Minimal TOML fallback parser for Python 3.10 ----------


def _parse_toml_scalar_py310(rhs: str) -> Any:
    s = rhs.strip()
    # Strip trailing comment outside quotes.
    in_q: str | None = None
    esc = False
    depth = 0
    for idx, ch in enumerate(s):
        if in_q is not None:
            if in_q == '"' and esc:
                esc = False
            elif in_q == '"' and ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = None
            continue
        if ch in ('"', "'"):
            in_q = ch
        elif ch in ("[", "{"):
            depth += 1
        elif ch in ("]", "}"):
            depth = max(0, depth - 1)
        elif ch == "#" and depth == 0:
            s = s[:idx].strip()
            break
    if not s:
        return None
    if s == "true":
        return True
    if s == "false":
        return False
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        try:
            return json.loads(s)
        except ValueError:
            return s[1:-1]
    if s.startswith("'") and s.endswith("'") and len(s) >= 2:
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        start = 0
        in_q = None
        esc = False
        bdepth = 0
        for idx, ch in enumerate(inner):
            if in_q is not None:
                if in_q == '"' and esc:
                    esc = False
                elif in_q == '"' and ch == "\\":
                    esc = True
                elif ch == in_q:
                    in_q = None
                continue
            if ch in ('"', "'"):
                in_q = ch
            elif ch in ("[", "{"):
                bdepth += 1
            elif ch in ("]", "}"):
                bdepth = max(0, bdepth - 1)
            elif ch == "," and bdepth == 0:
                items.append(_parse_toml_scalar_py310(inner[start:idx]))
                start = idx + 1
        tail = inner[start:].strip()
        if tail:
            items.append(_parse_toml_scalar_py310(tail))
        return [it for it in items if it is not None]
    if s.startswith("{") and s.endswith("}"):
        pairs = _split_toml_inline_table_items(s)
        if pairs is None:
            return None
        out: dict[str, Any] = {}
        for k_segs, val_rhs in pairs:
            cur = out
            for seg in k_segs[:-1]:
                nxt = cur.get(seg)
                if not isinstance(nxt, dict):
                    nxt = {}
                    cur[seg] = nxt
                cur = nxt
            val = _parse_toml_scalar_py310(val_rhs)
            if val is not None:
                cur[k_segs[-1]] = val
        return out
    cleaned = s.replace("_", "")
    try:
        return int(cleaned, 10)
    except ValueError:
        pass
    try:
        return float(cleaned)
    except ValueError:
        return None


def _load_toml_text(text: str) -> dict[str, Any]:
    if tomllib is not None:
        parsed = tomllib.loads(text)
        return parsed if isinstance(parsed, dict) else {}
    # Pure-Python 3.10 subset loader reusing registry line-level TOML helpers.
    root: dict[str, Any] = {}
    cur_table: list[str] = []
    ml_quote: str | None = None
    depth = 0
    for line in text.replace("\r\n", "\n").splitlines():
        if ml_quote is None and depth == 0:
            hdr = _parse_toml_table_header(line)
            if hdr is not None:
                is_arr, segs = hdr
                if is_arr:
                    cur_table = []
                else:
                    cur_table = list(segs)
                    node = root
                    for seg in cur_table:
                        nxt = node.get(seg)
                        if not isinstance(nxt, dict):
                            nxt = {}
                            node[seg] = nxt
                        node = nxt
                continue
            asgn = _parse_toml_assignment_key(line)
            if asgn is not None:
                segs, rhs = asgn
                next_ml, next_depth = _scan_toml_value_state(rhs, ml_quote, depth)
                if next_ml is None and next_depth == 0:
                    val = _parse_toml_scalar_py310(rhs)
                    if val is not None:
                        node = root
                        for seg in cur_table + segs[:-1]:
                            nxt = node.get(seg)
                            if not isinstance(nxt, dict):
                                nxt = {}
                                node[seg] = nxt
                            node = nxt
                        node[segs[-1]] = val
                else:
                    ml_quote, depth = next_ml, next_depth
                continue
        ml_quote, depth = _scan_toml_value_state(line, ml_quote, depth)
    return root


def _load_source_config_toml(source_home: Path) -> dict[str, Any]:
    cfg_path = source_home / "config.toml"
    if not cfg_path.is_file() or is_link_or_junction(cfg_path):
        return {}
    try:
        raw = cfg_path.read_bytes()
        if len(raw) > _MAX_SYNC_FILE_BYTES:
            return {}
        return _load_toml_text(raw.decode("utf-8-sig", errors="replace"))
    except Exception as exc:
        _LOG.warning("Failed parsing source Codex config %s: %s", cfg_path, exc)
        return {}


def _is_safe_feature_key(key: str) -> bool:
    low = str(key).strip().lower()
    return bool(low) and not any(bad in low for bad in _DISALLOWED_FEATURE_SUBSTRS)


def _is_sensitive_query_pair(key: str, val: str) -> bool:
    """Return True if a URL query key/value appears to carry a credential or token."""
    k = str(key or "").strip()
    v = str(val or "")
    if _SENSITIVE_QUERY_KEY_RE.search(k):
        return True
    if redact_text_secrets(k, redact_win_paths=False) != k:
        return True
    if v and redact_text_secrets(v, redact_win_paths=False) != v:
        return True
    if ";" in v:
        for part in v.split(";"):
            sub_k = part.split("=", 1)[0].strip()
            if sub_k and _SENSITIVE_QUERY_KEY_RE.search(sub_k):
                return True
    return False


def _filter_url_query_string(raw_query: str) -> str:
    if not raw_query:
        return ""
    kept: list[tuple[str, str]] = []
    for k, v in urllib.parse.parse_qsl(raw_query, keep_blank_values=True):
        if _is_sensitive_query_pair(k, v):
            continue
        kept.append((k, v))
    return urllib.parse.urlencode(kept, doseq=True) if kept else ""


def _sanitize_provider_base_url(raw_url: str) -> str:
    """Scrub URL userinfo, sensitive query/fragment parameters, and embedded text secrets."""
    scrubbed = redact_url_userinfo(raw_url)
    if not scrubbed:
        return ""
    try:
        parts = urllib.parse.urlsplit(scrubbed)
    except ValueError:
        # Fail closed on unparseable URLs by stripping query/fragment segments entirely.
        no_qf = scrubbed.split("#", 1)[0].split("?", 1)[0]
        return redact_text_secrets(no_qf, redact_win_paths=False)
    clean_netloc = parts.netloc
    if "@" in clean_netloc:
        _, host_part = clean_netloc.rsplit("@", 1)
        clean_netloc = f"<redacted>@{host_part}"
    clean_query = _filter_url_query_string(parts.query)
    clean_fragment = parts.fragment
    if clean_fragment:
        if "=" in clean_fragment:
            clean_fragment = _filter_url_query_string(clean_fragment)
        elif redact_text_secrets(clean_fragment, redact_win_paths=False) != clean_fragment:
            clean_fragment = ""
    rebuilt = urllib.parse.urlunsplit(
        (parts.scheme, clean_netloc, parts.path, clean_query, clean_fragment)
    )
    return redact_text_secrets(rebuilt, redact_win_paths=False)


def _sanitize_model_providers(providers: dict[str, Any]) -> dict[str, Any]:
    """Copy strictly allowlisted non-secret `model_providers` fields and scrub `base_url` secrets."""
    cleaned: dict[str, Any] = {}
    for raw_k, raw_v in providers.items():
        if not isinstance(raw_v, dict):
            continue
        p_out: dict[str, Any] = {}
        for pk, pv in raw_v.items():
            pk_s = str(pk)
            if pk_s not in _ALLOWED_MODEL_PROVIDER_KEYS:
                continue
            if pk_s in _PROVIDER_STR_KEYS:
                if not isinstance(pv, str):
                    continue
                if pk_s == "base_url":
                    p_out[pk_s] = _sanitize_provider_base_url(pv)
                else:
                    p_out[pk_s] = redact_text_secrets(pv, redact_win_paths=False)
            elif pk_s in _PROVIDER_BOOL_KEYS:
                if isinstance(pv, bool):
                    p_out[pk_s] = pv
            elif pk_s in _PROVIDER_INT_KEYS:
                if isinstance(pv, int) and not isinstance(pv, bool):
                    p_out[pk_s] = pv
            elif pk_s in _PROVIDER_NUM_KEYS:
                if (
                    isinstance(pv, (int, float))
                    and not isinstance(pv, bool)
                    and math.isfinite(float(pv))
                ):
                    p_out[pk_s] = pv
        if p_out:
            cleaned[str(raw_k)] = p_out
    return cleaned


def _has_unreviewed_project_codex_config(dir_path: Path) -> bool:
    """Return True if `dir_path/.codex` is a link or contains an unreviewed `config.toml`."""
    dot_codex = dir_path / ".codex"
    try:
        if is_link_or_junction(dot_codex):
            return True
        cfg_file = dot_codex / "config.toml"
        if is_link_or_junction(cfg_file):
            return True
        if not cfg_file.is_file():
            return False
        parsed = _load_toml_text(cfg_file.read_text(encoding="utf-8-sig", errors="replace"))
        if not isinstance(parsed, dict):
            return True
        for key, val in parsed.items():
            if key != "mcp_servers":
                return True
            if not isinstance(val, dict):
                return True
            if any(str(srv) != MCP_SERVER_NAME for srv in val):
                return True
        return False
    except Exception:
        return True


def _trusted_project_paths(cfg: FleetConfig) -> list[str]:
    paths: list[str] = []
    seen: set[str] = set()
    candidates: list[str] = [str(cfg.paths.root)]
    for pool in cfg.pools:
        if not isinstance(pool, dict):
            continue
        for raw_w in pool.get("worker_names") or []:
            w = str(raw_w or "").strip().lower()
            if not w:
                continue
            try:
                candidates.append(str(cfg.paths.worker_base(w)))
            except Exception:
                continue
    for wp in candidates:
        norm = os.path.normcase(os.path.normpath(wp))
        if norm in seen:
            continue
        seen.add(norm)
        if _has_unreviewed_project_codex_config(Path(wp)):
            _LOG.warning(
                "Skipping Codex auto-trust for %s because an unreviewed .codex/config.toml is present",
                wp,
            )
            continue
        paths.append(wp)
    return paths


def build_lean_codex_config_toml(
    cfg: FleetConfig,
    *,
    source_config: dict[str, Any] | None = None,
    mcp_role: str = "solver",
) -> str:
    """Build a minimal, hook-free, plugin-free `config.toml` containing only `lefttosolve-fleet` MCP."""
    src = source_config if isinstance(source_config, dict) else {}
    doc: dict[str, Any] = {}

    for key in _SAFE_TOP_LEVEL_KEYS:
        val = src.get(key)
        if isinstance(val, (bool, int, float, str)):
            doc[key] = val

    # Preserve non-secret proxy/custom provider fields while stripping inline keys and headers.
    providers = src.get("model_providers")
    if isinstance(providers, dict) and providers:
        clean_providers = _sanitize_model_providers(providers)
        if clean_providers:
            doc["model_providers"] = clean_providers

    sb_raw = src.get("sandbox_workspace_write")
    sb: dict[str, Any] = {}
    if isinstance(sb_raw, dict):
        for sk, sv in sb_raw.items():
            if isinstance(sv, (bool, int, float, str, list)):
                sb[str(sk)] = sv
    if "network_access" not in sb:
        codex_cfg = cfg.data.get("codex") if isinstance(cfg.data.get("codex"), dict) else {}
        opt_in = codex_cfg.get("sandbox_network_access")
        sb["network_access"] = bool(opt_in) if isinstance(opt_in, bool) else False
    doc["sandbox_workspace_write"] = sb

    win_raw = src.get("windows")
    if isinstance(win_raw, dict) and win_raw:
        win_clean = {
            str(wk): wv
            for wk, wv in win_raw.items()
            if isinstance(wv, (bool, int, float, str))
        }
        if win_clean:
            doc["windows"] = win_clean

    feat_raw = src.get("features")
    features: dict[str, Any] = {}
    if isinstance(feat_raw, dict):
        for fk, fv in feat_raw.items():
            if _is_safe_feature_key(fk) and isinstance(fv, (bool, int, float, str)):
                features[str(fk)] = fv
    features["js_repl"] = False
    doc["features"] = features

    mcp_entry = dict(build_mcp_server_entry(cfg, role=mcp_role))
    mcp_entry["startup_timeout_sec"] = 30
    mcp_entry["tool_timeout_sec"] = 300
    mcp_env = dict(mcp_entry.get("env") or {})
    mcp_env.setdefault("GIT_CONFIG_PARAMETERS", "'safe.directory=*'")
    mcp_entry["env"] = mcp_env
    doc["mcp_servers"] = {MCP_SERVER_NAME: mcp_entry}

    trusted = _trusted_project_paths(cfg)
    if trusted:
        doc["projects"] = {p: {"trust_level": "trusted"} for p in trusted}
    return _render_toml_document(doc)


def _refresh_legacy_workspace_codex_cfg(cfg: FleetConfig) -> bool:
    """If `<workspace>/.codex/config.toml` still invokes a `.cmd`/`.bat` shim, upgrade it to direct Python."""
    dot_codex = cfg.paths.root / ".codex"
    ws_cfg = dot_codex / "config.toml"
    try:
        if is_link_or_junction(dot_codex) or is_link_or_junction(ws_cfg):
            return False
        ensure_contained_path(ws_cfg, cfg.paths.root, allow_missing=True, require_file=False)
    except (ValueError, OSError):
        return False
    if not ws_cfg.is_file():
        return False
    try:
        parsed = _load_toml_text(ws_cfg.read_text(encoding="utf-8-sig", errors="replace"))
        servers = parsed.get("mcp_servers") if isinstance(parsed, dict) else None
        entry = servers.get(MCP_SERVER_NAME) if isinstance(servers, dict) else None
        cmd = str(entry.get("command") or "") if isinstance(entry, dict) else ""
        if cmd.lower().endswith((".cmd", ".bat")):
            from .registry import register_harness_mcp

            register_harness_mcp(cfg, "codex", scope="workspace", dry_run=False)
            return True
    except Exception:
        return False
    return False


def _sqlite_group_base(name: str) -> str | None:
    low = name.lower()
    if ".sqlite" not in low:
        return None
    for suf in _SQLITE_SIDECAR_SUFFIXES:
        if low.endswith(suf):
            stem = name[: -len(suf)]
            return stem.lower() if ".sqlite" in stem.lower() else None
    return low


def _prune_oversized_sqlite_files(target_home: Path, max_bytes: int = _PRUNE_SQLITE_BYTES) -> list[str]:
    """Recursively remove SQLite DB groups (base + `-wal`/`-shm`/`-journal`) whose combined size exceeds `max_bytes`."""
    pruned: list[str] = []
    if not target_home.is_dir() or is_link_or_junction(target_home):
        return pruned
    try:
        for dirpath, dirnames, filenames in os.walk(target_home, followlinks=False):
            cur_dir = Path(dirpath)
            if is_link_or_junction(cur_dir):
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in sorted(dirnames) if not is_link_or_junction(cur_dir / d)]
            groups: dict[str, list[tuple[Path, int]]] = {}
            for fname in sorted(filenames):
                base = _sqlite_group_base(fname)
                if base is None:
                    continue
                fp = cur_dir / fname
                if is_link_or_junction(fp):
                    continue
                try:
                    if not fp.is_file():
                        continue
                    sz = int(fp.stat().st_size)
                except OSError:
                    continue
                groups.setdefault(base, []).append((fp, sz))
            for _base, members in sorted(groups.items()):
                total_sz = sum(sz for _, sz in members)
                if total_sz <= max_bytes:
                    continue
                for fp, _ in members:
                    try:
                        if not is_link_or_junction(fp):
                            fp.unlink(missing_ok=True)
                            try:
                                pruned.append(str(fp.relative_to(target_home)))
                            except ValueError:
                                pruned.append(fp.name)
                    except OSError:
                        continue
    except OSError:
        pass
    return pruned


def has_live_codex_cli_process(cfg: FleetConfig) -> bool:
    """Return True if any live Codex CLI worker or active Codex overseer child exists (fails closed)."""
    cur_boot = host_boot_id()
    if not cur_boot:
        return True
    daemons_dir = cfg.paths.daemons_dir
    if not daemons_dir.is_dir() or is_link_or_junction(daemons_dir):
        return False
    for rp in daemons_dir.glob("*.json"):
        if is_link_or_junction(rp) or not rp.is_file():
            continue
        try:
            meta = json.loads(rp.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(meta, dict):
            continue
        h = str(meta.get("runner_harness") or meta.get("harness") or "").strip().lower()
        if h != "codex":
            continue
        # Distinguish sleeping overseer supervisors (no live child CLI) from active CLI children.
        if meta.get("kind") == "harness_overseer" and "child_pid" in meta:
            raw_cpid = meta.get("child_pid")
            if raw_cpid is None or isinstance(raw_cpid, (bool, float)):
                continue
            try:
                cpid = int(raw_cpid)
            except (TypeError, ValueError):
                continue
            if cpid <= 0 or not pid_is_alive(cpid):
                continue
            c_boot = str(meta.get("child_boot_id") or "").strip()
            c_start = str(meta.get("child_proc_start") or "").strip()
            if not c_boot:
                if not c_start or process_start_id(cpid) == c_start:
                    return True
            elif boot_id_matches(c_boot, cur_boot):
                if not c_start or process_start_id(cpid) == c_start:
                    return True
            continue
        raw_pid = meta.get("pid")
        if raw_pid is None or isinstance(raw_pid, (bool, float)):
            continue
        try:
            pid = int(raw_pid)
        except (TypeError, ValueError):
            continue
        if pid <= 0 or not pid_is_alive(pid):
            continue
        rec_boot = str(meta.get("boot_id") or "").strip()
        exp_start = str(meta.get("proc_start") or "").strip()
        if not rec_boot:
            # Fail closed when boot_id is empty on a live Codex process.
            if not exp_start or process_start_id(pid) == exp_start:
                return True
        elif boot_id_matches(rec_boot, cur_boot):
            if not exp_start or process_start_id(pid) == exp_start:
                return True
    return False


def _write_lean_config_if_changed(cfg: FleetConfig, src: Path, dst: Path) -> bool:
    src_cfg = _load_source_config_toml(src)
    rendered = build_lean_codex_config_toml(cfg, source_config=src_cfg)
    cfg_path = dst / "config.toml"
    if is_link_or_junction(cfg_path):
        return False
    existing = ""
    if cfg_path.is_file():
        try:
            existing = cfg_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            existing = ""
    if existing != rendered:
        atomic_write_text(cfg_path, rendered, mode=0o600 if sys.platform != "win32" else None)
        return True
    return False


def prepare_fleet_codex_home_with_status(
    cfg: FleetConfig,
    *,
    source_home: Path | None = None,
    prune_sqlite: bool = False,
) -> dict[str, Any]:
    """Create or refresh `<workspace>/.codex_fleet` under file lock and return detailed sync status."""
    src = Path(source_home) if source_home is not None else resolve_source_codex_home(cfg)
    dst = fleet_codex_home_dir(cfg)
    if is_link_or_junction(dst):
        raise OSError(f"Refusing to use symlink/junction CODEX_HOME: {dst}")
    _ensure_safe_target_dir(dst)
    lock_path = dst / _CODEX_HOME_LOCK_NAME
    if is_link_or_junction(lock_path):
        raise OSError(f"Refusing to lock symlink/junction: {lock_path}")
    with file_lock(lock_path, timeout_sec=_CODEX_HOME_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            return {
                "source_home": str(src),
                "target_home": dst,
                "auth_updated": False,
                "auth_removed": False,
                "auth_error": "lock_timeout",
                "failed_sha": "",
                "source_sha256": "",
                "config_updated": False,
                "synced_files": [],
                "removed_files": [],
                "pruned_sqlite": [],
            }
        sync_res = _sync_codex_auth_files_unlocked(src, dst)
        cfg_updated = _write_lean_config_if_changed(cfg, src, dst)
        pruned: list[str] = _prune_oversized_sqlite_files(dst) if prune_sqlite else []
    _refresh_legacy_workspace_codex_cfg(cfg)
    return {
        **sync_res,
        "target_home": dst,
        "config_updated": cfg_updated,
        "pruned_sqlite": pruned,
    }


def prepare_fleet_codex_home(
    cfg: FleetConfig,
    *,
    source_home: Path | None = None,
    prune_sqlite: bool = False,
) -> Path:
    """Create or refresh `<workspace>/.codex_fleet` with synced auth and lean `config.toml`."""
    res = prepare_fleet_codex_home_with_status(cfg, source_home=source_home, prune_sqlite=prune_sqlite)
    return Path(res["target_home"])


def _prune_old_sandbox_logs(target_home: Path, max_age_hours: float = 24.0) -> list[str]:
    """Delete aged non-symlink `sandbox.*.log` files inside `.codex_fleet/.sandbox/` (never active/JSON files)."""
    pruned: list[str] = []
    sb_dir = target_home / ".sandbox"
    if not sb_dir.is_dir() or is_link_or_junction(sb_dir):
        return pruned
    cutoff = time.time() - max(1.0, float(max_age_hours)) * 3600.0
    try:
        for fp in sorted(sb_dir.glob("sandbox.*.log")):
            if is_link_or_junction(fp):
                continue
            try:
                if not fp.is_file():
                    continue
                if fp.stat().st_mtime >= cutoff:
                    continue
                fp.unlink(missing_ok=True)
                pruned.append(fp.name)
            except OSError:
                continue
    except OSError:
        pass
    return pruned


def maintain_fleet_codex_home(
    cfg: FleetConfig,
    *,
    prune_sqlite: bool | None = None,
) -> dict[str, Any]:
    """Periodic maintenance hook keeping `.codex_fleet` auth and config synchronized."""
    dst = fleet_codex_home_dir(cfg)
    active = {str(h).strip().lower() for h in cfg.active_harnesses()}
    if not dst.is_dir() and "codex" not in active:
        return {"skipped": True, "reason": "codex_inactive"}
    if is_link_or_junction(dst):
        return {"skipped": True, "reason": "symlink_refused"}
    src = resolve_source_codex_home(cfg)
    _ensure_safe_target_dir(dst)
    lock_path = dst / _CODEX_HOME_LOCK_NAME
    if is_link_or_junction(lock_path):
        return {"skipped": True, "reason": "symlink_refused"}
    with file_lock(lock_path, timeout_sec=_CODEX_HOME_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            return {"skipped": True, "reason": "lock_timeout"}
        sync_res = _sync_codex_auth_files_unlocked(src, dst)
        cfg_updated = _write_lean_config_if_changed(cfg, src, dst)
        should_prune = (not has_live_codex_cli_process(cfg)) if prune_sqlite is None else bool(prune_sqlite)
        pruned = _prune_oversized_sqlite_files(dst) if should_prune else []
        pruned_logs = _prune_old_sandbox_logs(dst)
    return {
        "skipped": False,
        "auth_updated": sync_res["auth_updated"],
        "auth_removed": sync_res["auth_removed"],
        "auth_error": sync_res["auth_error"],
        "failed_sha": sync_res["failed_sha"],
        "config_updated": cfg_updated,
        "synced_files": sync_res["synced_files"],
        "removed_files": sync_res["removed_files"],
        "pruned_sqlite": pruned,
        "pruned_sandbox_logs": pruned_logs,
    }
