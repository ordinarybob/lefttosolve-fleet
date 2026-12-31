"""Workspace-scoped lean `CODEX_HOME` builder for Fleet Codex CLI solvers and overseers.

Isolates Fleet workers inside `<workspace>/.codex_fleet` so they do NOT inherit global
`~/.codex` bloat (multi-gigabyte SQLite history/log DBs, unused browser/computer-use REPLs,
extra global MCP servers, plugins, or per-tool-call hooks).

Global `CODEX_HOME` is read strictly read-only. Never mutates global Codex state.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from ..config import (
    FleetConfig,
    atomic_write_bytes,
    atomic_write_text,
    is_link_or_junction,
)
from .registry import (
    MCP_SERVER_NAME,
    _format_toml_key,
    _toml_format_value,
    build_mcp_server_entry,
)

if sys.version_info >= (3, 11):
    import tomllib  # type: ignore[import-not-found]
else:
    tomllib = None  # type: ignore[assignment]

FLEET_CODEX_HOME_NAME = ".codex_fleet"
_AUTH_SYNC_META_NAME = ".auth_sync_meta.json"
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


def fleet_codex_home_dir(cfg: FleetConfig) -> Path:
    """Return the workspace-scoped lean `CODEX_HOME` directory path."""
    return cfg.paths.root / FLEET_CODEX_HOME_NAME


def resolve_source_codex_home(cfg: FleetConfig) -> Path:
    """Resolve the user's global Codex config directory without recursing into workspace."""
    env_home = os.environ.get("CODEX_HOME", "").strip()
    if env_home:
        cand = Path(env_home)
        try:
            if cand.is_dir():
                ws_res = cfg.paths.root.resolve()
                cand_res = cand.resolve()
                if cand_res != ws_res and ws_res not in cand_res.parents:
                    return cand
        except OSError:
            pass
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


def _ensure_safe_target_dir(target_home: Path) -> None:
    if is_link_or_junction(target_home):
        raise OSError(f"Refusing to use symlink/junction CODEX_HOME: {target_home}")
    target_home.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(target_home):
        raise OSError(f"Refusing to use symlink/junction CODEX_HOME: {target_home}")
    if sys.platform != "win32":
        try:
            os.chmod(target_home, 0o700)
        except OSError:
            pass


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
    try:
        if is_link_or_junction(src_auth) or is_link_or_junction(dst_auth) or not src_auth.is_file():
            return False, ""
        st_auth = src_auth.stat()
        if st_auth.st_size <= 0 or st_auth.st_size > _MAX_SYNC_FILE_BYTES:
            return False, ""
        src_sha = _sha256_bytes(src_auth.read_bytes())
        meta = _read_auth_sync_meta(dst)
        changed = (not dst_auth.is_file()) or (meta.get("source_sha256") != src_sha)
        return changed, src_sha
    except OSError:
        return False, ""


def sync_codex_auth_files(
    cfg: FleetConfig,
    *,
    source_home: Path | None = None,
    target_home: Path | None = None,
) -> dict[str, Any]:
    """Copy `auth.json` (account-switch safe) and small non-DB companion files into `.codex_fleet`."""
    src = Path(source_home) if source_home is not None else resolve_source_codex_home(cfg)
    dst = Path(target_home) if target_home is not None else fleet_codex_home_dir(cfg)
    _ensure_safe_target_dir(dst)

    synced: list[str] = []
    auth_updated = False
    file_mode = 0o600 if sys.platform != "win32" else None

    # 1. Account-switch-safe auth.json sync:
    # Copy only when target auth.json is missing OR source SHA-256 changed since last sync.
    # This propagates global account switches while preserving in-place OAuth refreshes in .codex_fleet.
    src_auth = src / "auth.json"
    dst_auth = dst / "auth.json"
    if src_auth.is_file() and not is_link_or_junction(src_auth) and not is_link_or_junction(dst_auth):
        try:
            st_auth = src_auth.stat()
            if 0 < st_auth.st_size <= _MAX_SYNC_FILE_BYTES:
                src_bytes = src_auth.read_bytes()
                src_sha = _sha256_bytes(src_bytes)
                meta = _read_auth_sync_meta(dst)
                if not dst_auth.is_file() or meta.get("source_sha256") != src_sha:
                    atomic_write_bytes(dst_auth, src_bytes, mode=file_mode)
                    atomic_write_text(
                        dst / _AUTH_SYNC_META_NAME,
                        json.dumps({"source_sha256": src_sha}, indent=2) + "\n",
                        mode=file_mode,
                    )
                    synced.append("auth.json")
                    auth_updated = True
        except OSError:
            pass

    # 2. Small companion caches/ids (strictly <= 4 MiB, never SQLite/history/plugins/skills)
    candidates: dict[str, Path] = {}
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

    return {
        "source_home": str(src),
        "target_home": str(dst),
        "auth_updated": auth_updated,
        "synced_files": synced,
    }


def _load_source_config_toml(source_home: Path) -> dict[str, Any]:
    cfg_path = source_home / "config.toml"
    if not cfg_path.is_file() or is_link_or_junction(cfg_path) or tomllib is None:
        return {}
    try:
        raw = cfg_path.read_bytes()
        if len(raw) > _MAX_SYNC_FILE_BYTES:
            return {}
        parsed = tomllib.loads(raw.decode("utf-8-sig", errors="replace"))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _is_safe_feature_key(key: str) -> bool:
    low = str(key).strip().lower()
    return bool(low) and not any(bad in low for bad in _DISALLOWED_FEATURE_SUBSTRS)


def _trusted_project_paths(cfg: FleetConfig) -> list[str]:
    paths: list[str] = [str(cfg.paths.root)]
    seen: set[str] = {os.path.normcase(os.path.normpath(str(cfg.paths.root)))}
    for pool in cfg.pools:
        if not isinstance(pool, dict):
            continue
        for raw_w in pool.get("worker_names") or []:
            w = str(raw_w or "").strip().lower()
            if not w:
                continue
            try:
                wp = str(cfg.paths.worker_base(w))
            except Exception:
                continue
            norm = os.path.normcase(os.path.normpath(wp))
            if norm not in seen:
                seen.add(norm)
                paths.append(wp)
    return paths


def build_lean_codex_config_toml(
    cfg: FleetConfig,
    *,
    source_config: dict[str, Any] | None = None,
) -> str:
    """Build a minimal, hook-free, plugin-free `config.toml` containing only `lefttosolve-fleet` MCP."""
    src = source_config if isinstance(source_config, dict) else {}
    doc: dict[str, Any] = {}

    for key in _SAFE_TOP_LEVEL_KEYS:
        val = src.get(key)
        if isinstance(val, (bool, int, float, str)):
            doc[key] = val

    # Preserve custom/proxy model providers without copying unrelated global settings.
    providers = src.get("model_providers")
    if isinstance(providers, dict) and providers:
        doc["model_providers"] = providers

    sb_raw = src.get("sandbox_workspace_write")
    sb: dict[str, Any] = {}
    if isinstance(sb_raw, dict):
        for sk, sv in sb_raw.items():
            if isinstance(sv, (bool, int, float, str, list)):
                sb[str(sk)] = sv
    if "network_access" not in sb:
        sb["network_access"] = True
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

    mcp_entry = dict(build_mcp_server_entry(cfg))
    mcp_entry["startup_timeout_sec"] = 30
    mcp_entry["tool_timeout_sec"] = 300
    mcp_env = dict(mcp_entry.get("env") or {})
    mcp_env.setdefault("GIT_CONFIG_PARAMETERS", "'safe.directory=*'")
    mcp_entry["env"] = mcp_env
    doc["mcp_servers"] = {MCP_SERVER_NAME: mcp_entry}

    doc["projects"] = {p: {"trust_level": "trusted"} for p in _trusted_project_paths(cfg)}
    return _render_toml_document(doc)


def _refresh_legacy_workspace_codex_cfg(cfg: FleetConfig) -> bool:
    """If `<workspace>/.codex/config.toml` still invokes a `.cmd`/`.bat` shim, upgrade it to direct Python."""
    ws_cfg = cfg.paths.root / ".codex" / "config.toml"
    if not ws_cfg.is_file() or is_link_or_junction(ws_cfg) or tomllib is None:
        return False
    try:
        parsed = tomllib.loads(ws_cfg.read_text(encoding="utf-8-sig", errors="replace"))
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


def _prune_oversized_sqlite_files(target_home: Path, max_bytes: int = _PRUNE_SQLITE_BYTES) -> list[str]:
    pruned: list[str] = []
    if not target_home.is_dir() or is_link_or_junction(target_home):
        return pruned
    try:
        for p in sorted(target_home.iterdir()):
            if not p.is_file() or is_link_or_junction(p):
                continue
            if ".sqlite" not in p.name.lower():
                continue
            try:
                if p.stat().st_size > max_bytes:
                    p.unlink(missing_ok=True)
                    pruned.append(p.name)
            except OSError:
                continue
    except OSError:
        pass
    return pruned


def prepare_fleet_codex_home(
    cfg: FleetConfig,
    *,
    source_home: Path | None = None,
    prune_sqlite: bool = False,
) -> Path:
    """Create or refresh `<workspace>/.codex_fleet` with synced auth and lean `config.toml`."""
    src = Path(source_home) if source_home is not None else resolve_source_codex_home(cfg)
    dst = fleet_codex_home_dir(cfg)
    sync_codex_auth_files(cfg, source_home=src, target_home=dst)

    src_cfg = _load_source_config_toml(src)
    rendered = build_lean_codex_config_toml(cfg, source_config=src_cfg)
    cfg_path = dst / "config.toml"
    if not is_link_or_junction(cfg_path):
        existing = ""
        if cfg_path.is_file():
            try:
                existing = cfg_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                existing = ""
        if existing != rendered:
            atomic_write_text(cfg_path, rendered, mode=0o600 if sys.platform != "win32" else None)

    _refresh_legacy_workspace_codex_cfg(cfg)
    if prune_sqlite:
        _prune_oversized_sqlite_files(dst)
    return dst


def maintain_fleet_codex_home(cfg: FleetConfig) -> dict[str, Any]:
    """Periodic maintenance hook keeping `.codex_fleet` auth and config synchronized."""
    dst = fleet_codex_home_dir(cfg)
    active = {str(h).strip().lower() for h in cfg.active_harnesses()}
    if not dst.is_dir() and "codex" not in active:
        return {"skipped": True, "reason": "codex_inactive"}
    if is_link_or_junction(dst):
        return {"skipped": True, "reason": "symlink_refused"}
    src = resolve_source_codex_home(cfg)
    sync_res = sync_codex_auth_files(cfg, source_home=src, target_home=dst)
    src_cfg = _load_source_config_toml(src)
    rendered = build_lean_codex_config_toml(cfg, source_config=src_cfg)
    cfg_path = dst / "config.toml"
    cfg_updated = False
    if not is_link_or_junction(cfg_path):
        existing = ""
        if cfg_path.is_file():
            try:
                existing = cfg_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                existing = ""
        if existing != rendered:
            atomic_write_text(cfg_path, rendered, mode=0o600 if sys.platform != "win32" else None)
            cfg_updated = True
    return {
        "skipped": False,
        "auth_updated": sync_res["auth_updated"],
        "config_updated": cfg_updated,
        "synced_files": sync_res["synced_files"],
    }
