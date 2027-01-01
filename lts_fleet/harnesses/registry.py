"""Tier-1 agent harness detection and atomic MCP registration for lts-fleet.

Fleet CLI, MCP, and harness registration remain strictly provider-isolated:
this module only inspects standard CLI binaries and standard MCP registration
files, and never automates another harness's UI or mutates external session
state. One documented local-only GUI exception (`lts_fleet.transcript_feed`)
reads external harness session files read-only for the local Overview rails
using exact workspace-path matching and secret redaction.
"""
from __future__ import annotations

import copy
import datetime as _dt
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

from ..config import (
    FleetConfig,
    VALID_HARNESSES,
    atomic_write_bytes,
    atomic_write_text,
    detect_portable_bin_dir,
    file_lock,
    is_link_or_junction,
    redact_text_secrets,
    resolve_console_python,
    which_no_cwd,
)

_ORIG_DETECT_PORTABLE_BIN_DIR = detect_portable_bin_dir
_ORIG_SHUTIL_WHICH = shutil.which
_SEMVER_DIR_RE = re.compile(r"^v?(\d+(?:\.\d+)*)$")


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
from ..resources import hidden_subprocess_kwargs

TIER1_HARNESSES: tuple[str, ...] = (
    "antigravity",
    "claude-code",
    "codex",
    "gemini-cli",
    "grok-build",
)
MCP_SERVER_NAME = "lefttosolve-fleet"

CLAUDE_WORKSPACE_ALLOWED_TOOLS: tuple[str, ...] = (
    "mcp__lefttosolve-fleet__*",
    "Bash",
    "PowerShell",
    "Read",
    "Edit",
    "Write",
    "Glob",
    "Grep",
)

CLAUDE_WORKSPACE_DENY_RULES: tuple[str, ...] = (
    "Read(~/.ssh/**)",
    "Edit(~/.ssh/**)",
    "Read(~/.codex/**)",
    "Edit(~/.codex/**)",
    "Read(**/.codex_fleet/**)",
    "Edit(**/.codex_fleet/**)",
    "Read(**/.env)",
    "Edit(**/.env)",
    "Read(**/.env.*)",
    "Edit(**/.env.*)",
    "Read(**/submit.env)",
    "Edit(**/submit.env)",
    "Read(**/fleet.config.json)",
    "Edit(**/fleet.config.json)",
    "Read(**/fleet.config.*.json)",
    "Edit(**/fleet.config.*.json)",
    "Read(**/*.pem)",
    "Edit(**/*.pem)",
    "Read(**/*.key)",
    "Edit(**/*.key)",
    "Read(**/*.ppk)",
    "Read(**/*_ed25519)",
    "Read(**/*_rsa)",
    "Read(**/*_ecdsa)",
    "Edit(**/PAUSED.flag)",
    "Edit(**/BLOCKED_EXTERNAL.flag)",
    "Edit(**/PROJECT_PAUSED.flag)",
    "Edit(**/claims/armada_bus.jsonl)",
    "Edit(**/claims/strategy.json)",
    "Read(**/claims/daemons/mcp_endpoint.json)",
    "Edit(**/claims/daemons/mcp_endpoint.json)",
    "Read(**/claims/.mcp_fleet_*.json)",
    "Edit(**/claims/.mcp_fleet_*.json)",
    "Read(~/.claude/projects/**)",
    "Edit(~/.claude/projects/**)",
)

_VALID_SCOPES: tuple[str, ...] = ("workspace", "user")
_VALID_MCP_ROLES: tuple[str, ...] = ("", "all", "solver", "overseer")


def _normalize_mcp_role(role: str = "") -> str:
    """Validate optional MCP server role (`""`, `"all"`, `"solver"`, `"overseer"`)."""
    if role is None:
        return ""
    if not isinstance(role, str):
        raise ValueError(
            f"Invalid MCP role {role!r}; expected one of '', 'all', 'solver', 'overseer'."
        )
    r = role.strip().lower()
    if r not in _VALID_MCP_ROLES:
        raise ValueError(
            f"Invalid MCP role {role!r}; expected one of '', 'all', 'solver', 'overseer'."
        )
    return r

_HARNESS_SPECS: dict[str, dict[str, Any]] = {
    "antigravity": {
        "display_name": "Antigravity (agy)",
        "mode": "cli+ide",
        "binaries": ("agy", "antigravity"),
        "format": "json",
        "workspace_rel": Path(".agents") / "mcp_config.json",
        "user_rel": Path(".gemini") / "config" / "mcp_config.json",
        "user_writable": False,
    },
    "claude-code": {
        "display_name": "Claude Code",
        "mode": "cli",
        "binaries": ("claude",),
        "format": "json",
        "workspace_rel": Path(".mcp.json"),
        "user_rel": Path(".claude.json"),
        "user_writable": True,
    },
    "codex": {
        "display_name": "Codex",
        "mode": "cli+app",
        "binaries": ("codex",),
        "format": "toml",
        "workspace_rel": Path(".codex") / "config.toml",
        "user_rel": Path(".codex") / "config.toml",
        "user_writable": True,
    },
    "gemini-cli": {
        "display_name": "Gemini CLI",
        "mode": "cli",
        "binaries": ("gemini",),
        "format": "json",
        "workspace_rel": Path(".gemini") / "settings.json",
        "user_rel": Path(".gemini") / "settings.json",
        "user_writable": True,
    },
    "grok-build": {
        "display_name": "Grok Build",
        "mode": "cli+ide",
        "binaries": ("grok-build", "grok"),
        "format": "json",
        "workspace_rel": Path(".grok") / "mcp.json",
        "user_rel": Path(".grok") / "mcp.json",
        "user_writable": True,
    },
}


_CODEX_APPX_CACHE: dict[str, tuple[float, str | None]] = {}
_CODEX_APPX_CACHE_LOCK = threading.Lock()
_CODEX_APPX_CACHE_TTL_SEC = 3600.0
_CODEX_APPX_NEGATIVE_TTL_SEC = 600.0
_CLAUDE_DESKTOP_CACHE: dict[str, tuple[float, str | None]] = {}
_CLAUDE_DESKTOP_CACHE_LOCK = threading.Lock()
_CLAUDE_VER_CACHE: dict[tuple[str, int, int], tuple[int, ...]] = {}
_CLAUDE_VER_RE = re.compile(r"(\d+(?:\.\d+)+)")
_MSIX_VERSION_RE = re.compile(r"^[^_]+_(\d+(?:\.\d+)*)")


def _parse_ver_tuple(text: str) -> tuple[int, ...]:
    m = _SEMVER_DIR_RE.match((text or "").strip())
    if not m:
        return ()
    try:
        return tuple(int(part) for part in m.group(1).split("."))
    except ValueError:
        return ()


def _resolve_claude_desktop_binary(*, refresh: bool = False) -> str | None:
    """Locate the highest-version bundled Claude Code CLI inside Claude Desktop app data (Windows only)."""
    if sys.platform != "win32":
        return None
    local_app = os.environ.get("LOCALAPPDATA")
    if not local_app:
        return None
    claude_data = Path(local_app) / "Claude-Data"
    cache_key = str(claude_data)

    with _CLAUDE_DESKTOP_CACHE_LOCK:
        now = time.monotonic()
        if not refresh:
            cached = _CLAUDE_DESKTOP_CACHE.get(cache_key)
            if cached is not None:
                ttl = _CODEX_APPX_CACHE_TTL_SEC if cached[1] is not None else _CODEX_APPX_NEGATIVE_TTL_SEC
                if (now - cached[0]) < ttl:
                    if cached[1] is None or Path(cached[1]).is_file():
                        return cached[1]

        best: tuple[tuple[int, ...], float, str] | None = None
        try:
            if claude_data.is_dir():
                cands = list(claude_data.glob("*/claude-code/*/*/claude.exe"))
                cands.extend(claude_data.glob("*/claude-code/*/claude.exe"))
                for cand in cands:
                    try:
                        st = cand.stat()
                        if not stat.S_ISREG(st.st_mode):
                            continue
                    except OSError:
                        continue
                    low_parts = [p.lower() for p in cand.parts]
                    ver_t: tuple[int, ...] = ()
                    if "claude-code" in low_parts:
                        idx = low_parts.index("claude-code")
                        if idx + 1 < len(cand.parts):
                            ver_t = _parse_ver_tuple(cand.parts[idx + 1])
                    item = (ver_t, float(st.st_mtime), str(cand))
                    if best is None or item[:2] > best[:2]:
                        best = item
        except OSError:
            best = None

        result = best[2] if best is not None else None
        _CLAUDE_DESKTOP_CACHE[cache_key] = (time.monotonic(), result)
        return result


def _claude_binary_version_tuple(bin_path: str) -> tuple[int, ...]:
    """Return numeric version tuple for a Claude CLI binary (path fast-path, cached `--version` fallback)."""
    p = Path(bin_path)
    low_parts = [part.lower() for part in p.parts]
    if "claude-code" in low_parts:
        idx = low_parts.index("claude-code")
        if idx + 1 < len(p.parts):
            vt = _parse_ver_tuple(p.parts[idx + 1])
            if vt:
                return vt
    try:
        st = p.stat()
        key = (os.path.normcase(os.path.abspath(bin_path)), int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return ()
    with _CLAUDE_DESKTOP_CACHE_LOCK:
        cached = _CLAUDE_VER_CACHE.get(key)
        if cached is not None:
            return cached
    ver_t: tuple[int, ...] = ()
    try:
        proc = subprocess.run(
            [bin_path, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3.0,
            stdin=subprocess.DEVNULL,
            **hidden_subprocess_kwargs(),
        )
        if proc.returncode == 0:
            m = _CLAUDE_VER_RE.search(proc.stdout or "")
            if m:
                ver_t = tuple(int(part) for part in m.group(1).split("."))
    except (OSError, subprocess.SubprocessError, ValueError):
        ver_t = ()
    with _CLAUDE_DESKTOP_CACHE_LOCK:
        _CLAUDE_VER_CACHE[key] = ver_t
    return ver_t


def _pick_newer_claude_binary(found_bin: str | None) -> str | None:
    """Prefer a newer Claude Desktop bundled CLI over an older standalone `PATH` binary on Windows."""
    if sys.platform != "win32" or shutil.which is not _ORIG_SHUTIL_WHICH:
        return found_bin
    desktop_bin = _resolve_claude_desktop_binary()
    if not desktop_bin:
        return found_bin
    if not found_bin:
        return desktop_bin
    if os.path.normcase(os.path.abspath(desktop_bin)) == os.path.normcase(os.path.abspath(found_bin)):
        return found_bin
    if _claude_binary_version_tuple(desktop_bin) > _claude_binary_version_tuple(found_bin):
        return desktop_bin
    return found_bin


def _msix_version_key(name: str) -> tuple[tuple[int, ...], str]:
    """Parse numeric MSIX package version tuple so e.g. 2.10 sorts above 2.9."""
    m = _MSIX_VERSION_RE.match(name)
    if m:
        try:
            return (tuple(int(part) for part in m.group(1).split(".")), name)
        except ValueError:
            pass
    return ((), name)


def _resolve_windowsapps_codex_binary(*, refresh: bool = False) -> str | None:
    """Locate the bundled Codex CLI binary inside WindowsApps MSIX installs (Windows only)."""
    if sys.platform != "win32":
        return None
    prog_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    win_apps = prog_files / "WindowsApps"
    cache_key = str(win_apps)

    with _CODEX_APPX_CACHE_LOCK:
        now = time.monotonic()
        if not refresh:
            cached = _CODEX_APPX_CACHE.get(cache_key)
            if cached is not None:
                ttl = _CODEX_APPX_CACHE_TTL_SEC if cached[1] is not None else _CODEX_APPX_NEGATIVE_TTL_SEC
                if (now - cached[0]) < ttl:
                    if cached[1] is None or Path(cached[1]).is_file():
                        return cached[1]

        result: str | None = None
        try:
            if win_apps.is_dir():
                pkg_dirs = sorted(
                    (p for p in win_apps.glob("OpenAI.Codex_*") if p.is_dir()),
                    key=lambda p: _msix_version_key(p.name),
                    reverse=True,
                )
                for pkg in pkg_dirs:
                    cand = pkg / "app" / "resources" / "codex.exe"
                    try:
                        if cand.is_file():
                            result = str(cand)
                            break
                    except OSError:
                        continue
        except OSError:
            pass

        # WindowsApps blocks unprivileged directory enumeration (glob returns []), so fall back to Get-AppxPackage.
        if result is None:
            ps_bin = _safe_which("powershell") or "powershell"
            try:
                proc = subprocess.run(
                    [
                        ps_bin,
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
                        "(Get-AppxPackage -Name 'OpenAI.Codex' | Sort-Object { try { [version]$_.Version } catch { [version]'0.0' } } -Descending | Select-Object -First 1).InstallLocation",
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5.0,
                    stdin=subprocess.DEVNULL,
                    **hidden_subprocess_kwargs(),
                )
                if proc.returncode == 0:
                    loc = (proc.stdout or "").strip()
                    if loc:
                        cand = Path(loc) / "app" / "resources" / "codex.exe"
                        if cand.is_file():
                            result = str(cand)
            except (OSError, subprocess.SubprocessError):
                pass

        _CODEX_APPX_CACHE[cache_key] = (time.monotonic(), result)
        return result


def _nvm_node_bin_dirs(home: Path) -> list[Path]:
    """Return nvm Node `bin/` directories sorted highest version first (numeric tuple sort)."""
    versions_dir = home / ".nvm" / "versions" / "node"
    try:
        if not versions_dir.is_dir():
            return []
        entries = list(versions_dir.iterdir())
    except OSError:
        return []

    def _ver_key(p: Path) -> tuple[int, tuple[int, ...], str]:
        m = _SEMVER_DIR_RE.match(p.name.strip())
        if m:
            try:
                return (1, tuple(int(part) for part in m.group(1).split(".")), p.name)
            except ValueError:
                pass
        return (0, (), p.name)

    out: list[Path] = []
    for entry in sorted(entries, key=_ver_key, reverse=True):
        try:
            bin_dir = entry / "bin"
            if entry.is_dir() and bin_dir.is_dir():
                out.append(bin_dir)
        except OSError:
            continue
    return out


def _resolve_first_binary(candidates: tuple[str, ...]) -> str | None:
    is_claude = "claude" in candidates
    for name in candidates:
        found = _safe_which(name)
        if found:
            return _pick_newer_claude_binary(found) if is_claude else found
    # Check common per-user CLI directories that may not be on inherited PATH yet
    extra_dirs: list[Path] = []
    home = Path.home()
    extra_dirs.append(home / ".local" / "bin")
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA")
        roaming_app = os.environ.get("APPDATA")
        if local_app:
            extra_dirs.append(Path(local_app) / "agy" / "bin")
            extra_dirs.append(Path(local_app) / "Volta" / "bin")
        if roaming_app:
            extra_dirs.append(Path(roaming_app) / "npm")
        extra_dirs.append(home / ".bun" / "bin")
        exts = (".exe", ".cmd", ".bat")
    else:
        extra_dirs.extend(
            [
                home / ".npm-global" / "bin",
                home / ".volta" / "bin",
                home / ".bun" / "bin",
                Path("/usr/local/bin"),
                Path("/opt/homebrew/bin"),
                Path("/home/linuxbrew/.linuxbrew/bin"),
                *_nvm_node_bin_dirs(home),
            ]
        )
        exts = ("",)

    for d in extra_dirs:
        try:
            if not d.is_dir():
                continue
        except OSError:
            continue
        for name in candidates:
            for ext in exts:
                cand = d / f"{name}{ext}"
                try:
                    if cand.is_file() and (sys.platform == "win32" or os.access(cand, os.X_OK)):
                        return _pick_newer_claude_binary(str(cand)) if is_claude else str(cand)
                except OSError:
                    continue
    if sys.platform == "win32" and is_claude:
        return _pick_newer_claude_binary(None)
    if sys.platform == "win32" and "codex" in candidates:
        return _resolve_windowsapps_codex_binary()
    return None


def _detect_desktop_or_config_install(hid: str, user_path: Path) -> tuple[bool, str]:
    """Detect desktop-app or config-backed harness installs (e.g. Windows Codex AppX, Antigravity IDE)."""
    home = Path.home()
    if hid == "antigravity":
        if (home / ".gemini" / "antigravity").is_dir():
            return True, "Antigravity config (~/.gemini/antigravity)"
        if (home / ".gemini" / "antigravity-cli").is_dir():
            return True, "Antigravity CLI config (~/.gemini/antigravity-cli)"
        if (home / ".gemini" / "config" / "mcp_config.json").is_file():
            return True, "Antigravity config (~/.gemini/config/mcp_config.json)"
        return False, ""
    if hid == "codex":
        if sys.platform == "win32":
            local_app = os.environ.get("LOCALAPPDATA")
            if local_app:
                win_apps = Path(local_app) / "Microsoft" / "WindowsApps"
                try:
                    if win_apps.is_dir():
                        if (win_apps / "codex-core-command-runner.exe").exists() or any(
                            win_apps.glob("OpenAI.Codex_*")
                        ):
                            return True, "Codex Desktop App (WindowsApps)"
                except OSError:
                    pass
        if user_path.is_file():
            return True, "Codex config (~/.codex/config.toml)"
        return False, ""
    if hid == "claude-code":
        if user_path.is_file():
            return True, "Claude Code config (~/.claude.json)"
        return False, ""
    if hid == "gemini-cli":
        # Check settings.json explicitly (not ~/.gemini dir alone, which Antigravity also uses)
        if user_path.is_file():
            return True, "Gemini CLI config (~/.gemini/settings.json)"
        return False, ""
    if hid == "grok-build":
        if user_path.is_file():
            return True, "Grok Build config (~/.grok/mcp.json)"
        return False, ""
    return False, ""


def _detect_portable_bundle_bin() -> str:
    """Return portable bundle `bin/` dir without dereferencing venv symlinks via `Path.resolve()`."""
    if detect_portable_bin_dir is _ORIG_DETECT_PORTABLE_BIN_DIR and sys.executable:
        parent = Path(os.path.abspath(sys.executable)).parent
        if not (
            parent.name.lower() == "runtime"
            or (parent.name == "bin" and parent.parent.name == "runtime")
        ):
            return ""
    return detect_portable_bin_dir()


def _resolve_lts_fleet_command(cfg: FleetConfig, role: str = "") -> tuple[str, list[str]]:
    """Resolve portable `(command, args)` for invoking `lts-fleet --config <cfg> mcp`."""
    norm_role = _normalize_mcp_role(role)
    role_args = ["--role", norm_role] if norm_role in ("solver", "overseer") else []
    cfg_arg = str(cfg.config_path)

    # In portable bundles, always invoke the embedded runtime directly with -I instead of
    # selecting a .cmd/.bat shim or falling through to an unrelated global lts-fleet on PATH.
    if _detect_portable_bundle_bin():
        py_exec = os.path.abspath(str(resolve_console_python())) if sys.executable else "python"
        return py_exec, ["-I", "-X", "utf8", "-m", "lts_fleet", "--config", cfg_arg, "mcp", *role_args]

    # Prefer a console script co-located with the active Python interpreter without dereferencing venv symlinks.
    if sys.executable:
        bin_dir = Path(os.path.abspath(sys.executable)).parent
        script_names = ("lts-fleet.exe", "lts-fleet") if sys.platform == "win32" else ("lts-fleet",)
        for sname in script_names:
            cand = bin_dir / sname
            try:
                if cand.is_file() and (sys.platform == "win32" or os.access(cand, os.X_OK)):
                    return str(cand), ["--config", cfg_arg, "mcp", *role_args]
            except OSError:
                continue

    found = _safe_which("lts-fleet")
    rejected_win_shim = False
    if found:
        if sys.platform == "win32" and Path(found).suffix.lower() in (".cmd", ".bat"):
            rejected_win_shim = True
        else:
            return found, ["--config", cfg_arg, "mcp", *role_args]

    py_exec = os.path.abspath(str(resolve_console_python())) if sys.executable else "python"
    if rejected_win_shim or getattr(sys.flags, "isolated", 0):
        iso_flags = ["-I"]
    else:
        iso_flags = ["-s", "-P"] if sys.version_info >= (3, 11) else ["-s"]
    return py_exec, [*iso_flags, "-X", "utf8", "-m", "lts_fleet", "--config", cfg_arg, "mcp", *role_args]


def _source_checkout_pkg_root() -> str:
    """Return parent directory of `lts_fleet` if running from an uninstalled source checkout."""
    pkg_root = Path(__file__).resolve().parent.parent.parent
    low_parts = {part.lower() for part in pkg_root.parts}
    if "site-packages" in low_parts or "dist-packages" in low_parts:
        return ""
    if (pkg_root / "lts_fleet" / "__init__.py").is_file():
        return str(pkg_root)
    return ""


def build_mcp_server_entry(cfg: FleetConfig, role: str = "") -> dict[str, Any]:
    """Build the portable MCP server descriptor for `lefttosolve-fleet`."""
    command, args = _resolve_lts_fleet_command(cfg, role=role)
    env: dict[str, str] = {
        "LTS_FLEET_CONFIG": str(cfg.config_path),
        "PYTHONUTF8": "1",
    }
    if "-m" in args and "lts_fleet" in args:
        env["PYTHONNOUSERSITE"] = "1"
        env["PYTHONHOME"] = ""
        if "-I" in args:
            env["PYTHONPATH"] = ""
        else:
            checkout_root = _source_checkout_pkg_root()
            env["PYTHONPATH"] = checkout_root
    return {
        "command": command,
        "args": args,
        "env": env,
    }


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid non-standard JSON constant: {token!r}")


def _json_has_mcp_server(path: Path, server_name: str = MCP_SERVER_NAME) -> bool:
    if not path.is_file() or is_link_or_junction(path):
        return False
    try:
        raw = path.read_text(encoding="utf-8-sig", errors="replace").strip()
        if not raw:
            return False
        data = json.loads(raw, parse_constant=_reject_json_constant)
        if not isinstance(data, dict):
            return False
        servers = data.get("mcpServers")
        return isinstance(servers, dict) and server_name in servers
    except Exception:
        return False


# ---------- Lossless TOML section parser & merger (Python 3.10+ stdlib only) ----------


def _toml_quote(value: str) -> str:
    """Encode a Python string as a valid TOML 1.0 basic string literal."""
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\r":
            out.append("\\r")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _format_toml_key(key: str) -> str:
    if key and all(c.isascii() and (c.isalnum() or c in ("_", "-")) for c in key):
        return key
    return _toml_quote(key)


def _toml_format_value(value: Any) -> str:
    """Serialize a Python TOML value to valid TOML 1.0 syntax."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "nan"
        if math.isinf(value):
            return "inf" if value > 0 else "-inf"
        return repr(value)
    if isinstance(value, str):
        return _toml_quote(value)
    if isinstance(value, (_dt.datetime, _dt.date, _dt.time)):
        return value.isoformat()
    if isinstance(value, list):
        return "[" + ", ".join(_toml_format_value(item) for item in value) + "]"
    if isinstance(value, dict):
        if not value:
            return "{}"
        pairs = ", ".join(
            f"{_format_toml_key(str(k))} = {_toml_format_value(v)}"
            for k, v in value.items()
        )
        return f"{{ {pairs} }}"
    return _toml_quote(str(value))


def _render_expanded_mcp_servers_blocks(
    servers: dict[str, Any],
    *,
    exclude_server: str,
) -> list[list[str]]:
    """Expand a root `mcp_servers` mapping into standard `[mcp_servers.<name>]` table blocks."""
    scalar_lines: list[str] = []
    section_blocks: list[list[str]] = []
    for raw_k, raw_v in servers.items():
        k = str(raw_k)
        if k == exclude_server:
            continue
        if isinstance(raw_v, dict):
            blk = [f"[mcp_servers.{_format_toml_key(k)}]"]
            for sub_k, sub_v in raw_v.items():
                blk.append(f"{_format_toml_key(str(sub_k))} = {_toml_format_value(sub_v)}")
            section_blocks.append(blk)
        else:
            scalar_lines.append(f"{_format_toml_key(k)} = {_toml_format_value(raw_v)}")

    blocks: list[list[str]] = []
    if scalar_lines:
        blocks.append(["[mcp_servers]", *scalar_lines])
    blocks.extend(section_blocks)
    return blocks


def _split_toml_inline_table_items(body: str) -> list[tuple[list[str], str]] | None:
    """Split a TOML inline-table `{ ... }` into top-level `(key_path, raw_rhs)` entries (Python 3.10 fallback)."""
    s = body.strip()
    if not s.startswith("{"):
        return None
    # Strip trailing comment outside braces if present and locate matching closing `}`.
    n = len(s)
    depth = 0
    in_quote: str | None = None
    escaped = False
    end_brace = -1
    for idx, ch in enumerate(s):
        if in_quote is not None:
            if in_quote == '"' and escaped:
                escaped = False
            elif in_quote == '"' and ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
            continue
        if ch in ("{", "["):
            depth += 1
        elif ch in ("}", "]"):
            depth -= 1
            if depth == 0 and ch == "}":
                end_brace = idx
                break
    if end_brace < 0:
        return None
    inner = s[1:end_brace].strip()
    if not inner:
        return []

    parts: list[str] = []
    start = 0
    depth = 0
    in_quote = None
    escaped = False
    for idx, ch in enumerate(inner):
        if in_quote is not None:
            if in_quote == '"' and escaped:
                escaped = False
            elif in_quote == '"' and ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
            continue
        if ch in ("{", "["):
            depth += 1
        elif ch in ("}", "]"):
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(inner[start:idx].strip())
            start = idx + 1
    tail = inner[start:].strip()
    if tail:
        parts.append(tail)

    entries: list[tuple[list[str], str]] = []
    for item in parts:
        parsed = _parse_toml_assignment_key(item)
        if parsed is None:
            return None
        segs, rhs = parsed
        entries.append((segs, rhs.strip()))
    return entries


def _render_codex_toml_section(entry: dict[str, Any], server_name: str = MCP_SERVER_NAME) -> str:
    """Render a clean `[mcp_servers."lefttosolve-fleet"]` TOML section."""
    cmd_lit = _toml_quote(str(entry.get("command") or ""))
    args_list = [str(a) for a in (entry.get("args") or [])]
    args_lit = "[" + ", ".join(_toml_quote(a) for a in args_list) + "]"
    env_raw = entry.get("env") if isinstance(entry.get("env"), dict) else {}
    env_pairs = ", ".join(
        f"{_format_toml_key(str(k))} = {_toml_quote(str(v))}"
        for k, v in env_raw.items()
    )
    return (
        f"[mcp_servers.{_toml_quote(server_name)}]\n"
        f"command = {cmd_lit}\n"
        f"args = {args_lit}\n"
        f"env = {{ {env_pairs} }}\n"
    )


def _parse_toml_quoted_segment(text: str, pos: int) -> tuple[str, int] | None:
    """Parse a TOML basic (`\"...\"`) or literal (`'...'`) key segment starting at `pos`."""
    n = len(text)
    if pos >= n or text[pos] not in ('"', "'"):
        return None
    quote = text[pos]
    pos += 1
    chars: list[str] = []
    if quote == "'":
        while pos < n:
            ch = text[pos]
            if ch == "'":
                return "".join(chars), pos + 1
            chars.append(ch)
            pos += 1
        return None
    while pos < n:
        ch = text[pos]
        if ch == "\\":
            if pos + 1 >= n:
                return None
            nxt = text[pos + 1]
            esc_map = {
                "b": "\b",
                "t": "\t",
                "n": "\n",
                "f": "\f",
                "r": "\r",
                '"': '"',
                "\\": "\\",
            }
            if nxt in esc_map:
                chars.append(esc_map[nxt])
                pos += 2
            elif nxt == "u" and pos + 6 <= n:
                try:
                    chars.append(chr(int(text[pos + 2 : pos + 6], 16)))
                except ValueError:
                    return None
                pos += 6
            elif nxt == "U" and pos + 10 <= n:
                try:
                    chars.append(chr(int(text[pos + 2 : pos + 10], 16)))
                except ValueError:
                    return None
                pos += 10
            else:
                return None
        elif ch == '"':
            return "".join(chars), pos + 1
        else:
            chars.append(ch)
            pos += 1
    return None


def _parse_toml_key_path(inner: str) -> list[str] | None:
    """Parse a dotted TOML key path (e.g. `mcp_servers.\"lefttosolve-fleet\".env`)."""
    segments: list[str] = []
    pos = 0
    n = len(inner)
    while True:
        while pos < n and inner[pos] in (" ", "\t"):
            pos += 1
        if pos >= n:
            return None
        if inner[pos] in ('"', "'"):
            parsed = _parse_toml_quoted_segment(inner, pos)
            if parsed is None:
                return None
            seg, pos = parsed
            segments.append(seg)
        else:
            start = pos
            while pos < n and (inner[pos].isalnum() or inner[pos] in ("_", "-")):
                pos += 1
            if pos == start:
                return None
            segments.append(inner[start:pos])
        while pos < n and inner[pos] in (" ", "\t"):
            pos += 1
        if pos == n:
            return segments
        if inner[pos] != ".":
            return None
        pos += 1


def _parse_toml_table_header(line: str) -> tuple[bool, list[str]] | None:
    """Parse a TOML `[table]` or `[[array]]` header line; returns `(is_array, segments)` or None."""
    s = line.strip()
    if not s.startswith("["):
        return None
    is_array = s.startswith("[[")
    pos = 2 if is_array else 1
    n = len(s)
    in_quote: str | None = None
    escaped = False
    end_idx = -1
    while pos < n:
        ch = s[pos]
        if in_quote:
            if in_quote == '"' and escaped:
                escaped = False
            elif in_quote == '"' and ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            pos += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            pos += 1
            continue
        if ch == "]":
            if is_array:
                if pos + 1 < n and s[pos + 1] == "]":
                    end_idx = pos
                    break
                return None
            end_idx = pos
            break
        pos += 1
    if end_idx < 0:
        return None
    after_pos = end_idx + (2 if is_array else 1)
    rest = s[after_pos:].lstrip(" \t")
    if rest and not rest.startswith("#"):
        return None
    inner = s[2 if is_array else 1 : end_idx]
    segments = _parse_toml_key_path(inner)
    if not segments:
        return None
    return is_array, segments


def _parse_toml_assignment_key(line: str) -> tuple[list[str], str] | None:
    """Parse `key = rhs` at top of a TOML statement line; returns `(key_segments, rhs)` or None."""
    s = line.lstrip(" \t")
    if not s or s.startswith("#") or s.startswith("["):
        return None
    n = len(s)
    pos = 0
    in_quote: str | None = None
    escaped = False
    eq_idx = -1
    while pos < n:
        ch = s[pos]
        if in_quote:
            if in_quote == '"' and escaped:
                escaped = False
            elif in_quote == '"' and ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            pos += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            pos += 1
            continue
        if ch == "#":
            return None
        if ch == "=":
            eq_idx = pos
            break
        pos += 1
    if eq_idx <= 0:
        return None
    lhs = s[:eq_idx].strip()
    segments = _parse_toml_key_path(lhs)
    if not segments:
        return None
    return segments, s[eq_idx + 1 :]


def _scan_toml_value_state(text: str, ml_quote: str | None, depth: int) -> tuple[str | None, int]:
    """Advance TOML multiline-string and bracket/brace nesting state across one line."""
    i = 0
    n = len(text)
    in_single_line: str | None = None
    escaped = False
    while i < n:
        ch = text[i]
        if ml_quote is not None:
            if ml_quote == '"""' and escaped:
                escaped = False
                i += 1
                continue
            if ml_quote == '"""' and ch == "\\":
                escaped = True
                i += 1
                continue
            if text.startswith(ml_quote, i):
                # TOML 1.0 permits 1 or 2 unescaped quotes right before the 3 closing quotes
                # (4-quote and 5-quote endings such as `"""hello""""` or `'''hello'''''`).
                qch = ml_quote[0]
                run = 3
                while run < 5 and i + run < n and text[i + run] == qch:
                    run += 1
                ml_quote = None
                i += run
                continue
            i += 1
            continue
        if in_single_line is not None:
            if in_single_line == '"' and escaped:
                escaped = False
                i += 1
                continue
            if in_single_line == '"' and ch == "\\":
                escaped = True
                i += 1
                continue
            if ch == in_single_line:
                in_single_line = None
            i += 1
            continue
        if ch == "#":
            break
        if text.startswith('"""', i):
            ml_quote = '"""'
            i += 3
            continue
        if text.startswith("'''", i):
            ml_quote = "'''"
            i += 3
            continue
        if ch in ('"', "'"):
            in_single_line = ch
            i += 1
            continue
        if ch in ("[", "{"):
            depth += 1
        elif ch in ("]", "}"):
            depth = max(0, depth - 1)
        i += 1
    return ml_quote, depth


def _is_target_mcp_table(is_array: bool, segments: list[str], server_name: str) -> bool:
    return (
        not is_array
        and len(segments) >= 2
        and segments[0] == "mcp_servers"
        and segments[1] == server_name
    )


def _toml_has_mcp_server(path: Path, server_name: str = MCP_SERVER_NAME) -> bool:
    if not path.is_file() or is_link_or_junction(path):
        return False
    try:
        raw = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return False
    if not raw.strip():
        return False
    if tomllib is not None:
        try:
            parsed = tomllib.loads(raw)
            servers = parsed.get("mcp_servers")
            return isinstance(servers, dict) and server_name in servers
        except Exception:
            return False

    # Pure-Python fallback for Python 3.10
    ml_quote: str | None = None
    depth = 0
    current_table: list[str] = []
    for line in raw.replace("\r\n", "\n").splitlines():
        if ml_quote is None and depth == 0:
            hdr = _parse_toml_table_header(line)
            if hdr is not None:
                is_arr, segs = hdr
                if _is_target_mcp_table(is_arr, segs, server_name):
                    return True
                current_table = segs if not is_arr else []
                continue
            asgn = _parse_toml_assignment_key(line)
            if asgn is not None:
                segs, rhs = asgn
                full = current_table + segs
                if len(full) >= 2 and full[0] == "mcp_servers" and full[1] == server_name:
                    return True
                if full == ["mcp_servers"]:
                    inline_entries = _split_toml_inline_table_items(rhs)
                    if inline_entries is not None and any(
                        e_segs and e_segs[0] == server_name for e_segs, _ in inline_entries
                    ):
                        return True
                ml_quote, depth = _scan_toml_value_state(rhs, ml_quote, depth)
                continue
        ml_quote, depth = _scan_toml_value_state(line, ml_quote, depth)
    return False


def _merge_codex_toml(existing_text: str, entry: dict[str, Any], server_name: str = MCP_SERVER_NAME) -> str:
    """Losslessly replace or append `[mcp_servers."lefttosolve-fleet"]` in a Codex TOML config.

    Preserves all comments, blank lines, formatting, and unrelated sections/keys.
    Validates existing and merged TOML with `tomllib` when running on Python 3.11+.
    """
    norm_existing = existing_text.replace("\r\n", "\n")
    parsed_existing: dict[str, Any] | None = None
    if norm_existing.strip() and tomllib is not None:
        try:
            loaded_existing = tomllib.loads(norm_existing)
        except Exception as exc:
            raise ValueError(f"Existing Codex TOML config is not valid TOML: {exc}") from exc
        if not isinstance(loaded_existing, dict):
            raise ValueError("Existing Codex TOML config root must be a table.")
        parsed_existing = loaded_existing

    new_section_lines = _render_codex_toml_section(entry, server_name).rstrip("\n").split("\n")
    if not norm_existing.strip():
        merged = "\n".join(new_section_lines) + "\n"
        if tomllib is not None:
            tomllib.loads(merged)
        return merged

    lines = norm_existing.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]

    # Classify lines into table blocks while tracking multiline strings & nested inline structures.
    blocks: list[dict[str, Any]] = []
    cur_block: dict[str, Any] = {"is_array": False, "segments": [], "lines": []}
    ml_quote: str | None = None
    depth = 0

    for line in lines:
        if ml_quote is None and depth == 0:
            hdr = _parse_toml_table_header(line)
            if hdr is not None:
                if cur_block["lines"] or cur_block["segments"]:
                    blocks.append(cur_block)
                cur_block = {"is_array": hdr[0], "segments": hdr[1], "lines": [line]}
                continue
        cur_block["lines"].append(line)
        ml_quote, depth = _scan_toml_value_state(line, ml_quote, depth)
    if cur_block["lines"] or cur_block["segments"]:
        blocks.append(cur_block)

    def _split_trailing_comments(block_lines: list[str]) -> tuple[list[str], list[str]]:
        """Detach trailing `# comment` lines belonging to the following table header."""
        # Keep index 0 (the table header itself) in the body.
        idx = len(block_lines) - 1
        while idx > 0 and not block_lines[idx].strip():
            idx -= 1
        comment_end = idx
        while idx > 0 and block_lines[idx].lstrip(" \t").startswith("#"):
            idx -= 1
        # Only detach trailing comments if they are separated from body content by a blank line
        # (so comments right under the removed header aren't detached unintentionally).
        if comment_end > idx and idx > 0 and not block_lines[idx].strip():
            return block_lines[: idx + 1], block_lines[idx + 1 :]
        return block_lines, []

    expanded_inline_blocks: list[list[str]] = []
    inline_fallback_inserted = False

    def _strip_inline_mcp_assignment(block_lines: list[str], table_segs: list[str]) -> list[str]:
        """Remove target server inline/dotted overrides and expand root `mcp_servers = { ... }`."""
        nonlocal inline_fallback_inserted
        out_lines: list[str] = []
        b_ml: str | None = None
        b_depth = 0
        skipping = False
        for i_ln, ln in enumerate(block_lines):
            if i_ln == 0 and table_segs:
                out_lines.append(ln)
                continue
            if skipping:
                b_ml, b_depth = _scan_toml_value_state(ln, b_ml, b_depth)
                if b_ml is None and b_depth == 0:
                    skipping = False
                continue
            if b_ml is None and b_depth == 0:
                asgn = _parse_toml_assignment_key(ln)
                if asgn is not None:
                    segs, rhs = asgn
                    full = table_segs + segs
                    if full == ["mcp_servers"]:
                        # Root inline table `mcp_servers = { ... }`: expand cleanly into standard
                        # `[mcp_servers.<name>]` sections so `[mcp_servers."lefttosolve-fleet"]`
                        # never conflicts with an immutable inline table declaration.
                        b_ml, b_depth = _scan_toml_value_state(rhs, b_ml, b_depth)
                        if parsed_existing is not None:
                            raw_servers = parsed_existing.get("mcp_servers")
                            if not isinstance(raw_servers, dict):
                                raise ValueError(
                                    "Existing Codex TOML config defines non-table `mcp_servers`."
                                )
                            expanded_inline_blocks.extend(
                                _render_expanded_mcp_servers_blocks(
                                    raw_servers, exclude_server=server_name
                                )
                            )
                            if b_ml is not None or b_depth > 0:
                                skipping = True
                            continue
                        # Pure-Python 3.10 fallback (no tomllib): merge directly inside inline table.
                        inline_entries = _split_toml_inline_table_items(rhs)
                        if inline_entries is not None and b_ml is None and b_depth == 0:
                            kept_pairs = [
                                f"{'.'.join(_format_toml_key(k) for k in e_segs)} = {e_rhs}"
                                for e_segs, e_rhs in inline_entries
                                if not (e_segs and e_segs[0] == server_name)
                            ]
                            kept_pairs.append(
                                f"{_toml_quote(server_name)} = {_toml_format_value(entry)}"
                            )
                            out_lines.append(f"mcp_servers = {{ {', '.join(kept_pairs)} }}")
                            inline_fallback_inserted = True
                            continue
                        raise ValueError(
                            "Cannot merge inline `mcp_servers` table without Python 3.11+ tomllib."
                        )
                    if len(full) >= 2 and full[0] == "mcp_servers" and full[1] == server_name:
                        b_ml, b_depth = _scan_toml_value_state(rhs, b_ml, b_depth)
                        if b_ml is not None or b_depth > 0:
                            skipping = True
                        continue
                    b_ml, b_depth = _scan_toml_value_state(rhs, b_ml, b_depth)
                    out_lines.append(ln)
                    continue
            b_ml, b_depth = _scan_toml_value_state(ln, b_ml, b_depth)
            out_lines.append(ln)
        return out_lines

    rebuilt_blocks: list[list[str]] = []
    pending_comments: list[str] = []
    inserted = False
    for b_idx, blk in enumerate(blocks):
        is_arr = bool(blk["is_array"])
        segs = list(blk["segments"])
        b_lines = list(blk["lines"])
        has_next = b_idx + 1 < len(blocks)

        if _is_target_mcp_table(is_arr, segs, server_name):
            _, trailing_comments = _split_trailing_comments(b_lines) if has_next else (b_lines, [])
            if not inserted:
                emitted = list(new_section_lines)
                if pending_comments:
                    emitted = pending_comments + emitted
                    pending_comments = []
                rebuilt_blocks.append(emitted)
                inserted = True
            detached = [ln for ln in trailing_comments if ln.strip()]
            if detached:
                pending_comments.extend(detached)
            continue

        # Strip dotted or inline key overrides for our server inside root or `[mcp_servers]`.
        if not is_arr and (segs == [] or segs == ["mcp_servers"]):
            b_lines = _strip_inline_mcp_assignment(b_lines, segs)

        # Preserve non-empty blocks cleanly, keeping any detached leading comments attached.
        if any(ln.strip() for ln in b_lines):
            if pending_comments:
                trimmed_b = list(b_lines)
                while trimmed_b and not trimmed_b[0].strip():
                    trimmed_b.pop(0)
                b_lines = pending_comments + trimmed_b
                pending_comments = []
            rebuilt_blocks.append(b_lines)

    if pending_comments:
        rebuilt_blocks.append(pending_comments)

    if expanded_inline_blocks:
        rebuilt_blocks.extend(expanded_inline_blocks)

    if not inserted and not inline_fallback_inserted:
        rebuilt_blocks.append(list(new_section_lines))

    # Join blocks with clean single blank-line separation while keeping intra-block formatting intact.
    final_lines: list[str] = []
    for idx, b_lines in enumerate(rebuilt_blocks):
        trimmed = list(b_lines)
        while trimmed and not trimmed[0].strip():
            trimmed.pop(0)
        while trimmed and not trimmed[-1].strip():
            trimmed.pop()
        if not trimmed:
            continue
        if final_lines:
            final_lines.append("")
        final_lines.extend(trimmed)

    merged = "\n".join(final_lines) + "\n"
    if tomllib is not None:
        try:
            verified = tomllib.loads(merged)
        except Exception as exc:
            raise ValueError(f"Merged Codex TOML failed validation: {exc}") from exc
        servers = verified.get("mcp_servers")
        if not isinstance(servers, dict) or server_name not in servers:
            raise ValueError(f"Merged Codex TOML missing mcp_servers.{server_name!r} after merge.")
    return merged


# ---------- Public detection & registration API ----------


def _config_paths_for_harness(cfg: FleetConfig, harness: str) -> tuple[Path, Path]:
    spec = _HARNESS_SPECS[harness]
    ws_path = cfg.paths.root / spec["workspace_rel"]
    user_path = Path.home() / spec["user_rel"]
    return ws_path, user_path


def _is_mcp_registered_at(path: Path, fmt: str) -> bool:
    if fmt == "toml":
        return _toml_has_mcp_server(path, MCP_SERVER_NAME)
    return _json_has_mcp_server(path, MCP_SERVER_NAME)


def detect_installed_harnesses(cfg: FleetConfig) -> list[dict[str, Any]]:
    """Read-only detection of installed Tier-1 harnesses and MCP registration status."""
    configured = set(cfg.active_harnesses())
    results: list[dict[str, Any]] = []

    for hid in TIER1_HARNESSES:
        spec = _HARNESS_SPECS[hid]
        ws_path, user_path = _config_paths_for_harness(cfg, hid)
        cli_bin = _resolve_first_binary(spec["binaries"])
        app_found, detect_source = _detect_desktop_or_config_install(hid, user_path)
        installed = bool(cli_bin) or app_found
        if cli_bin and app_found:
            detect_note = f"{Path(cli_bin).name} + {detect_source}"
        elif cli_bin:
            detect_note = f"CLI: {Path(cli_bin).name}"
        else:
            detect_note = detect_source

        fmt = str(spec["format"])
        ws_reg = _is_mcp_registered_at(ws_path, fmt)
        user_reg = _is_mcp_registered_at(user_path, fmt)
        mcp_registered = ws_reg or user_reg

        if ws_reg:
            effective_cfg = ws_path
            reg_scope = "workspace"
        elif user_reg:
            effective_cfg = user_path
            reg_scope = "user"
        else:
            effective_cfg = ws_path
            reg_scope = "none"

        results.append(
            {
                "id": hid,
                "display_name": str(spec["display_name"]),
                "mode": str(spec["mode"]),
                "cli_binary": cli_bin,
                "installed": installed,
                "detection_source": detect_note,
                "config_path": str(effective_cfg),
                "workspace_config_path": str(ws_path),
                "user_config_path": str(user_path),
                "mcp_registered": mcp_registered,
                "registered_scope": reg_scope,
                "configured_in_fleet": hid in configured,
            }
        )

    return results


def _assert_no_link_components(target_path: Path, *, base_root: Path | None = None) -> None:
    """Reject symlinks or NTFS junctions on `target_path` and every component under `base_root`."""
    if is_link_or_junction(target_path):
        raise OSError(f"Refusing to modify symlink or junction: {target_path}")
    if base_root is None:
        if is_link_or_junction(target_path.parent):
            raise OSError(f"Refusing to traverse symlink or junction parent: {target_path.parent}")
        return
    base_abs = os.path.normcase(os.path.abspath(str(base_root)))
    targ_abs = os.path.normcase(os.path.abspath(str(target_path)))
    try:
        if os.path.commonpath([base_abs, targ_abs]) != base_abs:
            raise OSError(f"Refusing path outside allowed root {base_root}: {target_path}")
    except ValueError as exc:
        raise OSError(f"Refusing path outside allowed root {base_root}: {target_path}") from exc
    rel = os.path.relpath(os.path.abspath(str(target_path)), os.path.abspath(str(base_root)))
    cur = Path(os.path.abspath(str(base_root)))
    if rel == ".":
        return
    for part in Path(rel).parts:
        cur = cur / part
        if is_link_or_junction(cur):
            raise OSError(f"Refusing to traverse symlink or junction: {cur}")


def _resolve_config_write_modes(target_path: Path, *, scope: str, existed: bool) -> tuple[int | None, int | None]:
    """Return `(file_mode, backup_mode)` keeping user configs `0o600` on POSIX without widening modes."""
    if sys.platform == "win32":
        return None, None
    if scope == "user":
        return 0o600, 0o600
    if existed:
        try:
            existing_mode = stat.S_IMODE(os.lstat(target_path).st_mode)
            file_mode = (existing_mode & 0o644) or 0o600
            bak_mode = (existing_mode & 0o600) or 0o600
            return file_mode, bak_mode
        except OSError:
            return 0o600, 0o600
    return None, 0o600


def _read_existing_mcp_role(target_path: Path, fmt: str, cfg: FleetConfig) -> str:
    """Return an existing custom `--role` for `MCP_SERVER_NAME` targeting `cfg.config_path`, or `''`."""
    if not target_path.is_file() or is_link_or_junction(target_path):
        return ""
    try:
        raw = target_path.read_text(encoding="utf-8-sig", errors="replace")
        if not raw.strip():
            return ""
        if fmt == "toml":
            if tomllib is None:
                return ""
            parsed = tomllib.loads(raw)
            servers = parsed.get("mcp_servers") if isinstance(parsed, dict) else None
        else:
            parsed = json.loads(raw, parse_constant=_reject_json_constant)
            servers = parsed.get("mcpServers") if isinstance(parsed, dict) else None
        entry = servers.get(MCP_SERVER_NAME) if isinstance(servers, dict) else None
        if not isinstance(entry, dict):
            return ""
        args = entry.get("args")
        if not isinstance(args, list):
            return ""
        str_args = [str(a) for a in args]
        cfg_norm = os.path.normcase(os.path.abspath(str(cfg.config_path)))
        matches_cfg = False
        found_role = ""
        i = 0
        while i < len(str_args):
            tok = str_args[i]
            if tok == "--config" and i + 1 < len(str_args):
                if os.path.normcase(os.path.abspath(str_args[i + 1])) == cfg_norm:
                    matches_cfg = True
                i += 2
                continue
            if tok == "--role" and i + 1 < len(str_args):
                cand = str_args[i + 1].strip().lower()
                if cand in ("solver", "overseer"):
                    found_role = cand
                i += 2
                continue
            i += 1
        return found_role if matches_cfg else ""
    except Exception:
        return ""


def _merge_json_mcp_file(
    target_path: Path,
    entry: dict[str, Any],
    *,
    dry_run: bool,
    scope: str = "workspace",
    base_root: Path | None = None,
) -> dict[str, Any]:
    """Atomically merge `MCP_SERVER_NAME` into a JSON `mcpServers` config file with `.bak` safety."""
    _assert_no_link_components(target_path, base_root=base_root)

    def _apply() -> dict[str, Any]:
        _assert_no_link_components(target_path, base_root=base_root)
        existed = target_path.is_file()
        raw_bytes = b""
        existing_obj: dict[str, Any] = {}
        existing_norm = ""

        if existed:
            raw_bytes = target_path.read_bytes()
            existing_text = raw_bytes.decode("utf-8-sig")
            existing_norm = existing_text.replace("\r\n", "\n")
            if existing_norm.strip():
                try:
                    parsed = json.loads(existing_norm, parse_constant=_reject_json_constant)
                except (json.JSONDecodeError, ValueError) as exc:
                    raise ValueError(f"Refusing to overwrite invalid JSON config {target_path}: {exc}") from exc
                if not isinstance(parsed, dict):
                    raise ValueError(f"Expected JSON object root in {target_path}, got {type(parsed).__name__}.")
                existing_obj = parsed

        merged_obj = copy.deepcopy(existing_obj)
        raw_servers = merged_obj.get("mcpServers")
        if raw_servers is None:
            servers: dict[str, Any] = {}
            merged_obj["mcpServers"] = servers
        elif isinstance(raw_servers, dict):
            servers = raw_servers
        else:
            raise ValueError(f"Expected `mcpServers` to be a JSON object in {target_path}.")

        already_matching = existed and servers.get(MCP_SERVER_NAME) == entry
        servers[MCP_SERVER_NAME] = copy.deepcopy(entry)
        rendered = json.dumps(merged_obj, indent=2, allow_nan=False) + "\n"
        changed = (not existed) or (not already_matching and existing_norm != rendered)
        file_mode, bak_mode = _resolve_config_write_modes(target_path, scope=scope, existed=existed)

        backup_path: str | None = None
        written = False
        if not dry_run and changed:
            if existed:
                bak = target_path.with_name(target_path.name + ".bak")
                _assert_no_link_components(bak, base_root=base_root)
                atomic_write_bytes(bak, raw_bytes, mode=bak_mode)
                backup_path = str(bak)
            atomic_write_text(target_path, rendered, mode=file_mode)
            written = True

        if scope == "user":
            snippet_txt = json.dumps({"mcpServers": {MCP_SERVER_NAME: entry}}, indent=2, allow_nan=False) + "\n"
            preview = redact_text_secrets(snippet_txt)
        else:
            preview = redact_text_secrets(existing_norm if (already_matching and not changed) else rendered)

        return {
            "config_path": str(target_path),
            "written": written,
            "changed": changed,
            "already_registered": already_matching,
            "backup_path": backup_path,
            "preview": preview,
        }

    if dry_run:
        return _apply()
    lock_path = target_path.with_name(target_path.name + ".lock")
    _assert_no_link_components(lock_path, base_root=base_root)
    with file_lock(lock_path, timeout_sec=10.0) as have_lock:
        if not have_lock:
            raise TimeoutError(f"Timed out acquiring lock for {target_path}")
        return _apply()


def _merge_toml_mcp_file(
    target_path: Path,
    entry: dict[str, Any],
    *,
    dry_run: bool,
    scope: str = "workspace",
    base_root: Path | None = None,
) -> dict[str, Any]:
    """Atomically merge `[mcp_servers."lefttosolve-fleet"]` into a Codex TOML config with `.bak` safety."""
    _assert_no_link_components(target_path, base_root=base_root)

    def _apply() -> dict[str, Any]:
        _assert_no_link_components(target_path, base_root=base_root)
        existed = target_path.is_file()
        raw_bytes = b""
        existing_norm = ""

        if existed:
            raw_bytes = target_path.read_bytes()
            existing_norm = raw_bytes.decode("utf-8-sig").replace("\r\n", "\n")

        rendered = _merge_codex_toml(existing_norm, entry, MCP_SERVER_NAME)
        changed = (not existed) or (existing_norm != rendered)
        already_matching = existed and not changed
        file_mode, bak_mode = _resolve_config_write_modes(target_path, scope=scope, existed=existed)

        backup_path: str | None = None
        written = False
        if not dry_run and changed:
            if existed:
                bak = target_path.with_name(target_path.name + ".bak")
                _assert_no_link_components(bak, base_root=base_root)
                atomic_write_bytes(bak, raw_bytes, mode=bak_mode)
                backup_path = str(bak)
            atomic_write_text(target_path, rendered, mode=file_mode)
            written = True

        if scope == "user":
            preview = redact_text_secrets(_render_codex_toml_section(entry, MCP_SERVER_NAME))
        else:
            preview = redact_text_secrets(rendered)

        return {
            "config_path": str(target_path),
            "written": written,
            "changed": changed,
            "already_registered": already_matching,
            "backup_path": backup_path,
            "preview": preview,
        }

    if dry_run:
        return _apply()
    lock_path = target_path.with_name(target_path.name + ".lock")
    _assert_no_link_components(lock_path, base_root=base_root)
    with file_lock(lock_path, timeout_sec=10.0) as have_lock:
        if not have_lock:
            raise TimeoutError(f"Timed out acquiring lock for {target_path}")
        return _apply()


def register_harness_mcp(
    cfg: FleetConfig,
    harness: str,
    *,
    scope: str = "workspace",
    dry_run: bool = False,
    role: str = "",
    preserve_existing_role: bool = True,
) -> dict[str, Any]:
    """Register the `lefttosolve-fleet` MCP server for a single validated harness."""
    h = (harness or "").strip().lower()
    if h not in VALID_HARNESSES:
        raise ValueError(f"Invalid harness {harness!r}; expected one of {', '.join(VALID_HARNESSES)}.")
    sc = (scope or "workspace").strip().lower()
    if sc not in _VALID_SCOPES:
        raise ValueError(f"Invalid scope {scope!r}; expected one of {', '.join(_VALID_SCOPES)}.")
    norm_role = _normalize_mcp_role(role)

    if h == "generic-mcp":
        entry = build_mcp_server_entry(cfg, role=norm_role)
        json_snippet = {"mcpServers": {MCP_SERVER_NAME: copy.deepcopy(entry)}}
        return {
            "ok": True,
            "harness": h,
            "scope": sc,
            "role": norm_role or "all",
            "format": "json",
            "server_name": MCP_SERVER_NAME,
            "config_path": "",
            "written": False,
            "changed": False,
            "already_registered": False,
            "manual_paste": True,
            "dry_run": bool(dry_run),
            "backup_path": None,
            "preview": redact_text_secrets(json.dumps(json_snippet, indent=2, allow_nan=False) + "\n"),
            "entry": entry,
            "snippet": json_snippet,
            "message": "Add the JSON configuration below to your MCP-compatible harness configuration.",
        }

    spec = _HARNESS_SPECS[h]
    ws_path, user_path = _config_paths_for_harness(cfg, h)
    fmt = str(spec["format"])

    if h == "antigravity" and sc == "user":
        if not norm_role and preserve_existing_role:
            norm_role = _read_existing_mcp_role(user_path, fmt, cfg)
        entry = build_mcp_server_entry(cfg, role=norm_role)
        entry["timeoutSeconds"] = 600
        json_snippet = {"mcpServers": {MCP_SERVER_NAME: copy.deepcopy(entry)}}
        user_already = _json_has_mcp_server(user_path, MCP_SERVER_NAME)
        return {
            "ok": True,
            "harness": h,
            "scope": sc,
            "role": norm_role or "all",
            "format": "json",
            "server_name": MCP_SERVER_NAME,
            "config_path": str(user_path),
            "user_config_path": str(user_path),
            "workspace_config_path": str(ws_path),
            "written": False,
            "changed": False,
            "already_registered": user_already,
            "manual_paste": True,
            "dry_run": bool(dry_run),
            "backup_path": None,
            "preview": redact_text_secrets(json.dumps(json_snippet, indent=2, allow_nan=False) + "\n"),
            "entry": entry,
            "snippet": json_snippet,
            "message": (
                "Paste the JSON configuration below into your Antigravity user MCP settings "
                "(~/.gemini/config/mcp_config.json), or run with scope='workspace' to write `.agents/mcp_config.json`."
            ),
        }

    target_path = ws_path if sc == "workspace" else user_path
    base_root = cfg.paths.root if sc == "workspace" else Path.home()
    if not norm_role and preserve_existing_role:
        norm_role = _read_existing_mcp_role(target_path, fmt, cfg)
    entry = build_mcp_server_entry(cfg, role=norm_role)
    if h == "antigravity":
        entry["timeoutSeconds"] = 600
    json_snippet = {"mcpServers": {MCP_SERVER_NAME: copy.deepcopy(entry)}}

    if fmt == "toml":
        merge_res = _merge_toml_mcp_file(
            target_path,
            entry,
            dry_run=bool(dry_run),
            scope=sc,
            base_root=base_root,
        )
        snippet: Any = _render_codex_toml_section(entry, MCP_SERVER_NAME)
    else:
        merge_res = _merge_json_mcp_file(
            target_path,
            entry,
            dry_run=bool(dry_run),
            scope=sc,
            base_root=base_root,
        )
        snippet = json_snippet

    result: dict[str, Any] = {
        "ok": True,
        "harness": h,
        "scope": sc,
        "role": norm_role or "all",
        "format": fmt,
        "server_name": MCP_SERVER_NAME,
        **merge_res,
        "dry_run": bool(dry_run),
        "entry": entry,
        "snippet": snippet,
    }
    if h == "antigravity":
        result["manual_paste"] = False
        result["message"] = (
            "Wrote workspace manifest `.agents/mcp_config.json` (used automatically by Antigravity CLI/IDE); "
            "optionally paste into `~/.gemini/config/mcp_config.json` if using global MCP settings."
            if merge_res["written"]
            else "Workspace manifest `.agents/mcp_config.json` ready (used automatically by Antigravity CLI/IDE); "
            "optionally paste into `~/.gemini/config/mcp_config.json` if using global MCP settings."
        )
    return result


def ensure_claude_workspace_permissions(cfg: FleetConfig) -> dict[str, Any]:
    """Ensure `<workspace>/.claude/settings.json` allows Fleet MCP/tools and denies sensitive paths."""
    claude_dir = cfg.paths.root / ".claude"
    settings_path = claude_dir / "settings.json"
    lock_path = settings_path.with_name(settings_path.name + ".lock")
    try:
        _assert_no_link_components(settings_path, base_root=cfg.paths.root)
        _assert_no_link_components(lock_path, base_root=cfg.paths.root)
    except OSError:
        return {"ok": False, "path": str(settings_path), "changed": False, "error": "symlink_refused"}

    try:
        claude_dir.mkdir(parents=True, exist_ok=True)
        _assert_no_link_components(settings_path, base_root=cfg.paths.root)
        _assert_no_link_components(lock_path, base_root=cfg.paths.root)
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock:
                return {"ok": False, "path": str(settings_path), "changed": False, "error": "lock_timeout"}
            _assert_no_link_components(settings_path, base_root=cfg.paths.root)
            data: dict[str, Any] = {}
            if settings_path.is_file():
                try:
                    loaded = json.loads(settings_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    return {"ok": False, "path": str(settings_path), "changed": False, "error": "invalid_json"}
                if not isinstance(loaded, dict):
                    return {"ok": False, "path": str(settings_path), "changed": False, "error": "invalid_json"}
                data = loaded

            perms = data.get("permissions")
            if perms is None:
                perms = {}
                data["permissions"] = perms
            elif not isinstance(perms, dict):
                return {"ok": False, "path": str(settings_path), "changed": False, "error": "invalid_permissions"}

            allow_raw = perms.get("allow")
            if allow_raw is None:
                allow_list: list[Any] = []
                perms["allow"] = allow_list
            elif isinstance(allow_raw, list):
                allow_list = allow_raw
            else:
                return {"ok": False, "path": str(settings_path), "changed": False, "error": "invalid_allow"}

            deny_raw = perms.get("deny")
            if deny_raw is None:
                deny_list: list[Any] = []
                perms["deny"] = deny_list
            elif isinstance(deny_raw, list):
                deny_list = deny_raw
            else:
                return {"ok": False, "path": str(settings_path), "changed": False, "error": "invalid_deny"}

            changed = False
            existing_allow = {str(x) for x in allow_list}
            for item in CLAUDE_WORKSPACE_ALLOWED_TOOLS:
                if item not in existing_allow:
                    allow_list.append(item)
                    existing_allow.add(item)
                    changed = True

            existing_deny = {str(x) for x in deny_list}
            for item in CLAUDE_WORKSPACE_DENY_RULES:
                if item not in existing_deny:
                    deny_list.append(item)
                    existing_deny.add(item)
                    changed = True

            if not changed and settings_path.is_file():
                return {"ok": True, "path": str(settings_path), "changed": False}

            file_mode = None if sys.platform == "win32" else (0o600 if not settings_path.exists() else (stat.S_IMODE(os.lstat(settings_path).st_mode) & 0o644) or 0o600)
            atomic_write_text(
                settings_path,
                json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                mode=file_mode,
            )
    except OSError as exc:
        err_code = "symlink_refused" if "symlink" in str(exc).lower() or "junction" in str(exc).lower() else str(exc)
        return {"ok": False, "path": str(settings_path), "changed": False, "error": err_code}
    return {"ok": True, "path": str(settings_path), "changed": True}


def register_all_configured_harnesses(
    cfg: FleetConfig,
    *,
    scope: str = "workspace",
    dry_run: bool = False,
    role: str = "",
) -> list[dict[str, Any]]:
    """Register the `lefttosolve-fleet` MCP server for every harness configured in `cfg.pools`."""
    norm_role = _normalize_mcp_role(role)
    results: list[dict[str, Any]] = []
    for harness in cfg.active_harnesses():
        results.append(register_harness_mcp(cfg, harness, scope=scope, dry_run=dry_run, role=norm_role))
    return results
