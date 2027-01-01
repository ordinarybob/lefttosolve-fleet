"""Zero-dependency local HTTP GUI server (`127.0.0.1` / `[::1]`) for `lts-fleet ui`.

Security guarantees:
  - Loopback-only binding (`127.0.0.1`, `localhost`, or `::1`), with `SO_EXCLUSIVEADDRUSE` on Windows.
  - Strict `Host` header verification scoped to the bound loopback address family & port (blocks DNS rebinding).
  - Independent permanent session secret (`X-LTS-Token` header only; no cookies) exchanged from a
    short-lived single-use bootstrap nonce (`POST /api/auth/exchange`).
  - Browser auto-launch (including WSL2) uses a mode-`0600` HTML redirect inside a mode-`0700`
    temp directory so no secret ever appears in browser `argv` or HTTP query strings.
  - Mutating `POST` routes require `X-LTS-Token`, loopback `Origin` match (if present), strict JSON
    typing, and optional `X-LTS-Workspace` preconditions enforced with `FleetService` locking.
  - Strict `Content-Security-Policy` with zero external CDN dependencies (100% offline).
  - Bounded connection concurrency, keep-alive caps, finite header/body deadlines, strict HTTP/1.1
    framing, and static asset allowlist inside `lts_fleet/web/`.
"""
from __future__ import annotations

import contextlib
import getpass
import hashlib
import html
import http.client
import inspect
import json
import logging
import math
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PureWindowsPath
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlparse

from . import __version__
from .armada.contracts import ArmadaError
from .config import (
    FleetConfig,
    MAX_SUBMITTERS,
    build_clean_subprocess_env,
    file_lock,
    is_link_or_junction,
    redact_text_secrets,
    reject_json_constant,
    replace_with_retry,
    safe_which_no_cwd,
    sanitize_error_for_client,
)
from .daemon_ctl import _VALID_ONLY
from .resources import (
    boot_id_matches,
    hidden_subprocess_kwargs,
    host_boot_id,
    lock_owner_is_alive,
    pid_is_alive,
    process_start_id,
)
from .service import ConflictError, FleetService
from .tray import create_tray_controller

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_MAX_BODY_BYTES = 1024 * 1024  # 1 MiB max JSON request body
_AUTH_MAX_BODY_BYTES = 4096
_MAX_REUSE_RESPONSE_BYTES = 65536
_MAX_CONCURRENT_CONNECTIONS = 32
_HEADER_READ_TIMEOUT_SEC = 5.0
_BODY_READ_DEADLINE_SEC = 10.0
_BODY_READ_CHUNK_BYTES = 8192
_MAX_KEEP_ALIVE_REQUESTS = 100
_BOOTSTRAP_TTL_SEC = 120.0
_MAX_PENDING_BOOTSTRAP_TOKENS = 64
_REUSE_REDIRECT_CLEANUP_SEC = 2.0
_REDIRECT_GRACE_SEC = 5.0
_REOPEN_LAUNCH_GRACE_SEC = 4.5
_UI_CLIENT_ACTIVE_TTL_SEC = 30.0
_WINDOW_CLOSE_RELOAD_GRACE_SEC = 2.5
_WINDOW_ABSENT_CHECK_INTERVAL_SEC = 2.0
_WINDOW_ABSENT_CONFIRM_SEC = 3.0
_LIVE_TAB_TTL_SEC = 60.0
_GUI_ERROR_LOG_MAX_BYTES = 262144
_MAX_HEADER_COUNT = 64
_MAX_HEADER_BYTES = 32768
_CHROMIUM_APP_WINDOW_EXES = frozenset(
    {
        "msedge.exe",
        "msedge_dev.exe",
        "msedge_beta.exe",
        "msedge_canary.exe",
        "chrome.exe",
        "chrome_beta.exe",
        "chrome_canary.exe",
        "chromium.exe",
        "brave.exe",
        "vivaldi.exe",
        "opera.exe",
    }
)
_BROWSER_WINDOW_EXES = _CHROMIUM_APP_WINDOW_EXES | frozenset(
    {"firefox.exe", "waterfox.exe", "librewolf.exe", "floorp.exe"}
)
_APP_WINDOW_TITLES = frozenset(
    {"LeftToSolve Fleet", "LeftToSolve Fleet — Session Required", "Opening LeftToSolve Fleet"}
)
_TAB_TITLE_PREFIXES = (
    "LeftToSolve Fleet - ",
    "LeftToSolve Fleet — ",
    "LeftToSolve Fleet \u2013 ",
    "Opening LeftToSolve Fleet - ",
    "Opening LeftToSolve Fleet — ",
    "Opening LeftToSolve Fleet \u2013 ",
)
_WIN32_WINDOW_APIS: tuple[Any, Any] | None = None
_WIN32_WINDOW_APIS_LOCK = threading.Lock()
_SAFE_USER_RE = re.compile(r"[^A-Za-z0-9._-]+")
_WEB_DIR = Path(__file__).resolve().parent / "web"
_STATIC_ASSETS: dict[str, tuple[str, str]] = {
    "app.css": ("app.css", "text/css; charset=utf-8"),
    "app.js": ("app.js", "application/javascript; charset=utf-8"),
    "favicon.svg": ("favicon.svg", "image/svg+xml"),
}
_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)
_API_ROUTE_METHODS: dict[str, tuple[str, ...]] = {
    "/api/health": ("GET", "HEAD"),
    "/api/dev/health": ("GET",),
    "/api/dev/client-error": ("POST",),
    "/api/auth/exchange": ("POST",),
    "/api/auth/relaunch": ("POST",),
    "/api/bootstrap": ("GET",),
    "/api/ui-prefs": ("GET", "POST"),
    "/api/overview": ("GET",),
    "/api/harnesses": ("GET",),
    "/api/harnesses/models": ("GET",),
    "/api/harnesses/register": ("POST",),
    "/api/backend/health": ("GET",),
    "/api/pools/status": ("GET",),
    "/api/pools/start": ("POST",),
    "/api/pools/stop": ("POST",),
    "/api/pools/configure": ("POST",),
    "/api/pools/cooldown/clear": ("POST",),
    "/api/overseers/start": ("POST",),
    "/api/overseers/stop": ("POST",),
    "/api/doctor": ("GET",),
    "/api/prompts": ("GET",),
    "/api/prompts/regenerate": ("POST",),
    "/api/settings": ("GET", "POST"),
    "/api/wizard/ssh-key": ("POST",),
    "/api/wizard/verify-github-ssh": ("POST",),
    "/api/wizard/test-backend": ("POST",),
    "/api/wizard/provision": ("GET", "POST"),
    "/api/wizard/provision/cancel": ("POST",),
    "/api/daemons/log": ("GET",),
    "/api/feeds/transcript": ("GET",),
    "/api/daemons/up": ("POST",),
    "/api/daemons/down": ("POST",),
    "/api/daemons/restart": ("POST",),
    "/api/workspace/switch": ("POST",),
    "/api/workspace/browse": ("POST",),
    "/api/workspace/repair": ("POST",),
    "/api/workspace/sync-worktrees": ("POST",),
    "/api/fleet/pause": ("POST",),
    "/api/fleet/resume": ("POST",),
    "/api/fleet/block": ("POST",),
    "/api/fleet/unblock": ("POST",),
    "/api/fleet/speed": ("POST",),
    "/api/overseer/inbox": ("GET",),
    "/api/overseer/inbox/ack": ("POST",),
    "/api/overseer/spot-check": ("POST",),
    "/api/overseer/race-check": ("POST",),
    "/api/overseer/nudge": ("POST",),
    "/api/overseer/prune-scratch": ("POST",),
    "/api/overseer/prune-artifacts": ("POST",),
    "/api/cargo/scan": ("GET",),
    "/api/cargo/prepare": ("POST",),
    "/api/cargo/upload": ("POST",),
    "/api/cargo-pack/status": ("GET",),
    "/api/cargo-pack/check": ("GET",),
    "/api/cargo-pack/load": ("POST",),
    "/api/cargo-pack/settings": ("POST",),
    "/api/armada/topology": ("GET",),
    "/api/armada/nodes/add": ("POST",),
    "/api/armada/nodes/revoke": ("POST",),
    "/api/armada/nodes/drain": ("POST",),
    "/api/armada/findings": ("GET",),
    "/api/armada/waves": ("GET",),
    "/api/ui/client-closing": ("POST",),
    "/api/shutdown": ("POST",),
}
_WORKSPACE_CHECK_EXEMPT_POSTS = frozenset(
    {
        "/api/auth/exchange",
        "/api/auth/relaunch",
        "/api/ui-prefs",
        "/api/ui/client-closing",
        "/api/workspace/switch",
        "/api/workspace/browse",
        "/api/wizard/provision",
        "/api/wizard/provision/cancel",
        "/api/dev/client-error",
        "/api/shutdown",
    }
)
_WSL_WINDOWS_BROWSERS: tuple[Path, ...] = (
    Path("/mnt/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"),
    Path("/mnt/c/Program Files/Microsoft/Edge/Application/msedge.exe"),
    Path("/mnt/c/Program Files/Google/Chrome/Application/chrome.exe"),
    Path("/mnt/c/Program Files (x86)/Google/Chrome/Application/chrome.exe"),
)


class _HttpRequestError(Exception):
    """Structured HTTP request framing/parsing error with explicit status and close policy."""

    def __init__(self, status: int, message: str, *, close_connection: bool = True):
        super().__init__(message)
        self.status = int(status)
        self.close_connection = bool(close_connection)


_reject_json_constant = reject_json_constant


def _req_str(body: dict[str, Any], key: str, *, default: str = "", required: bool = False) -> str:
    if key not in body or body[key] is None:
        if required:
            raise ValueError(f"Field '{key}' is required.")
        return default
    val = body[key]
    if not isinstance(val, str):
        raise ValueError(f"Field '{key}' must be a string.")
    if required and not val.strip():
        raise ValueError(f"Field '{key}' is required.")
    return val


def _req_str_list(body: dict[str, Any], key: str) -> list[str]:
    val = body.get(key)
    if not isinstance(val, list) or any(not isinstance(item, str) for item in val):
        raise ValueError(f"Field '{key}' must be a list of strings.")
    return list(val)


def _req_bool(body: dict[str, Any], key: str, *, default: bool = False) -> bool:
    if key not in body or body[key] is None:
        return default
    val = body[key]
    if not isinstance(val, bool):
        raise ValueError(f"Field '{key}' must be a boolean.")
    return val


def _req_int(
    body: dict[str, Any],
    key: str,
    *,
    default: int,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    if key not in body or body[key] is None:
        return default
    val = body[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Field '{key}' must be an integer.")
    if min_val is not None and val < min_val:
        raise ValueError(f"Field '{key}' must be >= {min_val}.")
    if max_val is not None and val > max_val:
        raise ValueError(f"Field '{key}' must be <= {max_val}.")
    return val


def _req_float(
    body: dict[str, Any],
    key: str,
    *,
    default: float,
    min_val: float | None = None,
    max_val: float | None = None,
    exclusive_min: bool = False,
) -> float:
    if key not in body or body[key] is None:
        return default
    val = body[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Field '{key}' must be a finite number.")
    try:
        fv = float(val)
    except (OverflowError, ValueError) as exc:
        raise ValueError(f"Field '{key}' must be a finite number.") from exc
    if not math.isfinite(fv):
        raise ValueError(f"Field '{key}' must be a finite number.")
    if min_val is not None:
        if exclusive_min and fv <= min_val:
            raise ValueError(f"Field '{key}' must be > {min_val}.")
        if not exclusive_min and fv < min_val:
            raise ValueError(f"Field '{key}' must be >= {min_val}.")
    if max_val is not None and fv > max_val:
        raise ValueError(f"Field '{key}' must be <= {max_val}.")
    return fv


def _qs_int(qs: dict[str, list[str]], key: str, *, default: int) -> int:
    raw = (qs.get(key) or [""])[0].strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"Query parameter '{key}' must be an integer.") from exc


def _qs_bool(qs: dict[str, list[str]], key: str, *, default: bool = False) -> bool:
    raw = (qs.get(key) or [""])[0].strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"Query parameter '{key}' must be a boolean.")


def _normalize_loopback_host(host: str | None) -> str:
    clean_host = (host or "127.0.0.1").strip().lower().strip("[]")
    if not clean_host:
        clean_host = "127.0.0.1"
    if clean_host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to bind GUI to non-loopback host {clean_host!r}. "
            f"Allowed hosts: {', '.join(sorted(_LOOPBACK_HOSTS))}."
        )
    return clean_host


def _is_wsl2() -> bool:
    """Detect WSL/WSL2 on Linux so browser launches can bridge cleanly to Windows."""
    if not sys.platform.startswith("linux"):
        return False
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        if "microsoft" in platform.release().lower():
            return True
    except Exception:
        pass
    try:
        if "microsoft" in Path("/proc/version").read_text(encoding="utf-8", errors="replace").lower():
            return True
    except OSError:
        pass
    return False


def _find_wsl_windows_browser() -> str | None:
    for cand in _WSL_WINDOWS_BROWSERS:
        try:
            if cand.is_file():
                return str(cand)
        except OSError:
            continue
    return None


_safe_which_no_cwd = safe_which_no_cwd


def _safe_print(*args: Any, **kwargs: Any) -> None:
    """Print to stdout if available, ignoring broken/closed pipes."""
    out = sys.stdout
    if out is None:
        return
    try:
        print(*args, **kwargs)
    except (BrokenPipeError, OSError, ValueError):
        pass


def _find_chromium_app_binary() -> str | None:
    """Locate Edge/Chrome/Chromium for optional chromeless `--app=` desktop window mode."""
    if sys.platform == "win32":
        win_specs: tuple[tuple[str, tuple[str, ...]], ...] = (
            ("PROGRAMFILES(X86)", ("Microsoft", "Edge", "Application", "msedge.exe")),
            ("PROGRAMFILES", ("Microsoft", "Edge", "Application", "msedge.exe")),
            ("PROGRAMFILES", ("Google", "Chrome", "Application", "chrome.exe")),
            ("PROGRAMFILES(X86)", ("Google", "Chrome", "Application", "chrome.exe")),
            ("LOCALAPPDATA", ("Google", "Chrome", "Application", "chrome.exe")),
        )
        for env_key, rel_parts in win_specs:
            base = os.environ.get(env_key, "").strip()
            if not base:
                continue
            cand = Path(base).joinpath(*rel_parts)
            if cand.is_file():
                return str(cand)
        return _safe_which_no_cwd("msedge") or _safe_which_no_cwd("chrome")
    if sys.platform == "darwin":
        app_rels = (
            "Google Chrome.app/Contents/MacOS/Google Chrome",
            "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "Brave Browser.app/Contents/MacOS/Brave Browser",
            "Chromium.app/Contents/MacOS/Chromium",
        )
        for base in (Path("/Applications"), Path.home() / "Applications"):
            for rel in app_rels:
                p = base / rel
                if p.is_file():
                    return str(p)
        return None
    if sys.platform.startswith("linux"):
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return None
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"):
        found = _safe_which_no_cwd(name)
        if found:
            return found
    return None


def _prune_stale_redirect_dirs(
    max_age_sec: float = _BOOTSTRAP_TTL_SEC + 60.0,
    *,
    base_dir: Path | None = None,
) -> None:
    """Best-effort cleanup of expired `lts_ui_*` temp redirect dirs owned by the current user."""
    tmp_root = Path(base_dir) if base_dir is not None else Path(tempfile.gettempdir())
    now = time.time()
    uid = os.getuid() if hasattr(os, "getuid") else None
    try:
        for entry in tmp_root.iterdir():
            if not entry.name.startswith("lts_ui_"):
                continue
            try:
                if is_link_or_junction(entry) or not entry.is_dir():
                    continue
                st = entry.lstat()
                if uid is not None and st.st_uid != uid:
                    continue
                if now - st.st_mtime >= max_age_sec:
                    shutil.rmtree(entry, ignore_errors=True)
            except OSError:
                continue
    except OSError:
        pass


def _private_redirect_base_dir() -> tuple[Path | None, bool]:
    """Return `(preferred_base_dir, needs_win_acl)` for bootstrap redirect files."""
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            cand = Path(local_app) / "LeftToSolve-Fleet" / "ui" / "tmp"
            try:
                if not is_link_or_junction(cand):
                    cand.mkdir(parents=True, exist_ok=True)
                    if not is_link_or_junction(cand):
                        return cand, False
            except OSError:
                pass
        return None, True
    return None, False


def _create_redirect_file(url: str, *, base_dir: Path | None = None) -> tuple[Path, Path]:
    """Create a mode-`0700` temp dir containing a mode-`0600` HTML redirect to `url`."""
    needs_win_acl = False
    eff_base = base_dir
    if eff_base is None:
        eff_base, needs_win_acl = _private_redirect_base_dir()
    _prune_stale_redirect_dirs(base_dir=eff_base)
    mkdtemp_dir = str(eff_base) if eff_base is not None else None
    tmp_dir = Path(tempfile.mkdtemp(prefix="lts_ui_", dir=mkdtemp_dir))
    try:
        if sys.platform == "win32" and (needs_win_acl or base_dir is not None):
            _apply_win_private_acl(tmp_dir, force=True)
        elif sys.platform != "win32":
            try:
                os.chmod(tmp_dir, 0o700)
            except OSError:
                if base_dir is None:
                    raise
        html_path = tmp_dir / "open.html"
        escaped = html.escape(url, quote=True)
        doc = (
            "<!doctype html><html><head><meta charset='utf-8'>"
            f"<meta http-equiv='refresh' content='0;url={escaped}'>"
            "<title>Opening LeftToSolve Fleet</title></head>"
            f"<body><p>Opening <a href='{escaped}'>LeftToSolve Fleet</a>...</p></body></html>\n"
        ).encode("utf-8")
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(html_path), flags, 0o600)
        try:
            os.write(fd, doc)
        finally:
            os.close(fd)
        if sys.platform != "win32":
            try:
                os.chmod(html_path, 0o600)
            except OSError:
                if base_dir is None:
                    raise
        return tmp_dir, html_path
    except BaseException:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise


def _find_wslpath() -> str | None:
    cand = Path("/usr/bin/wslpath")
    if cand.is_file():
        return str(cand)
    return _safe_which_no_cwd("wslpath")


def _run_wslpath(flag: str, value: str) -> str | None:
    wslpath_bin = _find_wslpath()
    if not wslpath_bin or not value:
        return None
    try:
        res = subprocess.run(
            [wslpath_bin, flag, value],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        if res.returncode != 0:
            return None
        out = (res.stdout or "").strip()
        return out or None
    except (OSError, subprocess.SubprocessError):
        return None


def _find_wsl_windows_temp_dir() -> Path | None:
    cmd_cand = Path("/mnt/c/Windows/System32/cmd.exe")
    cmd_exe = str(cmd_cand) if cmd_cand.is_file() else _safe_which_no_cwd("cmd.exe")
    if not cmd_exe:
        return None
    try:
        res = subprocess.run(
            [cmd_exe, "/c", "echo", "%LOCALAPPDATA%"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        if res.returncode != 0:
            return None
        win_local = (res.stdout or "").strip().splitlines()
        raw_val = win_local[-1].strip() if win_local else ""
        if not raw_val or raw_val.upper() == "%LOCALAPPDATA%":
            return None
        posix_str = _run_wslpath("-u", raw_val)
        if not posix_str:
            return None
        base_p = Path(posix_str)
        if not base_p.is_dir() or is_link_or_junction(base_p):
            return None
        temp_sub = base_p / "Temp"
        if temp_sub.is_dir() and not is_link_or_junction(temp_sub):
            return temp_sub
        return base_p
    except (OSError, subprocess.SubprocessError):
        return None


def _create_wsl_redirect_file(url: str) -> tuple[Path, str] | None:
    """Create a restricted redirect HTML file reachable from Windows via `wslpath -w`."""
    if not _find_wslpath():
        _report_gui_message("WSL redirect creation skipped: wslpath is unavailable.")
        return None
    base_dir = _find_wsl_windows_temp_dir()
    temp_dir: Path | None = None
    try:
        temp_dir, html_path = _create_redirect_file(url, base_dir=base_dir)
        # If drvfs did not enforce 0700 mode, fall back to a private Linux temp dir mapped via wslpath -w
        if sys.platform != "win32" and base_dir is not None:
            try:
                mode = temp_dir.lstat().st_mode & 0o777
                if mode & 0o077:
                    shutil.rmtree(temp_dir, ignore_errors=True)
                    temp_dir, html_path = _create_redirect_file(url, base_dir=None)
            except OSError:
                pass
        win_path = _run_wslpath("-w", str(html_path))
        if not win_path:
            shutil.rmtree(temp_dir, ignore_errors=True)
            _report_gui_message("WSL redirect creation failed: wslpath -w returned empty path.")
            return None
        uri = PureWindowsPath(win_path).as_uri()
        if not uri.startswith("file://") or "#bootstrap=" in uri:
            shutil.rmtree(temp_dir, ignore_errors=True)
            _report_gui_message("WSL redirect creation produced an invalid file URI.")
            return None
        return temp_dir, uri
    except (OSError, ValueError) as exc:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)
        _report_gui_message(f"WSL redirect creation failed: {sanitize_error_for_client(exc)}")
        return None


def _spawn_browser_proc(cmd: list[str], *, poll_sec: float = 0.25) -> bool:
    """Spawn a detached browser process with a scrubbed environment, detecting immediate exit."""
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
        "env": build_clean_subprocess_env(dict(os.environ)),
    }
    if sys.platform == "win32":
        kwargs.update(
            hidden_subprocess_kwargs(
                extra_flags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            )
        )
    else:
        kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(cmd, **kwargs)
    except OSError:
        return False

    deadline = time.monotonic() + max(0.0, poll_sec)
    rc = proc.poll()
    while rc is None and time.monotonic() < deadline:
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        rc = proc.poll()

    if rc is not None:
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass
        return rc == 0

    def _reap(p: subprocess.Popen[Any]) -> None:
        try:
            p.wait()
        except Exception:
            pass

    threading.Thread(target=_reap, args=(proc,), name="lts-browser-reaper", daemon=True).start()
    return True


def launch_ui_window(
    url: str,
    *,
    prefer_app_window: bool = True,
    use_redirect_file: bool = True,
    on_temp_dir: Callable[[Path], None] | None = None,
) -> tuple[bool, str, Path | None]:
    """Open the local GUI via a mode-`0600` HTML redirect (never placing secrets in browser `argv`).

    Returns `(launched, method, temp_dir_path)`.
    """
    is_wsl = _is_wsl2()
    if is_wsl:
        wsl_redirect = _create_wsl_redirect_file(url) if use_redirect_file else None
        if wsl_redirect is not None:
            wsl_tmp_dir, wsl_target = wsl_redirect
            # Register BEFORE spawn so a fast /api/auth/exchange never races registration
            if on_temp_dir is not None:
                on_temp_dir(wsl_tmp_dir)
            win_bin = _find_wsl_windows_browser()
            if prefer_app_window and win_bin:
                if _spawn_browser_proc([win_bin, f"--app={wsl_target}", "--start-maximized", "--window-size=1600,960"]):
                    return True, f"wsl-app-window ({Path(win_bin).name})", wsl_tmp_dir
            wslview = _safe_which_no_cwd("wslview")
            if wslview and _spawn_browser_proc([wslview, wsl_target]):
                return True, "wslview", wsl_tmp_dir
            if not prefer_app_window and win_bin:
                if _spawn_browser_proc([win_bin, wsl_target]):
                    return True, f"wsl-browser ({Path(win_bin).name})", wsl_tmp_dir
            shutil.rmtree(wsl_tmp_dir, ignore_errors=True)
        elif not use_redirect_file:
            # Explicit opt-out only when caller passes use_redirect_file=False.
            win_bin = _find_wsl_windows_browser()
            if prefer_app_window and win_bin:
                if _spawn_browser_proc([win_bin, f"--app={url}", "--start-maximized", "--window-size=1600,960"]):
                    return True, f"wsl-app-window ({Path(win_bin).name})", None
            wslview = _safe_which_no_cwd("wslview")
            if wslview and _spawn_browser_proc([wslview, url]):
                return True, "wslview", None
            if not prefer_app_window and win_bin:
                if _spawn_browser_proc([win_bin, url]):
                    return True, f"wsl-browser ({Path(win_bin).name})", None
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return False, "manual-url", None

    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False, "manual-url", None

    temp_dir: Path | None = None
    launch_target = url
    if use_redirect_file:
        try:
            temp_dir, html_path = _create_redirect_file(url)
            launch_target = html_path.resolve().as_uri()
            if on_temp_dir is not None:
                on_temp_dir(temp_dir)
        except OSError:
            return False, "manual-url", None

    if prefer_app_window:
        browser_bin = _find_chromium_app_binary()
        if browser_bin:
            if _spawn_browser_proc([browser_bin, f"--app={launch_target}", "--start-maximized", "--window-size=1600,960"]):
                return True, f"app-window ({Path(browser_bin).name})", temp_dir

    # Prefer launching the OS opener directly with a scrubbed environment before webbrowser.open()
    for opener_name in (("open",) if sys.platform == "darwin" else ("xdg-open", "gio") if sys.platform.startswith("linux") else ()):
        opener_bin = _safe_which_no_cwd(opener_name)
        if not opener_bin:
            continue
        opener_cmd = [opener_bin, "open", launch_target] if opener_name == "gio" else [opener_bin, launch_target]
        if _spawn_browser_proc(opener_cmd):
            return True, f"os-opener ({opener_name})", temp_dir

    try:
        if webbrowser.open(launch_target):
            return True, "default-browser", temp_dir
    except Exception:
        pass

    if temp_dir is not None:
        shutil.rmtree(temp_dir, ignore_errors=True)
    return False, "manual-url", None


def _classify_ui_window(title: str, class_name: str, exe_name: str) -> str | None:
    """Classify a top-level desktop window as ``'app'``, ``'tab'``, or ``None``."""
    clean_title = (title or "").strip()
    cls = (class_name or "").strip()
    exe = (exe_name or "").replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    if exe in _CHROMIUM_APP_WINDOW_EXES and cls == "Chrome_WidgetWin_1" and clean_title in _APP_WINDOW_TITLES:
        return "app"
    if exe in _BROWSER_WINDOW_EXES and any(clean_title.startswith(prefix) for prefix in _TAB_TITLE_PREFIXES):
        return "tab"
    return None


def _get_win32_window_apis() -> tuple[Any, Any] | None:
    global _WIN32_WINDOW_APIS
    if sys.platform != "win32":
        return None
    if _WIN32_WINDOW_APIS is not None:
        return _WIN32_WINDOW_APIS
    with _WIN32_WINDOW_APIS_LOCK:
        if _WIN32_WINDOW_APIS is not None:
            return _WIN32_WINDOW_APIS
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        enum_proc_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        user32.EnumWindows.argtypes = [enum_proc_type, wintypes.LPARAM]
        user32.EnumWindows.restype = wintypes.BOOL
        user32.IsWindow.argtypes = [wintypes.HWND]
        user32.IsWindow.restype = wintypes.BOOL
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsWindowVisible.restype = wintypes.BOOL
        user32.IsIconic.argtypes = [wintypes.HWND]
        user32.IsIconic.restype = wintypes.BOOL
        user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
        user32.GetWindowTextLengthW.restype = ctypes.c_int
        user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        user32.GetWindowTextW.restype = ctypes.c_int
        user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        user32.GetClassNameW.restype = ctypes.c_int
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
        user32.ShowWindow.restype = wintypes.BOOL
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = wintypes.HWND
        user32.AllowSetForegroundWindow.argtypes = [wintypes.DWORD]
        user32.AllowSetForegroundWindow.restype = wintypes.BOOL
        user32.AttachThreadInput.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.BOOL]
        user32.AttachThreadInput.restype = wintypes.BOOL
        user32.BringWindowToTop.argtypes = [wintypes.HWND]
        user32.BringWindowToTop.restype = wintypes.BOOL
        user32.SetForegroundWindow.argtypes = [wintypes.HWND]
        user32.SetForegroundWindow.restype = wintypes.BOOL
        user32.SetWindowPos.argtypes = [
            wintypes.HWND,
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.UINT,
        ]
        user32.SetWindowPos.restype = wintypes.BOOL
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.PostMessageW.restype = wintypes.BOOL

        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.GetCurrentThreadId.argtypes = []
        kernel32.GetCurrentThreadId.restype = wintypes.DWORD

        _WIN32_WINDOW_APIS = (user32, kernel32)
        return _WIN32_WINDOW_APIS


def _enum_ui_windows(*, include_tabs: bool = False) -> list[dict[str, Any]]:
    apis = _get_win32_window_apis()
    if apis is None:
        return []
    import ctypes
    from ctypes import wintypes

    user32, kernel32 = apis
    matches: list[dict[str, Any]] = []
    process_query_limited = 0x1000

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def _callback(hwnd: int, _lparam: int) -> bool:
        try:
            is_iconic = bool(user32.IsIconic(hwnd))
            if not user32.IsWindowVisible(hwnd) and not is_iconic:
                return True
            length = int(user32.GetWindowTextLengthW(hwnd))
            if length <= 0:
                return True
            title_buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, title_buf, length + 1)
            title = title_buf.value
            cls_buf = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cls_buf, 256)
            class_name = cls_buf.value
            pid_val = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
            exe_name = ""
            if pid_val.value:
                handle = kernel32.OpenProcess(process_query_limited, False, pid_val.value)
                if handle:
                    try:
                        exe_buf = ctypes.create_unicode_buffer(1024)
                        size = wintypes.DWORD(1024)
                        if kernel32.QueryFullProcessImageNameW(handle, 0, exe_buf, ctypes.byref(size)):
                            exe_name = os.path.basename(exe_buf.value)
                    finally:
                        kernel32.CloseHandle(handle)
            kind = _classify_ui_window(title, class_name, exe_name)
            if kind == "app" or (include_tabs and kind == "tab"):
                matches.append(
                    {
                        "hwnd": int(hwnd),
                        "title": title,
                        "class_name": class_name,
                        "exe_name": exe_name,
                        "pid": int(pid_val.value),
                        "kind": kind,
                        "iconic": is_iconic,
                    }
                )
        except Exception:
            pass
        return True

    try:
        user32.EnumWindows(_callback, 0)
    except Exception:
        return []
    matches.sort(key=lambda item: (0 if item["kind"] == "app" else 1, 1 if item["iconic"] else 0))
    return matches


def _activate_hwnd(hwnd: int) -> bool:
    apis = _get_win32_window_apis()
    if apis is None or not hwnd:
        return False
    import ctypes
    from ctypes import wintypes

    user32, kernel32 = apis
    if not user32.IsWindow(hwnd):
        return False
    sw_show = 5
    sw_restore = 9
    swp_nomove = 0x0002
    swp_nosize = 0x0001
    swp_showwindow = 0x0040
    swp_flags = swp_nomove | swp_nosize | swp_showwindow
    asfw_any = 0xFFFFFFFF

    if user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, sw_restore)
    else:
        user32.ShowWindow(hwnd, sw_show)

    try:
        user32.AllowSetForegroundWindow(asfw_any)
    except Exception:
        pass

    cur_tid = int(kernel32.GetCurrentThreadId())
    target_pid = wintypes.DWORD(0)
    target_tid = int(user32.GetWindowThreadProcessId(hwnd, ctypes.byref(target_pid)))
    fg_hwnd = int(user32.GetForegroundWindow() or 0)
    fg_pid = wintypes.DWORD(0)
    fg_tid = int(user32.GetWindowThreadProcessId(fg_hwnd, ctypes.byref(fg_pid))) if fg_hwnd else 0

    attached: list[int] = []
    try:
        for tid in (fg_tid, target_tid):
            if tid and tid != cur_tid and tid not in attached:
                if user32.AttachThreadInput(cur_tid, tid, True):
                    attached.append(tid)
        user32.BringWindowToTop(hwnd)
        user32.SetForegroundWindow(hwnd)
        if int(user32.GetForegroundWindow() or 0) != int(hwnd):
            user32.SetWindowPos(hwnd, ctypes.c_void_p(-1), 0, 0, 0, 0, swp_flags)
            user32.SetWindowPos(hwnd, ctypes.c_void_p(-2), 0, 0, 0, 0, swp_flags)
            user32.SetForegroundWindow(hwnd)
    finally:
        for tid in reversed(attached):
            try:
                user32.AttachThreadInput(cur_tid, tid, False)
            except Exception:
                pass
    return True


def focus_existing_ui_window(*, include_tabs: bool = True) -> bool:
    """Restore and focus an existing LeftToSolve Fleet desktop window if one is open."""
    if sys.platform != "win32":
        return False
    for entry in _enum_ui_windows(include_tabs=include_tabs):
        if _activate_hwnd(int(entry["hwnd"])):
            return True
    return False


def close_existing_ui_windows() -> int:
    """Send ``WM_CLOSE`` strictly to LeftToSolve Fleet ``--app=`` windows (never multi-tab browsers)."""
    if sys.platform != "win32":
        return 0
    apis = _get_win32_window_apis()
    if apis is None:
        return 0
    user32, _kernel32 = apis
    wm_close = 0x0010
    closed = 0
    for entry in _enum_ui_windows(include_tabs=False):
        try:
            if user32.PostMessageW(int(entry["hwnd"]), wm_close, 0, 0):
                closed += 1
        except Exception:
            pass
    return closed


def _safe_username_token() -> str:
    raw = ""
    try:
        raw = getpass.getuser()
    except Exception:
        raw = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    cleaned = _SAFE_USER_RE.sub("_", str(raw or "").strip()).strip("._-")
    return cleaned[:48] or "user"


def _norm_ws_key(workspace_root: Path) -> str:
    return os.path.normcase(os.path.normpath(str(workspace_root.resolve())))


def _safe_pid(rec: dict[str, Any] | None) -> int:
    if not isinstance(rec, dict):
        return 0
    raw = rec.get("pid")
    if isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        return raw if raw > 0 else 0
    if isinstance(raw, str):
        s = raw.strip()
        if s.isascii() and s.isdigit():
            val = int(s)
            return val if val > 0 else 0
    return 0


def _instance_dir() -> Path:
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            return Path(local_app) / "LeftToSolve-Fleet" / "ui"
        return Path(tempfile.gettempdir()) / f"lts_fleet_ui_{_safe_username_token()}"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "LeftToSolve-Fleet" / "ui"
    xdg_rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_rt:
        cand = Path(xdg_rt)
        try:
            if cand.is_absolute() and cand.is_dir() and not is_link_or_junction(cand):
                st = cand.lstat()
                if (not hasattr(os, "getuid") or st.st_uid == os.getuid()) and ((st.st_mode & 0o077) == 0):
                    return cand / "lefttosolve-fleet" / "ui"
        except OSError:
            pass
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    if xdg_state and Path(xdg_state).is_absolute():
        return Path(xdg_state) / "lefttosolve-fleet" / "ui"
    return Path.home() / ".local" / "state" / "lefttosolve-fleet" / "ui"


def _instance_digest(workspace_root: Path) -> str:
    return hashlib.sha256(_norm_ws_key(workspace_root).encode("utf-8")).hexdigest()[:16]


def _instance_record_path(workspace_root: Path) -> Path:
    return _instance_dir() / f"{_instance_digest(workspace_root)}.json"


def _instance_lock_path(workspace_root: Path) -> Path:
    return _instance_dir() / f"{_instance_digest(workspace_root)}.lock"


def _apply_win_private_acl(inst_dir: Path, *, force: bool = False) -> bool:
    if sys.platform != "win32":
        return False
    if not force and os.environ.get("LOCALAPPDATA", "").strip():
        return False
    sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
    icacls = Path(sys_root) / "System32" / "icacls.exe"
    if not icacls.is_file():
        return False
    user = (os.environ.get("USERNAME") or "").strip()
    domain = (os.environ.get("USERDOMAIN") or "").strip()
    principal = f"{domain}\\{user}" if domain and user else user
    if not principal:
        return False
    try:
        proc = subprocess.run(
            [str(icacls), str(inst_dir), "/inheritance:r", "/grant:r", f"{principal}:(OI)(CI)F"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _ensure_private_instance_dir() -> Path | None:
    using_win_temp_fallback = sys.platform == "win32" and not os.environ.get("LOCALAPPDATA", "").strip()
    inst_dir = _instance_dir()
    try:
        if is_link_or_junction(inst_dir):
            return None
        inst_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if is_link_or_junction(inst_dir):
            return None
        if sys.platform != "win32":
            st = inst_dir.lstat()
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                return None
            os.chmod(inst_dir, 0o700)
        elif using_win_temp_fallback and not _apply_win_private_acl(inst_dir):
            return None
        return inst_dir
    except OSError:
        return None


_GUI_LOG_LOCK = threading.Lock()
_GUI_LOGGING_CONFIGURED = False


def _gui_error_log_path() -> Path | None:
    inst_dir = _ensure_private_instance_dir()
    if inst_dir is not None:
        return inst_dir / "gui.log"
    try:
        fallback = Path(tempfile.gettempdir()) / f"lts_fleet_gui_{_safe_username_token()}.log"
        if not is_link_or_junction(fallback):
            return fallback
    except OSError:
        pass
    return None


def _append_rotating_gui_log(safe_msg: str) -> None:
    log_path = _gui_error_log_path()
    if log_path is None or is_link_or_junction(log_path):
        return
    with _GUI_LOG_LOCK:
        try:
            ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            entry = f"[{ts}] {safe_msg}\n".encode("utf-8", errors="replace")
            cur_size = log_path.stat().st_size if log_path.is_file() else 0
            if cur_size >= _GUI_ERROR_LOG_MAX_BYTES:
                rot_path = log_path.with_name(f"{log_path.name}.1")
                if not is_link_or_junction(rot_path):
                    try:
                        replace_with_retry(log_path, rot_path)
                    except OSError:
                        pass
            flags = os.O_CREAT | os.O_WRONLY | os.O_APPEND
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(str(log_path), flags, 0o600)
            try:
                os.write(fd, entry)
            finally:
                os.close(fd)
        except OSError:
            pass


class _RotatingGuiLogHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            _append_rotating_gui_log(sanitize_error_for_client(msg, max_len=400))
        except Exception:
            pass


def _ensure_gui_stdlib_logging() -> None:
    global _GUI_LOGGING_CONFIGURED
    if _GUI_LOGGING_CONFIGURED or sys.stderr is not None:
        return
    with _GUI_LOG_LOCK:
        if _GUI_LOGGING_CONFIGURED:
            return
        _GUI_LOGGING_CONFIGURED = True
        root_logger = logging.getLogger("lts_fleet")
        if not root_logger.handlers:
            handler = _RotatingGuiLogHandler(level=logging.WARNING)
            handler.setFormatter(logging.Formatter("%(name)s: %(message)s"))
            root_logger.addHandler(handler)
            if root_logger.level == logging.NOTSET or root_logger.level > logging.WARNING:
                root_logger.setLevel(logging.WARNING)


def _report_gui_message(
    message: str,
    *,
    server: "FleetGuiServer | None" = None,
    tray: Any | None = None,
    title: str = "LeftToSolve Fleet",
) -> None:
    safe_msg = sanitize_error_for_client(message, max_len=400)
    if not safe_msg:
        return
    wrote_stderr = False
    stderr_obj = sys.stderr
    if stderr_obj is not None:
        try:
            stderr_obj.write(f"[lts-fleet ui] {safe_msg}\n")
            stderr_obj.flush()
            wrote_stderr = True
        except Exception:
            wrote_stderr = False
    if not wrote_stderr:
        _append_rotating_gui_log(safe_msg)
    if tray is not None and (server is None or getattr(server, "tray_active", False)):
        notify_fn = getattr(tray, "notify", None) or getattr(tray, "_queue_balloon", None)
        if callable(notify_fn):
            try:
                notify_fn(title, safe_msg, error=True)
            except Exception:
                pass


def _read_instance_record(record_path: Path) -> dict[str, Any] | None:
    try:
        if is_link_or_junction(record_path) or not record_path.is_file():
            return None
        st = record_path.lstat()
        if sys.platform != "win32" and hasattr(os, "getuid"):
            if st.st_uid != os.getuid():
                return None
        if st.st_size > _MAX_REUSE_RESPONSE_BYTES:
            return None
        data = json.loads(
            record_path.read_text(encoding="utf-8"),
            parse_constant=_reject_json_constant,
        )
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, json.JSONDecodeError):
        return None


def _instance_owner_is_verified_alive(rec: dict[str, Any] | None) -> bool:
    """Strictly verify a GUI instance record owner without treating ACCESS_DENIED as alive.

    Also supports in-process/parent probes where `lock_owner_is_alive(..., require_verified_identity=True)`
    rejects `os.getpid()`/`os.getppid()` via `is_protected_pid()`.
    """
    if not isinstance(rec, dict):
        return False
    pid = _safe_pid(rec)
    if pid <= 1:
        return False
    if pid == os.getpid() or pid == os.getppid():
        rec_boot = str(rec.get("boot_id") or "").strip()
        cur_boot = host_boot_id()
        if rec_boot and cur_boot and not boot_id_matches(rec_boot, cur_boot):
            return False
        if cur_boot and not rec_boot:
            return False
        rec_start = str(rec.get("proc_start") or "").strip()
        if not rec_start:
            return False
        if not pid_is_alive(pid, treat_permission_error_alive=False):
            return False
        cur_start = process_start_id(pid)
        return bool(cur_start and cur_start == rec_start)
    return lock_owner_is_alive(rec, require_verified_identity=True)


def _write_instance_record_locked(
    workspace_root: Path,
    server: "FleetGuiServer",
    inst_dir: Path,
) -> Path | None:
    record_path = inst_dir / f"{_instance_digest(workspace_root)}.json"
    existing = _read_instance_record(record_path)
    if (
        existing is not None
        and _safe_pid(existing) != os.getpid()
        and _instance_owner_is_verified_alive(existing)
    ):
        # Preserve an already-live verified instance record for this workspace.
        return None

    payload = (
        json.dumps(
            {
                "pid": os.getpid(),
                "boot_id": host_boot_id(),
                "proc_start": process_start_id(os.getpid()),
                "instance_id": server.instance_id,
                "workspace_root": str(workspace_root.resolve()),
                "host": server.bound_host,
                "port": server.bound_port,
                "base_url": server.base_url,
                "relaunch_secret": server.relaunch_secret,
            },
            separators=(",", ":"),
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")

    tmp = inst_dir / f".{record_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    try:
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(tmp), flags, 0o600)
        try:
            os.write(fd, payload)
            try:
                os.fsync(fd)
            except OSError:
                pass
        finally:
            os.close(fd)
        if sys.platform != "win32":
            os.chmod(tmp, 0o600)
        replace_with_retry(tmp, record_path)
        return record_path
    except OSError as exc:
        _report_gui_message(f"Failed to write GUI instance record: {sanitize_error_for_client(exc)}")
        tmp.unlink(missing_ok=True)
        return None


def _write_instance_record(
    workspace_root: Path,
    server: "FleetGuiServer",
    *,
    _lock_held: bool = False,
) -> Path | None:
    inst_dir = _ensure_private_instance_dir()
    if inst_dir is None:
        return None
    if _lock_held:
        return _write_instance_record_locked(workspace_root, server, inst_dir)
    lock_path = inst_dir / f"{_instance_digest(workspace_root)}.lock"
    try:
        with file_lock(lock_path, timeout_sec=5.0) as acquired:
            if not acquired:
                return None
            return _write_instance_record_locked(workspace_root, server, inst_dir)
    except (OSError, ValueError):
        return None


def _remove_instance_record(
    record_path: Path | None,
    relaunch_secret: str,
    *,
    _lock_held: bool = False,
) -> None:
    if record_path is None:
        return

    def _unlink_if_owned() -> None:
        cur = _read_instance_record(record_path)
        if cur is None:
            return
        if _safe_pid(cur) != os.getpid():
            return
        if not secrets.compare_digest(str(cur.get("relaunch_secret") or ""), relaunch_secret):
            return
        record_path.unlink(missing_ok=True)

    try:
        if _lock_held:
            _unlink_if_owned()
            return
        lock_path = record_path.with_suffix(".lock")
        with file_lock(lock_path, timeout_sec=5.0) as got:
            if not got:
                _report_gui_message(f"Timed out locking {lock_path.name} to remove GUI instance record.")
                return
            _unlink_if_owned()
    except (OSError, ValueError) as exc:
        _report_gui_message(f"Failed to remove GUI instance record: {sanitize_error_for_client(exc)}")


def _read_http_response_capped(resp: http.client.HTTPResponse, max_bytes: int) -> bytes | None:
    raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        return None
    return raw


def _has_other_live_gui_instance(workspace_root: Path) -> bool:
    """Return True if another workspace has a verified-alive GUI instance record."""
    inst_dir = _instance_dir()
    try:
        if is_link_or_junction(inst_dir) or not inst_dir.is_dir():
            return False
        cur_ws_key = _norm_ws_key(workspace_root)
        for rec_path in inst_dir.glob("*.json"):
            rec = _read_instance_record(rec_path)
            if rec is None:
                continue
            pid = _safe_pid(rec)
            if pid <= 1 or pid == os.getpid():
                continue
            rec_ws = str(rec.get("workspace_root") or "").strip()
            if not rec_ws:
                continue
            try:
                if _norm_ws_key(Path(rec_ws)) == cur_ws_key:
                    continue
            except OSError:
                continue
            if _instance_owner_is_verified_alive(rec):
                return True
    except OSError:
        return False
    return False


def _instance_ui_launch_grace_remaining(base_url: str) -> float:
    """Query `/api/health` on an existing loopback GUI server for remaining UI launch grace time."""
    try:
        parsed = urlparse(base_url)
        if parsed.scheme != "http":
            return 0.0
        hostname = (parsed.hostname or "").strip().lower().strip("[]")
        if hostname not in _LOOPBACK_HOSTS:
            return 0.0
        port = parsed.port
        if port is None or port < 1 or port > 65535:
            return 0.0
        conn = http.client.HTTPConnection(hostname, port, timeout=0.5)
        try:
            conn.request("GET", "/api/health")
            resp = conn.getresponse()
            raw = _read_http_response_capped(resp, _MAX_REUSE_RESPONSE_BYTES)
            if raw is None or resp.status != HTTPStatus.OK:
                return 0.0
            health_data = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
            if not isinstance(health_data, dict) or not health_data.get("ui_launching"):
                return 0.0
            raw_rem = health_data.get("ui_launch_grace_remaining_sec")
            rem = _REOPEN_LAUNCH_GRACE_SEC if raw_rem is None else float(raw_rem)
            return min(_REOPEN_LAUNCH_GRACE_SEC, max(0.0, rem))
        finally:
            try:
                conn.close()
            except Exception:
                pass
    except Exception:
        return 0.0


def _probe_existing_instance_info(
    workspace_root: Path,
    *,
    mint_relaunch: bool = True,
) -> tuple[str | None, str | None, bool]:
    """Check if a healthy verified GUI server serves `workspace_root`.

    Returns `(base_url, relaunch_url, has_live_ui)`. `relaunch_url` is populated only when
    `mint_relaunch=True` and `/api/auth/relaunch` succeeds.
    """
    record_path = _instance_record_path(workspace_root)
    rec = _read_instance_record(record_path)
    if rec is None:
        return None, None, False

    if not _instance_owner_is_verified_alive(rec):
        try:
            record_path.unlink(missing_ok=True)
        except OSError:
            pass
        return None, None, False

    rec_ws = str(rec.get("workspace_root") or "").strip()
    if not rec_ws:
        return None, None, False
    try:
        if _norm_ws_key(Path(rec_ws)) != _norm_ws_key(workspace_root):
            return None, None, False
    except OSError:
        return None, None, False

    raw_host = str(rec.get("host") or "").strip().lower().strip("[]")
    if raw_host not in _LOOPBACK_HOSTS:
        return None, None, False
    try:
        rec_port = int(rec.get("port") or 0)
    except (TypeError, ValueError):
        return None, None, False
    if rec_port < 1 or rec_port > 65535:
        return None, None, False
    relaunch_secret = str(rec.get("relaunch_secret") or "").strip()
    rec_inst_id = str(rec.get("instance_id") or "").strip()
    if not relaunch_secret or not rec_inst_id:
        return None, None, False

    host_disp = f"[{raw_host}]" if ":" in raw_host else raw_host
    base_url = f"http://{host_disp}:{rec_port}"
    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection(raw_host, rec_port, timeout=2.0)
        conn.request("GET", "/api/health")
        health_resp = conn.getresponse()
        health_raw = _read_http_response_capped(health_resp, _MAX_REUSE_RESPONSE_BYTES)
        if health_raw is None or health_resp.status != HTTPStatus.OK:
            return base_url, None, True
        health_data = json.loads(health_raw.decode("utf-8"), parse_constant=_reject_json_constant)
        if not isinstance(health_data, dict) or not health_data.get("ok"):
            return base_url, None, True
        resp_inst_id = str(health_data.get("instance_id") or "").strip()
        if not resp_inst_id or not secrets.compare_digest(resp_inst_id, rec_inst_id):
            return None, None, False
        has_live_ui = bool(
            health_data.get("tray_active")
            or health_data.get("ui_active")
            or health_data.get("ui_launching")
            or health_data.get("ui_managed")
        )

        if not mint_relaunch:
            return base_url, None, has_live_ui

        req_body = json.dumps(
            {
                "relaunch_secret": relaunch_secret,
                "workspace_root": str(workspace_root.resolve()),
            },
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        if health_resp.will_close:
            conn.close()
            conn = http.client.HTTPConnection(raw_host, rec_port, timeout=2.0)
        try:
            conn.request(
                "POST",
                "/api/auth/relaunch",
                body=req_body,
                headers={"Content-Type": "application/json"},
            )
            rel_resp = conn.getresponse()
        except (http.client.RemoteDisconnected, http.client.CannotSendRequest, ConnectionResetError, BrokenPipeError):
            conn.close()
            conn = http.client.HTTPConnection(raw_host, rec_port, timeout=2.0)
            conn.request(
                "POST",
                "/api/auth/relaunch",
                body=req_body,
                headers={"Content-Type": "application/json"},
            )
            rel_resp = conn.getresponse()
        rel_raw = _read_http_response_capped(rel_resp, _MAX_REUSE_RESPONSE_BYTES)
        if rel_resp.status in (HTTPStatus.CONFLICT, HTTPStatus.UNAUTHORIZED):
            return None, None, False
        if rel_raw is None or rel_resp.status != HTTPStatus.OK:
            return base_url, None, has_live_ui
        rel_data = json.loads(rel_raw.decode("utf-8"), parse_constant=_reject_json_constant)
        if not isinstance(rel_data, dict) or not rel_data.get("ok"):
            return base_url, None, has_live_ui
        nonce = str(rel_data.get("bootstrap_token") or "").strip()
        if not nonce:
            return base_url, None, has_live_ui
        return base_url, f"{base_url}/#bootstrap={nonce}", has_live_ui
    except Exception as exc:
        _report_gui_message(
            f"Existing GUI instance probe failed ({type(exc).__name__}): {sanitize_error_for_client(exc)}"
        )
        # Owner process was verified alive; refuse spawning a duplicate untracked server
        return base_url, None, True
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _probe_existing_instance(
    workspace_root: Path,
    *,
    mint_relaunch: bool = True,
) -> tuple[str | None, str | None]:
    """Check if a healthy verified GUI server serves `workspace_root`.

    Returns `(base_url, relaunch_url)`. `relaunch_url` is populated only when
    `mint_relaunch=True` and `/api/auth/relaunch` succeeds.
    """
    base_url, relaunch_url, _has_live_ui = _probe_existing_instance_info(
        workspace_root,
        mint_relaunch=mint_relaunch,
    )
    return base_url, relaunch_url


def _try_reuse_existing_instance(workspace_root: Path) -> str | None:
    """If a healthy GUI server already serves `workspace_root`, mint a fresh bootstrap URL and return it."""
    _base_url, relaunch_url = _probe_existing_instance(workspace_root, mint_relaunch=True)
    return relaunch_url


class FleetGuiServer(ThreadingHTTPServer):
    """Loopback ThreadingHTTPServer carrying `FleetService`, session auth, and concurrency bounds."""

    daemon_threads = True
    allow_reuse_address = sys.platform != "win32"

    def __init__(
        self,
        server_address: tuple[str, int],
        service: FleetService,
        *,
        auth_token: str | None = None,
        verbose: bool = False,
    ):
        raw_host, raw_port = server_address
        clean_host = _normalize_loopback_host(str(raw_host) if raw_host is not None else "127.0.0.1")
        port_int = int(raw_port)
        if port_int < 0 or port_int > 65535:
            raise ValueError(f"Invalid port {port_int}: must be 0..65535.")

        self._requested_host = clean_host
        self.address_family = socket.AF_INET6 if ":" in clean_host else socket.AF_INET
        self.service = service
        self.auth_token = auth_token or secrets.token_urlsafe(32)
        self.relaunch_secret = secrets.token_urlsafe(24)
        self.instance_id = secrets.token_hex(16)
        self._bootstrap_lock = threading.Lock()
        self._bootstrap_tokens: dict[str, float] = {}
        self.bootstrap_token = self.mint_bootstrap_token(ttl_sec=_BOOTSTRAP_TTL_SEC)
        self._conn_sem = threading.BoundedSemaphore(_MAX_CONCURRENT_CONNECTIONS)
        self.stop_event = threading.Event()
        self._serving_event = threading.Event()
        self._cleanup_lock = threading.Lock()
        self._redirect_dirs: list[tuple[Path, float]] = []
        self._static_cache_lock = threading.Lock()
        self._static_cache: dict[str, tuple[tuple[str, int, int], bytes, str]] = {}
        self._closed = False
        self._managed_by_run_loop = False
        self._allow_multiple = False
        self._close_ui_on_shutdown = False
        self._ui_windows_closed = False
        self._serving = False
        self._shutdown_dispatched = False
        self.verbose = verbose
        self.tray_active: bool = False
        self.tray_error: str = ""
        self._last_ui_activity_ts: float = 0.0
        self._ui_window_managed: bool = False
        self._last_ui_launch_ts: float = 0.0
        self._ui_state_lock = threading.Lock()
        self._ui_client_ever_connected: bool = False
        self._launched_app_window: bool = False
        self._live_ui_tabs: dict[str, float] = {}
        self._window_close_deadline: float = 0.0
        self._window_absent_since: float = 0.0
        self._bg_notice_shown_for_close: bool = False
        self.on_workspace_changed: Callable[[Path], None] | None = None
        self.web_dir = _WEB_DIR
        super().__init__((clean_host, port_int), _FleetGuiHandler)

    def mark_ui_activity(self, *, tab_id: str = "", connected: bool = False) -> None:
        now = time.monotonic()
        self._last_ui_activity_ts = now
        with self._ui_state_lock:
            if connected:
                self._ui_client_ever_connected = True
            self._window_close_deadline = 0.0
            self._window_absent_since = 0.0
            self._bg_notice_shown_for_close = False
            stale = [tid for tid, ts in self._live_ui_tabs.items() if (now - ts) > _LIVE_TAB_TTL_SEC]
            for tid in stale:
                self._live_ui_tabs.pop(tid, None)
            if tab_id:
                self._live_ui_tabs[tab_id] = now

    def note_ui_client_closing(
        self,
        *,
        tab_id: str = "",
        grace_sec: float = _WINDOW_CLOSE_RELOAD_GRACE_SEC,
    ) -> None:
        with self._ui_state_lock:
            now = time.monotonic()
            stale = [tid for tid, ts in self._live_ui_tabs.items() if (now - ts) > _LIVE_TAB_TTL_SEC]
            for tid in stale:
                self._live_ui_tabs.pop(tid, None)
            if tab_id:
                self._live_ui_tabs.pop(tab_id, None)
            if not self._live_ui_tabs:
                self._window_close_deadline = now + max(0.25, float(grace_sec))

    def clear_window_close_pending(self) -> None:
        with self._ui_state_lock:
            self._window_close_deadline = 0.0
            self._window_absent_since = 0.0

    def get_window_close_deadline(self) -> float:
        with self._ui_state_lock:
            return self._window_close_deadline

    def mark_ui_launch(self, active: bool = True) -> None:
        self._last_ui_launch_ts = time.monotonic() if active else 0.0

    def ui_launch_grace_remaining(self, ttl_sec: float = _REOPEN_LAUNCH_GRACE_SEC) -> float:
        last_ts = self._last_ui_launch_ts
        if last_ts <= 0.0:
            return 0.0
        return max(0.0, float(ttl_sec) - (time.monotonic() - last_ts))

    def has_recent_ui_client(self, ttl_sec: float = _UI_CLIENT_ACTIVE_TTL_SEC) -> bool:
        last_ts = self._last_ui_activity_ts
        return last_ts > 0.0 and (time.monotonic() - last_ts) <= max(1.0, float(ttl_sec))

    def notify_workspace_changed(self, workspace_root: Path) -> None:
        cb = self.on_workspace_changed
        if callable(cb):
            cb(workspace_root)

    def server_bind(self) -> None:
        """Bind loopback socket directly without slow reverse-DNS, enforcing exclusive bind on Windows."""
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        self._serving = True
        self._serving_event.set()
        try:
            super().serve_forever(poll_interval=poll_interval)
        finally:
            self._serving = False
            self._serving_event.clear()

    def _reject_busy_connection(self, request: Any) -> None:
        body = (
            json.dumps(
                {"ok": False, "error": "Server busy: too many concurrent connections."},
                separators=(",", ":"),
                allow_nan=False,
            )
            + "\n"
        ).encode("utf-8")
        raw_resp = (
            "HTTP/1.1 503 Service Unavailable\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "X-Frame-Options: DENY\r\n"
            "Referrer-Policy: no-referrer\r\n"
            f"Content-Security-Policy: {_CSP_HEADER}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii") + body
        try:
            request.settimeout(0.05)
            request.sendall(raw_resp)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc_type, exc_val, _tb = sys.exc_info()
        if exc_type is not None and issubclass(
            exc_type, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout)
        ):
            return
        _report_gui_message(
            f"Server handler error ({exc_type.__name__ if exc_type else 'Error'}): {sanitize_error_for_client(exc_val)}",
            server=self,
        )

    def get_cached_static_asset(self, fpath: Path) -> tuple[bytes, str, int]:
        """Return `(content_bytes, etag, size)` cached by `(path, st_size, st_mtime_ns)`."""
        st = fpath.stat()
        key = os.path.normcase(str(fpath))
        sig = (key, int(st.st_size), int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))))
        with self._static_cache_lock:
            hit = self._static_cache.get(key)
            if hit is not None and hit[0] == sig:
                return hit[1], hit[2], sig[1]
        data = fpath.read_bytes()
        etag = f'"{hashlib.sha256(data).hexdigest()[:20]}"'
        with self._static_cache_lock:
            self._static_cache[key] = (sig, data, etag)
        return data, etag, len(data)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            self._reject_busy_connection(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conn_sem.release()
            self.shutdown_request(request)
            raise

    def mint_bootstrap_token(self, ttl_sec: float = _BOOTSTRAP_TTL_SEC) -> str:
        """Mint a fresh short-lived single-use bootstrap nonce distinct from `auth_token`."""
        now = time.monotonic()
        ttl = max(1.0, float(ttl_sec))
        with self._bootstrap_lock:
            expired = [k for k, exp in self._bootstrap_tokens.items() if exp <= now]
            for k in expired:
                self._bootstrap_tokens.pop(k, None)
            while len(self._bootstrap_tokens) >= _MAX_PENDING_BOOTSTRAP_TOKENS:
                oldest = next(iter(self._bootstrap_tokens))
                self._bootstrap_tokens.pop(oldest, None)
            nonce = secrets.token_urlsafe(32)
            while secrets.compare_digest(nonce, self.auth_token) or nonce in self._bootstrap_tokens:
                nonce = secrets.token_urlsafe(32)
            self._bootstrap_tokens[nonce] = now + ttl
            return nonce

    def redeem_bootstrap_token(self, nonce: str) -> str | None:
        """Atomically consume a valid unexpired bootstrap nonce and return `auth_token`."""
        if not isinstance(nonce, str):
            return None
        cand = nonce.strip()
        if not cand:
            return None
        now = time.monotonic()
        with self._bootstrap_lock:
            matched_key: str | None = None
            for stored in list(self._bootstrap_tokens):
                if secrets.compare_digest(stored, cand):
                    matched_key = stored
                    break
            if matched_key is None:
                return None
            exp = self._bootstrap_tokens.pop(matched_key)
            if exp < now:
                return None
            return self.auth_token

    def register_redirect_dir(self, tmp_dir: Path) -> None:
        remove_now = False
        with self._cleanup_lock:
            if self._closed:
                remove_now = True
            elif all(d != tmp_dir for d, _ts in self._redirect_dirs):
                self._redirect_dirs.append((tmp_dir, time.monotonic()))
        if remove_now:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def cleanup_redirect_dirs(self, *, final: bool = False) -> None:
        now = time.monotonic()
        to_remove: list[Path] = []
        with self._cleanup_lock:
            if final:
                self._closed = True
                to_remove = [d for d, _ts in self._redirect_dirs]
                self._redirect_dirs.clear()
            else:
                keep: list[tuple[Path, float]] = []
                for d, ts in self._redirect_dirs:
                    if (now - ts) >= _REDIRECT_GRACE_SEC:
                        to_remove.append(d)
                    else:
                        keep.append((d, ts))
                self._redirect_dirs = keep
        for d in to_remove:
            shutil.rmtree(d, ignore_errors=True)

    def close_ui_windows_once(self) -> int:
        with self._cleanup_lock:
            if self._ui_windows_closed:
                return 0
            self._ui_windows_closed = True
        try:
            return close_existing_ui_windows()
        except Exception:
            return 0

    def request_shutdown(self) -> None:
        """Signal the GUI server to stop cleanly."""
        self.stop_event.set()
        if not self._managed_by_run_loop and self._serving:
            with self._cleanup_lock:
                if self._shutdown_dispatched:
                    return
                self._shutdown_dispatched = True
            threading.Thread(target=self.shutdown, name="lts-gui-shutdown", daemon=True).start()

    @property
    def bound_host(self) -> str:
        return str(self.server_address[0])

    @property
    def bound_port(self) -> int:
        return int(self.server_address[1])

    @property
    def base_url(self) -> str:
        host_display = f"[{self.bound_host}]" if ":" in self.bound_host else self.bound_host
        return f"http://{host_display}:{self.bound_port}"

    @property
    def bootstrap_url(self) -> str:
        return f"{self.base_url}/#bootstrap={self.bootstrap_token}"

    def allowed_hosts(self) -> set[str]:
        p = self.bound_port
        bh = self.bound_host.strip().lower().strip("[]")
        host_token = f"[{bh}]" if ":" in bh else bh
        hosts: set[str] = {f"{host_token}:{p}"}
        if p == 80:
            hosts.add(host_token)
        if self._requested_host == "localhost":
            hosts.add(f"localhost:{p}")
            if p == 80:
                hosts.add("localhost")
        return hosts

    def allowed_origins(self) -> set[str]:
        return {f"http://{h}" for h in self.allowed_hosts()}


def _sanitize_error_fields(res: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(res, dict):
        return res
    out = dict(res)
    for key in ("error", "error_summary", "message"):
        if key in out and isinstance(out[key], str) and out[key]:
            out[key] = sanitize_error_for_client(out[key], max_len=400)
    if "preview" in out and isinstance(out["preview"], str) and out["preview"]:
        out["preview"] = redact_text_secrets(out["preview"])
    for list_key in ("errors", "warnings"):
        items = out.get(list_key)
        if isinstance(items, list):
            cleaned: list[Any] = []
            for item in items:
                if isinstance(item, str):
                    cleaned.append(sanitize_error_for_client(item, max_len=400) if item else item)
                elif isinstance(item, dict):
                    item_copy = dict(item)
                    for subkey in ("error", "message"):
                        val = item_copy.get(subkey)
                        if isinstance(val, str) and val:
                            item_copy[subkey] = sanitize_error_for_client(val, max_len=400)
                    cleaned.append(item_copy)
                else:
                    cleaned.append(item)
            out[list_key] = cleaned
    return out


def _fn_accepts_kwarg(fn: Any, kwarg: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    return any(
        p.name == kwarg or p.kind == inspect.Parameter.VAR_KEYWORD
        for p in sig.parameters.values()
    )


def _stop_all_fleet_processes(service: Any, *, timeout_sec: float = 10.0) -> dict[str, Any]:
    """Stop all managed daemons, CLI overseers, and CLI pool workers cleanly."""
    errors: list[str] = []
    handled_overseers = False
    handled_pools = False
    res_out: dict[str, Any] = {"ok": True}
    stop_fn = getattr(service, "stop_daemons", None)
    if callable(stop_fn):
        kwargs: dict[str, Any] = {"only": "all", "timeout_sec": timeout_sec}
        if _fn_accepts_kwarg(stop_fn, "include_overseers"):
            kwargs["include_overseers"] = True
        if _fn_accepts_kwarg(stop_fn, "include_pools"):
            kwargs["include_pools"] = True
        try:
            res = stop_fn(**kwargs)
            if isinstance(res, dict):
                res_out = dict(res)
                if "overseers" in res:
                    handled_overseers = True
                if "pools" in res:
                    handled_pools = True
                if res.get("ok") is False:
                    err = str(
                        res.get("error")
                        or res.get("error_summary")
                        or "One or more services failed to stop."
                    ).strip()
                    if err:
                        errors.append(sanitize_error_for_client(err, max_len=240))
        except Exception as exc:
            errors.append(
                sanitize_error_for_client(exc, max_len=240)
                or "Failed to stop fleet processes."
            )

    if not handled_pools and not _fn_accepts_kwarg(stop_fn, "include_pools"):
        p_fn = getattr(service, "stop_pool", None)
        if callable(p_fn):
            try:
                p_res = p_fn(pool_name="", timeout_sec=timeout_sec)
                if isinstance(p_res, dict):
                    res_out["pools"] = p_res
                    if p_res.get("ok") is False:
                        p_err = str(
                            p_res.get("error")
                            or p_res.get("error_summary")
                            or "One or more CLI pool workers failed to stop."
                        ).strip()
                        errors.append(sanitize_error_for_client(p_err, max_len=240))
            except Exception as exc:
                errors.append(
                    sanitize_error_for_client(exc, max_len=240)
                    or "Failed to stop CLI pool workers."
                )

    if not handled_overseers and not _fn_accepts_kwarg(stop_fn, "include_overseers"):
        o_fn = getattr(service, "stop_overseers", None)
        if callable(o_fn):
            try:
                o_res = o_fn(harness="", timeout_sec=timeout_sec)
                if isinstance(o_res, dict):
                    res_out["overseers"] = o_res
                    if o_res.get("ok") is False:
                        o_err = str(
                            o_res.get("error")
                            or o_res.get("error_summary")
                            or "One or more CLI overseers failed to stop."
                        ).strip()
                        errors.append(sanitize_error_for_client(o_err, max_len=240))
            except Exception as exc:
                errors.append(
                    sanitize_error_for_client(exc, max_len=240)
                    or "Failed to stop CLI overseers."
                )

    if errors:
        combined = sanitize_error_for_client("; ".join(errors), max_len=240)
        res_out["ok"] = False
        res_out["error"] = combined
        res_out["error_summary"] = combined
    return res_out


def _ws_call(
    svc: FleetService,
    method_name: str,
    ws_hdr: str,
    *args: Any,
    hold_lock_fallback: bool = True,
    **kwargs: Any,
) -> Any:
    """Invoke a `FleetService` method with `X-LTS-Workspace` checked under the service lock."""
    fn = getattr(svc, method_name)
    if ws_hdr and _fn_accepts_kwarg(fn, "expected_workspace"):
        return fn(*args, expected_workspace=ws_hdr, **kwargs)
    if not ws_hdr:
        return fn(*args, **kwargs)
    svc_lock = getattr(svc, "_lock", None)
    lock_ctx = svc_lock if svc_lock is not None else contextlib.nullcontext()
    if hold_lock_fallback:
        with lock_ctx:
            svc.assert_workspace(ws_hdr)
            return fn(*args, **kwargs)
    with lock_ctx:
        svc.assert_workspace(ws_hdr)
    return fn(*args, **kwargs)


class _FleetGuiHandler(BaseHTTPRequestHandler):
    server: FleetGuiServer  # type: ignore[assignment]
    protocol_version = "HTTP/1.1"
    timeout = _HEADER_READ_TIMEOUT_SEC

    def setup(self) -> None:
        super().setup()
        self._requests_served = 0

    def handle_one_request(self) -> None:
        self._header_deadline = time.monotonic() + _HEADER_READ_TIMEOUT_SEC
        try:
            self.connection.settimeout(_HEADER_READ_TIMEOUT_SEC)
        except OSError:
            self.close_connection = True
            return
        self._requests_served = getattr(self, "_requests_served", 0) + 1
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout, OSError):
            self.close_connection = True
            return
        if self._requests_served >= _MAX_KEEP_ALIVE_REQUESTS:
            self.close_connection = True

    def log_message(self, format: str, *args: Any) -> None:
        if getattr(self.server, "verbose", False) and sys.stderr is not None:
            super().log_message(format, *args)

    def _decode_workspace_header(self) -> str:
        raw = (self.headers.get("X-LTS-Workspace") or "").strip()
        if not raw:
            return ""
        decoded = unquote(raw).strip()
        if "\x00" in decoded:
            raise ValueError("Invalid X-LTS-Workspace header.")
        return decoded

    def _common_headers(self, *, content_type: str, content_length: int, extra: dict[str, str] | None = None) -> None:
        hdr_extra = dict(extra or {})
        cache_ctrl = hdr_extra.pop("Cache-Control", "no-store")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_length))
        self.send_header("Cache-Control", cache_ctrl)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", _CSP_HEADER)
        for k, v in hdr_extra.items():
            self.send_header(k, v)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
        close_connection: bool = False,
        content_length_override: int | None = None,
    ) -> None:
        hdrs = dict(extra_headers or {})
        limit_reached = getattr(self, "_requests_served", 0) >= _MAX_KEEP_ALIVE_REQUESTS
        if close_connection or self.close_connection or limit_reached:
            self.close_connection = True
            hdrs.setdefault("Connection", "close")
        eff_len = len(body) if content_length_override is None else int(content_length_override)
        try:
            self.send_response(status)
            self._common_headers(content_type=content_type, content_length=eff_len, extra=hdrs)
            self.end_headers()
            if getattr(self, "command", None) != "HEAD" and body and status != HTTPStatus.NOT_MODIFIED:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout, OSError):
            self.close_connection = True
            return

    def _send_json(
        self,
        status: int,
        data: Any,
        *,
        extra_headers: dict[str, str] | None = None,
        close_connection: bool = False,
    ) -> None:
        body = (json.dumps(data, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
        self._send_bytes(
            status,
            body,
            content_type="application/json; charset=utf-8",
            extra_headers=extra_headers,
            close_connection=close_connection,
        )

    def _allowed_methods_for_path(self, path: str) -> tuple[str, ...] | None:
        if path in ("/", "/index.html") or path.startswith("/static/"):
            return ("GET", "HEAD")
        return _API_ROUTE_METHODS.get(path)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Apply Host verification, security headers, 405 Allow headers, and Connection: close on all verbs/errors."""
        self.close_connection = True
        self.log_error("code %d, message %s", code, message or "")
        headers_obj = getattr(self, "headers", None)
        if headers_obj is not None and code == HTTPStatus.NOT_IMPLEMENTED:
            if not self._check_host():
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "Invalid Host header."},
                    close_connection=True,
                )
                return
            path = urlparse(getattr(self, "path", "") or "").path
            allowed = self._allowed_methods_for_path(path)
            if allowed is not None:
                cmd = getattr(self, "command", "") or "method"
                self._send_json(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    {"ok": False, "error": f"Method {cmd} not allowed for {path}."},
                    extra_headers={"Allow": ", ".join(allowed)},
                    close_connection=True,
                )
                return
        err_msg = sanitize_error_for_client(
            message or (HTTPStatus(code).phrase if code in HTTPStatus._value2member_map_ else "Request error")
        )
        self._send_json(code, {"ok": False, "error": err_msg}, close_connection=True)

    def _check_host(self) -> bool:
        headers_obj = getattr(self, "headers", None)
        if headers_obj is None:
            return False
        deadline = getattr(self, "_header_deadline", 0.0)
        if deadline and time.monotonic() > deadline:
            return False
        if len(headers_obj) > _MAX_HEADER_COUNT:
            return False
        hosts = headers_obj.get_all("Host") or []
        if len(hosts) != 1:
            return False
        host = (hosts[0] or "").strip().lower()
        return host in self.server.allowed_hosts()

    def _header_token(self) -> str:
        return (self.headers.get("X-LTS-Token") or "").strip()

    def _has_valid_token(self) -> bool:
        htok = self._header_token()
        return bool(htok and secrets.compare_digest(htok, self.server.auth_token))

    def _check_origin_for_post(self) -> bool:
        origins = self.headers.get_all("Origin") or []
        if not origins:
            return True  # Non-browser API clients (curl/tests/relaunch)
        if len(origins) != 1:
            return False
        origin = (origins[0] or "").strip().lower()
        if not origin:
            return True
        return origin in self.server.allowed_origins()

    def _reject_transfer_encoding_if_present(self) -> bool:
        if self.headers.get_all("Transfer-Encoding"):
            self._send_json(
                HTTPStatus.NOT_IMPLEMENTED,
                {"ok": False, "error": "Transfer-Encoding is not supported; send Content-Length."},
                close_connection=True,
            )
            return True
        return False

    def _read_json_body(self, *, max_bytes: int = _MAX_BODY_BYTES) -> dict[str, Any]:
        if self.headers.get_all("Transfer-Encoding"):
            raise _HttpRequestError(
                HTTPStatus.NOT_IMPLEMENTED,
                "Transfer-Encoding is not supported; send Content-Length.",
                close_connection=True,
            )
        cl_vals = self.headers.get_all("Content-Length") or []
        if len(cl_vals) > 1:
            raise _HttpRequestError(
                HTTPStatus.BAD_REQUEST,
                "Multiple Content-Length headers are not allowed.",
                close_connection=True,
            )
        if not cl_vals:
            return {}
        raw_len = cl_vals[0].strip()
        if not raw_len or not raw_len.isascii() or not raw_len.isdigit():
            raise _HttpRequestError(
                HTTPStatus.BAD_REQUEST,
                "Invalid Content-Length header.",
                close_connection=True,
            )
        length = int(raw_len)
        if length > max_bytes:
            raise _HttpRequestError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Request body exceeds {max_bytes} byte limit.",
                close_connection=True,
            )
        if length == 0:
            return {}
        ct_vals = self.headers.get_all("Content-Type") or []
        if ct_vals:
            if len(ct_vals) != 1:
                raise _HttpRequestError(
                    HTTPStatus.BAD_REQUEST,
                    "Multiple Content-Type headers are not allowed.",
                    close_connection=True,
                )
            ct_media = ct_vals[0].split(";", 1)[0].strip().lower()
            if ct_media != "application/json":
                raise _HttpRequestError(
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                    "Content-Type must be application/json.",
                    close_connection=True,
                )
        else:
            raise _HttpRequestError(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "Content-Type must be application/json.",
                close_connection=True,
            )
        chunks: list[bytes] = []
        received = 0
        deadline = time.monotonic() + _BODY_READ_DEADLINE_SEC
        read1 = getattr(self.rfile, "read1", None)
        try:
            while received < length:
                rem_sec = deadline - time.monotonic()
                if rem_sec <= 0:
                    raise _HttpRequestError(
                        HTTPStatus.REQUEST_TIMEOUT,
                        "Timed out reading request body.",
                        close_connection=True,
                    )
                try:
                    self.connection.settimeout(max(0.01, min(_HEADER_READ_TIMEOUT_SEC, rem_sec)))
                except OSError:
                    pass
                to_read = min(_BODY_READ_CHUNK_BYTES, length - received)
                chunk = read1(to_read) if callable(read1) else self.rfile.read(to_read)
                if not chunk:
                    break
                chunks.append(chunk)
                received += len(chunk)
        except (TimeoutError, socket.timeout) as exc:
            raise _HttpRequestError(
                HTTPStatus.REQUEST_TIMEOUT,
                "Timed out reading request body.",
                close_connection=True,
            ) from exc
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError) as exc:
            raise _HttpRequestError(
                HTTPStatus.BAD_REQUEST,
                "Connection closed while reading request body.",
                close_connection=True,
            ) from exc
        finally:
            try:
                self.connection.settimeout(_HEADER_READ_TIMEOUT_SEC)
            except OSError:
                pass
        if received != length:
            raise _HttpRequestError(
                HTTPStatus.BAD_REQUEST,
                "Truncated request body.",
                close_connection=True,
            )
        raw = b"".join(chunks)
        try:
            parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        except Exception as exc:
            raise _HttpRequestError(
                HTTPStatus.BAD_REQUEST,
                f"Invalid JSON request body: {sanitize_error_for_client(exc)}",
                close_connection=False,
            ) from exc
        if not isinstance(parsed, dict):
            raise _HttpRequestError(
                HTTPStatus.BAD_REQUEST,
                "JSON request body must be an object.",
                close_connection=False,
            )
        return parsed

    def _serve_unauthorized_page(self) -> None:
        html_doc = (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>LeftToSolve Fleet — Session Required</title>"
            "<link rel='stylesheet' href='/static/app.css'></head>"
            "<body class='unauth-page'>"
            "<h2>Session Token Required</h2>"
            "<p>Open LeftToSolve Fleet using the local URL printed by <code>lts-fleet ui</code> "
            "(or launch from the desktop shortcut).</p>"
            "</body></html>"
        ).encode("utf-8")
        self._send_bytes(
            HTTPStatus.UNAUTHORIZED,
            html_doc,
            content_type="text/html; charset=utf-8",
            close_connection=True,
        )

    def _send_conflict(self, exc: ConflictError) -> None:
        extra = exc.extra if isinstance(getattr(exc, "extra", None), dict) else {}
        payload: dict[str, Any] = {
            **extra,
            "ok": False,
            "code": getattr(exc, "code", "conflict"),
            "error": sanitize_error_for_client(exc),
        }
        self._send_json(HTTPStatus.CONFLICT, payload)

    def _send_daemon_result(self, res: dict[str, Any]) -> None:
        if res.get("ok"):
            self._send_json(HTTPStatus.OK, res)
            return
        err_msg = str(res.get("error_summary") or res.get("error") or "").strip()
        if not err_msg:
            entries: list[dict[str, Any]] = []
            if isinstance(res.get("daemons"), list):
                entries.extend(x for x in res["daemons"] if isinstance(x, dict))
            for sub_key in ("down", "up"):
                sub_val = res.get(sub_key)
                if isinstance(sub_val, dict) and isinstance(sub_val.get("daemons"), list):
                    entries.extend(x for x in sub_val["daemons"] if isinstance(x, dict))
            failed_parts: list[str] = []
            for item in entries:
                act = str(item.get("action") or item.get("status") or "").lower()
                rc = item.get("returncode")
                item_err = str(item.get("error") or "").strip()
                rc_nonzero = False
                if rc is not None and not isinstance(rc, bool):
                    try:
                        rc_nonzero = int(rc) != 0
                    except (TypeError, ValueError):
                        rc_nonzero = True
                if "fail" in act or item_err or rc_nonzero:
                    reason = item_err or act or f"rc={rc}"
                    failed_parts.append(f"{item.get('name') or 'daemon'} ({reason})")
            if failed_parts:
                err_msg = "; ".join(failed_parts)
            else:
                err_msg = "One or more daemon operations failed."
        safe_err = sanitize_error_for_client(err_msg, max_len=400)
        self._send_json(
            HTTPStatus.INTERNAL_SERVER_ERROR,
            {**res, "ok": False, "error": safe_err, "error_summary": safe_err},
        )

    def _reject_nonzero_content_length_if_present(self) -> bool:
        cl_headers = self.headers.get_all("Content-Length") or []
        if not cl_headers:
            return False
        if len(cl_headers) > 1:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "Duplicate Content-Length header."},
                close_connection=True,
            )
            return True
        raw_cl = cl_headers[0].strip()
        if not raw_cl.isdigit() or int(raw_cl) != 0:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "Non-zero Content-Length is not permitted on GET/HEAD requests."},
                close_connection=True,
            )
            return True
        return False

    def do_HEAD(self) -> None:
        if not self._check_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid Host header."}, close_connection=True)
            return
        if self.headers.get("Origin") and not self._check_origin_for_post():
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Cross-origin request rejected."},
                close_connection=True,
            )
            return
        if self._reject_transfer_encoding_if_present():
            return
        if self._reject_nonzero_content_length_if_present():
            return

        path = urlparse(self.path).path
        if path in ("/", "/index.html", "/api/health") or path.startswith("/static/"):
            self.do_GET()
            return
        if path.startswith("/api/"):
            allowed = _API_ROUTE_METHODS.get(path, ("GET",))
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"ok": False, "error": f"HEAD is not allowed for {path}."},
                extra_headers={"Allow": ", ".join(allowed)},
                close_connection=True,
            )
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})

    def do_GET(self) -> None:
        if not self._check_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid Host header."}, close_connection=True)
            return
        if self.headers.get("Origin") and not self._check_origin_for_post():
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Cross-origin GET rejected."},
                close_connection=True,
            )
            return
        if self._reject_transfer_encoding_if_present():
            return
        if self._reject_nonzero_content_length_if_present():
            return

        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        # Unauthenticated liveness check
        if path == "/api/health":
            launch_grace_rem = self.server.ui_launch_grace_remaining()
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "version": __version__,
                    "tray_active": bool(getattr(self.server, "tray_active", False)),
                    "ui_active": bool(self.server.has_recent_ui_client()),
                    "ui_launching": bool(launch_grace_rem > 0.0),
                    "ui_launch_grace_remaining_sec": round(launch_grace_rem, 3),
                    "ui_managed": bool(
                        getattr(self.server, "_ui_window_managed", False)
                        or getattr(self.server, "_last_ui_activity_ts", 0.0) > 0.0
                    ),
                    "shutting_down": bool(self.server.stop_event.is_set()),
                    "instance_id": self.server.instance_id,
                },
            )
            return

        # Static assets via explicit allowlist (ETag + 304 + no disk read on HEAD)
        def _serve_static_file(fpath: Path, mime: str) -> None:
            try:
                data, etag, sz = self.server.get_cached_static_asset(fpath)
            except OSError:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Missing web asset {fpath.name}."})
                return
            inm = (self.headers.get("If-None-Match") or "").strip()
            extra = {"ETag": etag, "Cache-Control": "no-cache"}
            if inm and any(tok.strip() in (etag, "*") for tok in inm.split(",")):
                self._send_bytes(
                    HTTPStatus.NOT_MODIFIED,
                    b"",
                    content_type=mime,
                    extra_headers=extra,
                    content_length_override=0,
                )
                return
            if getattr(self, "command", None) == "HEAD":
                self._send_bytes(
                    HTTPStatus.OK,
                    b"",
                    content_type=mime,
                    extra_headers=extra,
                    content_length_override=sz,
                )
                return
            self._send_bytes(HTTPStatus.OK, data, content_type=mime, extra_headers=extra)

        if path.startswith("/static/"):
            rel = path[len("/static/") :]
            entry = _STATIC_ASSETS.get(rel)
            if not entry:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Static asset not found."})
                return
            fname, mime = entry
            fpath = self.server.web_dir / fname
            if not fpath.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Missing web asset {fname}."})
                return
            _serve_static_file(fpath, mime)
            return

        # Workspace-free static HTML shell (auth happens in JS via POST /api/auth/exchange)
        if path in ("/", "/index.html"):
            self.server.mark_ui_activity()
            idx_path = self.server.web_dir / "index.html"
            if not idx_path.is_file():
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "UI index.html missing."})
                return
            _serve_static_file(idx_path, "text/html; charset=utf-8")
            return

        if not path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})
            return

        allowed = _API_ROUTE_METHODS.get(path)
        if allowed is not None and "GET" not in allowed:
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"ok": False, "error": f"Method GET not allowed for {path}."},
                extra_headers={"Allow": ", ".join(allowed)},
                close_connection=True,
            )
            return

        # All other /api/* GET routes strictly require X-LTS-Token header
        if not self._has_valid_token():
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"ok": False, "error": "Unauthorized: missing or invalid X-LTS-Token header."},
                close_connection=True,
            )
            return

        svc = self.server.service
        try:
            if path == "/api/bootstrap":
                self.server.mark_ui_activity(tab_id=self._read_tab_id_header(), connected=True)
                boot = dict(svc.get_bootstrap())
                boot["tray_active"] = bool(getattr(self.server, "tray_active", False))
                self._send_json(HTTPStatus.OK, boot)
                return
            if path == "/api/ui-prefs":
                self._send_json(HTTPStatus.OK, {"ok": True, "ui_prefs": svc.get_ui_prefs()})
                return
            if path == "/api/overview":
                self.server.mark_ui_activity(tab_id=self._read_tab_id_header(), connected=True)
                win = _qs_int(qs, "window_minutes", default=20)
                refresh_prof = _qs_bool(qs, "refresh_profile", default=False)
                ov = svc.get_overview(window_minutes=win, refresh_profile=refresh_prof)
                if isinstance(ov, dict):
                    ov = dict(ov)
                    ov["shutting_down"] = bool(self.server.stop_event.is_set())
                self._send_json(HTTPStatus.OK, ov)
                return
            if path == "/api/harnesses":
                self._send_json(HTTPStatus.OK, svc.get_harnesses())
                return
            if path == "/api/harnesses/models":
                refresh = _qs_bool(qs, "refresh", default=False)
                self._send_json(HTTPStatus.OK, svc.get_harness_models(refresh=refresh))
                return
            if path == "/api/backend/health":
                force = _qs_bool(qs, "force", default=False)
                self._send_json(HTTPStatus.OK, svc.get_backend_health(force=force))
                return
            if path == "/api/pools/status":
                pool_q = (qs.get("pool") or [""])[0].strip()
                res = svc.get_pools_status(pool_name=pool_q) if pool_q else svc.get_pools_status()
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/doctor":
                elan_q = (qs.get("elan_home") or [""])[0].strip()
                self._send_json(HTTPStatus.OK, svc.get_doctor(elan_home=elan_q))
                return
            if path == "/api/prompts":
                # Strictly read-only (regeneration lives exclusively on POST /api/prompts/regenerate)
                self._send_json(HTTPStatus.OK, svc.get_prompts(regenerate=False))
                return
            if path == "/api/settings":
                self._send_json(HTTPStatus.OK, svc.get_settings())
                return
            if path == "/api/wizard/provision":
                since = _qs_int(qs, "since", default=0)
                self._send_json(HTTPStatus.OK, svc.get_provision_job(since=since))
                return
            if path == "/api/daemons/log":
                dname = (qs.get("name") or [""])[0]
                max_l = _qs_int(qs, "lines", default=120)
                self._send_json(HTTPStatus.OK, svc.get_daemon_log(dname, max_lines=max_l))
                return
            if path == "/api/feeds/transcript":
                fid = (qs.get("id") or [""])[0].strip()
                tail_kb = _qs_int(qs, "tail_kb", default=128)
                max_e = _qs_int(qs, "max_entries", default=80)
                self._send_json(
                    HTTPStatus.OK,
                    svc.get_feed_transcript(fid, tail_kb=tail_kb, max_entries=max_e),
                )
                return
            if path == "/api/overseer/inbox":
                w = (qs.get("worker") or [""])[0]
                unread = (qs.get("unread") or ["0"])[0].lower() in ("1", "true", "yes")
                self._send_json(HTTPStatus.OK, svc.get_worker_inbox(w, unread_only=unread))
                return
            if path == "/api/dev/health":
                from .dev_telemetry import collect_dev_health

                hours = max(1, min(168, _qs_int(qs, "hours", default=6)))
                cfg = FleetConfig.load(explicit_path=svc.config_path, allow_corrupt=True)
                self._send_json(HTTPStatus.OK, collect_dev_health(cfg, live_check=True, lookback_hours=float(hours)))
                return
            if path == "/api/cargo/scan":
                ws_hdr = self._decode_workspace_header()
                self._send_json(HTTPStatus.OK, _ws_call(svc, "cargo_scan", ws_hdr))
                return
            if path == "/api/cargo-pack/status":
                ws_hdr = self._decode_workspace_header()
                self._send_json(HTTPStatus.OK, _ws_call(svc, "cargo_pack_status", ws_hdr))
                return
            if path == "/api/cargo-pack/check":
                ws_hdr = self._decode_workspace_header()
                ref = (qs.get("ref") or [""])[0].strip()
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(_ws_call(svc, "cargo_pack_check", ws_hdr, ref=ref)))
                return
            if path == "/api/armada/topology":
                ws_hdr = self._decode_workspace_header()
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(_ws_call(svc, "get_armada_topology", ws_hdr)))
                return
            if path == "/api/armada/findings":
                ws_hdr = self._decode_workspace_header()
                root_id = (qs.get("root_id") or [""])[0].strip()
                state = (qs.get("state") or [""])[0].strip()
                limit = max(1, min(1000, _qs_int(qs, "limit", default=200)))
                self._send_json(
                    HTTPStatus.OK,
                    _sanitize_error_fields(
                        _ws_call(
                            svc,
                            "armada_list_findings",
                            ws_hdr,
                            root_id=root_id,
                            state=state,
                            limit=limit,
                        )
                    ),
                )
                return
            if path == "/api/armada/waves":
                ws_hdr = self._decode_workspace_header()
                root_id = (qs.get("root_id") or [""])[0].strip()
                stage = (qs.get("stage") or [""])[0].strip()
                self._send_json(
                    HTTPStatus.OK,
                    _sanitize_error_fields(
                        _ws_call(
                            svc,
                            "armada_list_waves",
                            ws_hdr,
                            root_id=root_id,
                            stage=stage,
                        )
                    ),
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown API endpoint: {path}"})
        except ConflictError as exc:
            self._send_conflict(exc)
        except ArmadaError as exc:
            self._send_json(exc.status_code, _sanitize_error_fields(exc.to_dict()))
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": sanitize_error_for_client(exc)})
        except TimeoutError as exc:
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": sanitize_error_for_client(exc)})
        except Exception as exc:
            try:
                from .dev_telemetry import record_dev_anomaly

                cfg_err = FleetConfig.load(explicit_path=svc.config_path, allow_corrupt=True)
                record_dev_anomaly(
                    cfg_err,
                    kind="gui_http_5xx",
                    source="gui_server",
                    severity="error",
                    summary=f"GET {path} failed ({type(exc).__name__}): {sanitize_error_for_client(exc)}",
                    metrics={"method": "GET", "path": path, "exc_type": type(exc).__name__},
                    dedup_key=f"GET:{path}:{type(exc).__name__}",
                    cooldown_sec=60.0,
                )
            except Exception:
                pass
            if getattr(self.server, "verbose", False):
                msg = sanitize_error_for_client(exc) or "Internal server error."
            else:
                _report_gui_message(
                    f"Unhandled GET {path} error ({type(exc).__name__}): {sanitize_error_for_client(exc)}",
                    server=self.server,
                )
                msg = "Internal server error."
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": msg})

    def _read_tab_id_header(self) -> str:
        raw = self.headers.get("X-LTS-Tab-Id") or ""
        return str(raw).strip()[:64]

    def do_POST(self) -> None:
        if not self._check_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid Host header."}, close_connection=True)
            return

        if not self._check_origin_for_post():
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Cross-origin POST rejected."},
                close_connection=True,
            )
            return

        if self._reject_transfer_encoding_if_present():
            return

        parsed = urlparse(self.path)
        path = parsed.path

        allowed = self._allowed_methods_for_path(path)
        if allowed is not None and "POST" not in allowed:
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"ok": False, "error": f"Method POST not allowed for {path}."},
                extra_headers={"Allow": ", ".join(allowed)},
                close_connection=True,
            )
            return

        is_auth_route = path in ("/api/auth/exchange", "/api/auth/relaunch")
        if not is_auth_route and not self._has_valid_token():
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"ok": False, "error": "Missing or invalid X-LTS-Token header."},
                close_connection=True,
            )
            return

        try:
            if is_auth_route:
                post_max_bytes = _AUTH_MAX_BODY_BYTES
            elif path == "/api/dev/client-error":
                post_max_bytes = 2048
            else:
                post_max_bytes = _MAX_BODY_BYTES
            body = self._read_json_body(max_bytes=post_max_bytes)
        except _HttpRequestError as exc:
            self._send_json(exc.status, {"ok": False, "error": str(exc)}, close_connection=exc.close_connection)
            return

        if path == "/api/auth/exchange":
            try:
                nonce = _req_str(body, "bootstrap_token", default="")
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": sanitize_error_for_client(exc)})
                return
            tok = self.server.redeem_bootstrap_token(nonce)
            if tok is None:
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": "Invalid or expired bootstrap token."},
                    close_connection=True,
                )
                return
            self.server.mark_ui_activity()
            self.server.cleanup_redirect_dirs()
            self._send_json(HTTPStatus.OK, {"ok": True, "token": tok})
            return

        if path == "/api/auth/relaunch":
            try:
                secret = _req_str(body, "relaunch_secret", default="")
                req_ws = _req_str(body, "workspace_root", default="")
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": sanitize_error_for_client(exc)})
                return
            if not secret or not secrets.compare_digest(secret, self.server.relaunch_secret):
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": "Invalid relaunch secret."},
                    close_connection=True,
                )
                return
            if req_ws:
                try:
                    self.server.service.assert_workspace(req_ws)
                except ConflictError as exc:
                    self._send_conflict(exc)
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": sanitize_error_for_client(exc)})
                    return
            self._send_json(HTTPStatus.OK, {"ok": True, "bootstrap_token": self.server.mint_bootstrap_token()})
            return

        if path == "/api/ui/client-closing":
            raw_tid = body.get("tab_id")
            tid = (str(raw_tid).strip()[:64] if isinstance(raw_tid, str) else "") or self._read_tab_id_header()
            self.server.note_ui_client_closing(tab_id=tid)
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        if path == "/api/shutdown":
            if "stop_fleet" in body and not isinstance(body["stop_fleet"], bool):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "Field 'stop_fleet' must be a boolean."},
                )
                return
            stop_fleet = bool(body.get("stop_fleet", True))
            fleet_stop: dict[str, Any] | None = None
            if stop_fleet:
                fleet_stop = _stop_all_fleet_processes(self.server.service, timeout_sec=10.0)
                if not fleet_stop.get("ok", True):
                    err_msg = str(
                        fleet_stop.get("error")
                        or fleet_stop.get("error_summary")
                        or "Failed to stop one or more fleet processes."
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": False,
                            "stopping": False,
                            "stop_fleet": True,
                            "error": sanitize_error_for_client(err_msg, max_len=240),
                            "fleet_stop": _sanitize_error_fields(fleet_stop),
                        },
                    )
                    return
            self.server.stop_event.set()
            resp_payload: dict[str, Any] = {
                "ok": True,
                "stopping": True,
                "stop_fleet": stop_fleet,
            }
            if fleet_stop is not None:
                resp_payload["fleet_stop"] = _sanitize_error_fields(fleet_stop)
            self._send_json(HTTPStatus.OK, resp_payload, close_connection=True)
            if (
                not getattr(self.server, "_allow_multiple", False)
                and (getattr(self.server, "_close_ui_on_shutdown", False) or getattr(self.server, "tray_active", False))
            ):
                try:
                    ws_cur = self.server.service.load_config(allow_corrupt=True).paths.root
                    if not _has_other_live_gui_instance(ws_cur):
                        self.server.close_ui_windows_once()
                except Exception:
                    pass
            self.server.request_shutdown()
            return

        if path not in _API_ROUTE_METHODS:
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown API endpoint: {path}"})
            return

        svc = self.server.service
        try:
            ws_hdr = "" if path in _WORKSPACE_CHECK_EXEMPT_POSTS else self._decode_workspace_header()
            if ws_hdr and path in _API_ROUTE_METHODS:
                svc.assert_workspace(ws_hdr)

            if path == "/api/ui-prefs":
                self._send_json(HTTPStatus.OK, svc.save_ui_prefs(body))
                return
            if path == "/api/cargo/prepare":
                items = body.get("items")
                if not isinstance(items, list) or any(not isinstance(x, dict) for x in items):
                    raise ValueError("Field 'items' must be a list of objects.")
                res = _ws_call(
                    svc,
                    "cargo_prepare",
                    ws_hdr,
                    items=items,
                    title=_req_str(body, "title", default=""),
                    notes=_req_str(body, "notes", default=""),
                )
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/cargo/upload":
                items = body.get("items")
                if not isinstance(items, list) or any(not isinstance(x, dict) for x in items):
                    raise ValueError("Field 'items' must be a list of objects.")
                res = _ws_call(
                    svc,
                    "cargo_upload",
                    ws_hdr,
                    items=items,
                    title=_req_str(body, "title", default=""),
                    notes=_req_str(body, "notes", default=""),
                )
                if res.get("ok") or res.get("fallback") == "manual_url":
                    status = HTTPStatus.OK
                else:
                    status = HTTPStatus.BAD_REQUEST
                self._send_json(status, _sanitize_error_fields(res))
                return
            if path == "/api/cargo-pack/load":
                raw_force = body.get("force_docs", False)
                if not isinstance(raw_force, bool):
                    raise ValueError("Field 'force_docs' must be a boolean.")
                res = _ws_call(
                    svc,
                    "cargo_pack_load",
                    ws_hdr,
                    ref=_req_str(body, "ref", default=""),
                    force_docs=raw_force,
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, _sanitize_error_fields(res))
                return
            if path == "/api/cargo-pack/settings":
                res = _ws_call(svc, "cargo_pack_settings_update", ws_hdr, patch=body)
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/armada/nodes/add":
                node_id = _req_str(body, "node_id", required=True)
                role = _req_str(body, "role", default="solver_host")
                scopes = _req_str_list(body, "scopes") if body.get("scopes") is not None else None
                raw_ttl = body.get("ttl_sec", 900)
                if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int):
                    raise ValueError("Field 'ttl_sec' must be an integer.")
                res = _ws_call(
                    svc,
                    "armada_add_node",
                    ws_hdr,
                    node_id=node_id,
                    role=role,
                    scopes=scopes,
                    ttl_sec=raw_ttl,
                )
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/armada/nodes/revoke":
                node_id = _req_str(body, "node_id", required=True)
                reason = _req_str(body, "reason", default="")
                res = _ws_call(
                    svc,
                    "armada_revoke_node",
                    ws_hdr,
                    node_id=node_id,
                    reason=reason,
                )
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/armada/nodes/drain":
                node_id = _req_str(body, "node_id", required=True)
                if "draining" not in body or not isinstance(body["draining"], bool):
                    raise ValueError("Field 'draining' must be a boolean.")
                res = _ws_call(
                    svc,
                    "armada_drain_node",
                    ws_hdr,
                    node_id=node_id,
                    draining=body["draining"],
                )
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/workspace/browse":
                res = svc.browse_workspace_directory(
                    initial_dir=_req_str(body, "initial_dir", default=""),
                    title=_req_str(body, "title", default=""),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, _sanitize_error_fields(res))
                return
            if path == "/api/workspace/repair":
                res = _ws_call(svc, "repair_workspace", ws_hdr, dry_run=_req_bool(body, "dry_run", default=False))
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/workspace/sync-worktrees":
                res = _ws_call(svc, "sync_missing_worktrees", ws_hdr)
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/workspace/switch":
                res = svc.switch_workspace(
                    _req_str(body, "workspace_dir", default=""),
                    create_dir=_req_bool(body, "create_dir", default=False),
                )
                new_ws = str(res.get("workspace_root") or "").strip()
                migration_warning = ""
                if new_ws:
                    try:
                        self.server.notify_workspace_changed(Path(new_ws))
                    except Exception as exc:
                        migration_warning = sanitize_error_for_client(exc, max_len=240)
                        _report_gui_message(
                            f"Workspace switch succeeded, but instance record migration failed: {migration_warning}",
                            server=self.server,
                        )
                out_sw: dict[str, Any] = {"ok": True, **res}
                if migration_warning:
                    out_sw["instance_warning"] = migration_warning
                self._send_json(HTTPStatus.OK, out_sw)
                return
            if path == "/api/daemons/up":
                only = (_req_str(body, "only", default="all") or "all").strip().lower()
                if only not in _VALID_ONLY:
                    raise ValueError(f"Field 'only' must be one of: {', '.join(_VALID_ONLY)}.")
                res = _ws_call(svc, "start_daemons", ws_hdr, only=only)
                self._send_daemon_result(res)
                return
            if path == "/api/daemons/down":
                only = (_req_str(body, "only", default="all") or "all").strip().lower()
                if only not in _VALID_ONLY:
                    raise ValueError(f"Field 'only' must be one of: {', '.join(_VALID_ONLY)}.")
                res = _ws_call(
                    svc,
                    "stop_daemons",
                    ws_hdr,
                    only=only,
                    timeout_sec=_req_float(body, "timeout_sec", default=5.0, min_val=0.5, max_val=120.0),
                )
                self._send_daemon_result(res)
                return
            if path == "/api/daemons/restart":
                only = (_req_str(body, "only", default="all") or "all").strip().lower()
                if only not in _VALID_ONLY:
                    raise ValueError(f"Field 'only' must be one of: {', '.join(_VALID_ONLY)}.")
                res = _ws_call(svc, "restart_daemons", ws_hdr, only=only)
                self._send_daemon_result(res)
                return
            if path == "/api/harnesses/register":
                res = _ws_call(
                    svc,
                    "register_harness",
                    ws_hdr,
                    _req_str(body, "harness", required=True),
                    scope=_req_str(body, "scope", default="workspace") or "workspace",
                    dry_run=_req_bool(body, "dry_run", default=False),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, _sanitize_error_fields(res))
                return
            if path == "/api/pools/start":
                res = _ws_call(
                    svc,
                    "start_pool",
                    ws_hdr,
                    _req_str(body, "pool", required=True),
                    dry_run=_req_bool(body, "dry_run", default=False),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, _sanitize_error_fields(res))
                return
            if path == "/api/pools/stop":
                res = _ws_call(
                    svc,
                    "stop_pool",
                    ws_hdr,
                    _req_str(body, "pool", default=""),
                    timeout_sec=_req_float(body, "timeout_sec", default=10.0, min_val=0.5, max_val=120.0),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.INTERNAL_SERVER_ERROR
                self._send_json(status, _sanitize_error_fields(res))
                return
            if path == "/api/pools/configure":
                raw_model = body.get("model") if "model" in body else None
                raw_effort = body.get("effort") if "effort" in body else None
                if raw_model is not None and not isinstance(raw_model, str):
                    raise ValueError("model must be a string.")
                if raw_effort is not None and not isinstance(raw_effort, str):
                    raise ValueError("effort must be a string.")
                res = _ws_call(
                    svc,
                    "configure_pool",
                    ws_hdr,
                    _req_str(body, "pool", required=True),
                    model=raw_model,
                    effort=raw_effort,
                    apply=_req_bool(body, "apply", default=True),
                    expected_config_version=_req_str(body, "expected_config_version", default=""),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, _sanitize_error_fields(res))
                return
            if path == "/api/pools/cooldown/clear":
                res = _ws_call(
                    svc,
                    "clear_cooldown",
                    ws_hdr,
                    worker=_req_str(body, "worker", default=""),
                    pool=_req_str(body, "pool", default=""),
                    auto_start=_req_bool(body, "auto_start", default=True),
                )
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/overseers/start":
                res = _ws_call(
                    svc,
                    "start_overseers",
                    ws_hdr,
                    _req_str(body, "harness", default=""),
                    interval_sec=_req_int(body, "interval_sec", default=900, min_val=60, max_val=7200),
                    dry_run=_req_bool(body, "dry_run", default=False),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, _sanitize_error_fields(res))
                return
            if path == "/api/overseers/stop":
                res = _ws_call(
                    svc,
                    "stop_overseers",
                    ws_hdr,
                    _req_str(body, "harness", default=""),
                    timeout_sec=_req_float(body, "timeout_sec", default=10.0, min_val=0.5, max_val=120.0),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.INTERNAL_SERVER_ERROR
                self._send_json(status, _sanitize_error_fields(res))
                return
            if path == "/api/fleet/pause":
                res = _ws_call(
                    svc,
                    "pause",
                    ws_hdr,
                    reason=_req_str(body, "reason", default="owner_pause") or "owner_pause",
                    project_wide=_req_bool(body, "project_wide", default=False),
                )
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/fleet/resume":
                res = _ws_call(
                    svc,
                    "resume",
                    ws_hdr,
                    project_wide=_req_bool(body, "project_wide", default=False),
                )
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/fleet/block":
                res = _ws_call(svc, "block_external_state", ws_hdr, _req_str(body, "reason", required=True))
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/fleet/unblock":
                res = _ws_call(svc, "unblock_external_state", ws_hdr)
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/fleet/speed":
                exp_ver = _req_str(body, "expected_config_version", default="")
                cfg_ver = _req_str(body, "config_version", default="")
                res = _ws_call(
                    svc,
                    "set_aggressiveness",
                    ws_hdr,
                    _req_str(body, "aggressiveness", default=""),
                    expected_config_version=exp_ver or cfg_ver,
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, _sanitize_error_fields(res))
                return
            if path == "/api/overseer/inbox/ack":
                res = _ws_call(
                    svc,
                    "ack_worker_inbox",
                    ws_hdr,
                    _req_str(body, "worker", default=""),
                    message_id=_req_str(body, "message_id", default=""),
                )
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/overseer/spot-check":
                res = _ws_call(
                    svc,
                    "spot_check",
                    ws_hdr,
                    recent_minutes=_req_int(body, "recent_minutes", default=45, min_val=1, max_val=1440),
                    worker=_req_str(body, "worker", default=""),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/overseer/race-check":
                res = _ws_call(
                    svc,
                    "race_check",
                    ws_hdr,
                    auto_nudge=_req_bool(body, "auto_nudge", default=False),
                    touch_unraced=_req_bool(body, "touch_unraced", default=False),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/overseer/nudge":
                rec = _ws_call(
                    svc,
                    "send_nudge",
                    ws_hdr,
                    _req_str(body, "worker", default=""),
                    _req_str(body, "message", default=""),
                    severity=_req_str(body, "severity", default="warn") or "warn",
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "record": rec})
                return
            if path == "/api/overseer/prune-scratch":
                res = _ws_call(
                    svc,
                    "prune_scratch_files",
                    ws_hdr,
                    older_than_hours=_req_float(
                        body, "older_than_hours", default=24.0, min_val=0.0, exclusive_min=True, max_val=87600.0
                    ),
                    dry_run=_req_bool(body, "dry_run", default=False),
                    worker=_req_str(body, "worker", default=""),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/overseer/prune-artifacts":
                res = _ws_call(
                    svc,
                    "prune_staged_artifacts",
                    ws_hdr,
                    older_than_hours=_req_float(
                        body, "older_than_hours", default=48.0, min_val=0.0, exclusive_min=True, max_val=87600.0
                    ),
                    dry_run=_req_bool(body, "dry_run", default=False),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/wizard/ssh-key":
                res = _ws_call(
                    svc,
                    "generate_ssh_key",
                    ws_hdr,
                    handle=_req_str(body, "handle", default=""),
                    key_path=_req_str(body, "key_path", default=""),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, _sanitize_error_fields(res))
                return
            if path == "/api/wizard/verify-github-ssh":
                res = _ws_call(
                    svc,
                    "verify_github_ssh_key",
                    ws_hdr,
                    handle=_req_str(body, "handle", default=""),
                    key_path=_req_str(body, "key_path", default=""),
                )
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/wizard/test-backend":
                be_obj = body.get("backend")
                if not isinstance(be_obj, dict):
                    raise ValueError("Field 'backend' must be a JSON object.")
                try:
                    res = _ws_call(svc, "test_draft_backend", ws_hdr, be_obj)
                except (ValueError, PermissionError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": sanitize_error_for_client(exc)})
                    return
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/wizard/provision":
                if "skip_clone" in body and body["skip_clone"] is not None:
                    _req_bool(body, "skip_clone")
                if "skip_cache" in body and body["skip_cache"] is not None:
                    _req_bool(body, "skip_cache")
                if "pools" in body and body["pools"] is not None and not isinstance(body["pools"], list):
                    raise ValueError("Field 'pools' must be a list of pool objects.")
                if "backend" in body and body["backend"] is not None and not isinstance(body["backend"], dict):
                    raise ValueError("Field 'backend' must be a JSON object.")
                for skey in ("handle", "github_handle", "mode", "submission_mode", "harness", "model", "effort", "tier"):
                    if skey in body and body[skey] is not None:
                        _req_str(body, skey)
                if "workers" in body and body["workers"] is not None:
                    _req_int(body, "workers", default=4, min_val=1, max_val=64)
                if "submitters" in body and body["submitters"] is not None:
                    if not (isinstance(body["submitters"], str) and body["submitters"].strip().lower() == "auto"):
                        _req_int(body, "submitters", default=1, min_val=1, max_val=MAX_SUBMITTERS)
                if "register_harnesses" in body and body["register_harnesses"] is not None:
                    _req_str_list(body, "register_harnesses")
                prov_ws_hdr = self._decode_workspace_header()
                raw_target_ws = body.get("workspace_dir")
                has_explicit_ws = isinstance(raw_target_ws, str) and bool(raw_target_ws.strip())
                if prov_ws_hdr and not has_explicit_ws:
                    res = _ws_call(svc, "start_provision_job", prov_ws_hdr, body)
                else:
                    res = svc.start_provision_job(body)
                self._send_json(HTTPStatus.ACCEPTED, {"ok": True, **res})
                return
            if path == "/api/wizard/provision/cancel":
                res = svc.cancel_provision_job()
                self._send_json(HTTPStatus.OK, _sanitize_error_fields(res))
                return
            if path == "/api/prompts/regenerate":
                res = _ws_call(svc, "get_prompts", ws_hdr, regenerate=True)
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/settings":
                res = _ws_call(
                    svc,
                    "save_settings",
                    ws_hdr,
                    body,
                    auto_regen_prompts=_req_bool(body, "_auto_regen_prompts", default=True),
                    expected_config_version=_req_str(body, "config_version", default=""),
                    force_overwrite_corrupt=_req_bool(body, "force_overwrite_corrupt", default=False),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, _sanitize_error_fields(res))
                return
            if path == "/api/dev/client-error":
                from .dev_telemetry import record_dev_anomaly

                cfg = FleetConfig.load(explicit_path=svc.config_path, allow_corrupt=True)
                msg_raw = redact_text_secrets(str(body.get("message") or "").strip())[:320]
                if not msg_raw:
                    raise ValueError("Field 'message' is required.")
                src_raw = redact_text_secrets(str(body.get("source") or "window").strip())[:160]
                lineno_raw = body.get("lineno")
                colno_raw = body.get("colno")
                stack_raw = redact_text_secrets(str(body.get("stack") or "").strip())[:600]
                metrics: dict[str, Any] = {"source": src_raw}
                if isinstance(lineno_raw, int) and not isinstance(lineno_raw, bool) and lineno_raw >= 0:
                    metrics["lineno"] = lineno_raw
                if isinstance(colno_raw, int) and not isinstance(colno_raw, bool) and colno_raw >= 0:
                    metrics["colno"] = colno_raw
                if stack_raw:
                    metrics["stack"] = stack_raw
                recorded = record_dev_anomaly(
                    cfg,
                    kind="frontend_js_error",
                    source="web_ui",
                    severity="warn",
                    summary=f"{src_raw}: {msg_raw}",
                    metrics=metrics,
                    dedup_key=f"{src_raw}:{msg_raw[:120]}",
                    cooldown_sec=60.0,
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "recorded": bool(recorded)})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown API endpoint: {path}"})
        except ConflictError as exc:
            self._send_conflict(exc)
        except ArmadaError as exc:
            self._send_json(exc.status_code, _sanitize_error_fields(exc.to_dict()))
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": sanitize_error_for_client(exc)})
        except TimeoutError as exc:
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": sanitize_error_for_client(exc)})
        except Exception as exc:
            try:
                from .dev_telemetry import record_dev_anomaly

                cfg_err = FleetConfig.load(explicit_path=svc.config_path, allow_corrupt=True)
                record_dev_anomaly(
                    cfg_err,
                    kind="gui_http_5xx",
                    source="gui_server",
                    severity="error",
                    summary=f"POST {path} failed ({type(exc).__name__}): {sanitize_error_for_client(exc)}",
                    metrics={"method": "POST", "path": path, "exc_type": type(exc).__name__},
                    dedup_key=f"POST:{path}:{type(exc).__name__}",
                    cooldown_sec=60.0,
                )
            except Exception:
                pass
            if getattr(self.server, "verbose", False):
                msg = sanitize_error_for_client(exc) or "Internal server error."
            else:
                _report_gui_message(
                    f"Unhandled POST {path} error ({type(exc).__name__}): {sanitize_error_for_client(exc)}",
                    server=self.server,
                )
                msg = "Internal server error."
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": msg})


def create_gui_server(
    config_path: str | Path | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    auth_token: str | None = None,
    verbose: bool = False,
    on_workspace_changed: Callable[[Path, Path], None] | None = None,
) -> FleetGuiServer:
    """Create a loopback-bound `FleetGuiServer` ready for `serve_forever()`."""
    clean_host = _normalize_loopback_host(host)
    port_int = int(port)
    if port_int < 0 or port_int > 65535:
        raise ValueError(f"Invalid port {port_int}: must be 0..65535.")
    if on_workspace_changed is not None and _fn_accepts_kwarg(FleetService.__init__, "on_workspace_changed"):
        service = FleetService(config_path=config_path, on_workspace_changed=on_workspace_changed)
    else:
        service = FleetService(config_path=config_path)
    return FleetGuiServer((clean_host, port_int), service, auth_token=auth_token, verbose=verbose)


def run_gui_server(
    config_path: str | Path | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    open_browser: bool = True,
    prefer_app_window: bool = True,
    reuse_existing: bool = True,
    allow_multiple: bool = False,
    enable_tray: bool | None = None,
    verbose: bool = False,
) -> int:
    """Start the local GUI server, open browser/app window asynchronously, and wait for clean shutdown."""
    _ensure_gui_stdlib_logging()
    probe_ws = FleetConfig.load(explicit_path=config_path, allow_corrupt=True).paths.root
    can_reuse_url = bool(reuse_existing and open_browser and int(port) == 0)

    def _finish_reuse(base_url: str, relaunch_url: str, *, try_focus_existing: bool = False) -> int:
        _safe_print("=== LeftToSolve Fleet GUI (Already Running) ===", flush=True)
        _safe_print(f"Workspace: {probe_ws}", flush=True)
        _safe_print(f"Local URL: {base_url}", flush=True)
        if try_focus_existing:
            if focus_existing_ui_window(include_tabs=True):
                _safe_print("Focused existing UI window.", flush=True)
                return 0
            grace_sec = _instance_ui_launch_grace_remaining(base_url)
            if grace_sec > 0.0:
                grace_deadline = time.monotonic() + grace_sec
                while time.monotonic() < grace_deadline:
                    time.sleep(min(0.15, max(0.01, grace_deadline - time.monotonic())))
                    if focus_existing_ui_window(include_tabs=True):
                        _safe_print("Focused existing UI window.", flush=True)
                        return 0
        launched = False
        tmp_dir: Path | None = None
        try:
            launched, method, tmp_dir = launch_ui_window(
                relaunch_url,
                prefer_app_window=prefer_app_window,
                use_redirect_file=True,
            )
            if not launched or method == "manual-url":
                _report_gui_message(
                    "Could not open UI window automatically (manual-url). "
                    "Open the local URL printed by 'lts-fleet ui'."
                )
                _print_bootstrap_url_safe(relaunch_url)
            else:
                _safe_print(f"Opened UI via: {method}", flush=True)
            return 0
        finally:
            if tmp_dir is not None:
                if launched and _REUSE_REDIRECT_CLEANUP_SEC > 0:
                    time.sleep(_REUSE_REDIRECT_CLEANUP_SEC)
                shutil.rmtree(tmp_dir, ignore_errors=True)

    def _print_bootstrap_url_safe(bootstrap_url: str) -> None:
        out = sys.stdout
        if out is None:
            return
        try:
            is_tty = bool(out.isatty())
        except Exception:
            is_tty = False
        if is_tty:
            _safe_print(f"Bootstrap URL: {bootstrap_url}", flush=True)
            return
        inst_dir = _ensure_private_instance_dir()
        if inst_dir is not None:
            bp_file = inst_dir / "bootstrap_url.txt"
            try:
                flags = os.O_CREAT | os.O_TRUNC | os.O_WRONLY
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                fd = os.open(str(bp_file), flags, 0o600)
                try:
                    os.write(fd, (bootstrap_url + "\n").encode("utf-8"))
                finally:
                    os.close(fd)
                if sys.platform != "win32":
                    os.chmod(bp_file, 0o600)
                _safe_print(f"Bootstrap URL written to mode-0600 file: {bp_file}", flush=True)
                return
            except OSError:
                pass
        _safe_print("Bootstrap URL suppressed on non-TTY stdout (private instance dir unavailable).", flush=True)

    def _refuse_duplicate(base_url: str) -> int:
        msg = (
            f"LeftToSolve Fleet GUI is already running for this workspace ({base_url}). "
            "Pass --allow-multiple to launch an additional GUI server."
        )
        _report_gui_message(msg)
        _safe_print("=== LeftToSolve Fleet GUI (Already Running) ===", flush=True)
        _safe_print(f"Workspace: {probe_ws}", flush=True)
        _safe_print(f"Existing URL: {base_url}", flush=True)
        _safe_print("Pass --allow-multiple to launch an additional GUI server for this workspace.", flush=True)
        return 1

    server: FleetGuiServer | None = None
    serve_thread: threading.Thread | None = None
    instance_rec_lock = threading.Lock()
    instance_rec_ref: list[Path | None] = [None]
    instance_ws_ref: list[Path | None] = [None]
    prev_signals: list[tuple[int, Any]] = []
    tray: Any | None = None

    def _handle_sig(_signum: int, _frame: Any) -> None:
        if server is not None:
            server.stop_event.set()

    def _migrate_instance_record(new_ws: Path) -> None:
        if allow_multiple or server is None:
            return
        with instance_rec_lock:
            old_path = instance_rec_ref[0]
            old_ws = instance_ws_ref[0]
            inst_dir = _ensure_private_instance_dir()
            if inst_dir is None:
                return
            new_path = inst_dir / f"{_instance_digest(new_ws)}.json"
            if old_path is not None and old_path == new_path:
                instance_ws_ref[0] = new_ws
                return
            lock_targets: list[Path] = []
            if old_ws is not None:
                lock_targets.append(inst_dir / f"{_instance_digest(old_ws)}.lock")
            new_lock = inst_dir / f"{_instance_digest(new_ws)}.lock"
            if all(_norm_ws_key(p) != _norm_ws_key(new_lock) for p in lock_targets):
                lock_targets.append(new_lock)
            lock_targets.sort(key=lambda p: os.path.normcase(str(p)))
            try:
                with contextlib.ExitStack() as stack:
                    for lp in lock_targets:
                        got = stack.enter_context(file_lock(lp, timeout_sec=5.0))
                        if not got:
                            _report_gui_message(
                                f"Timed out acquiring lock {lp.name} while migrating GUI instance record.",
                                server=server,
                            )
                            return
                    written = _write_instance_record_locked(new_ws, server, inst_dir)
                    if written is None:
                        _report_gui_message(
                            f"Could not write new GUI instance record for {new_ws}; keeping previous record.",
                            server=server,
                        )
                        return
                    _remove_instance_record(old_path, server.relaunch_secret, _lock_held=True)
                    instance_rec_ref[0] = written
                    instance_ws_ref[0] = new_ws
            except (OSError, ValueError) as exc:
                _report_gui_message(
                    f"Failed to migrate GUI instance record: {sanitize_error_for_client(exc)}",
                    server=server,
                )
                return

    def _install_signals() -> None:
        for sig_name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
            sig_num = getattr(signal, sig_name, None)
            if sig_num is None:
                continue
            try:
                prev = signal.getsignal(sig_num)
                if sig_name == "SIGHUP" and prev == signal.SIG_IGN:
                    continue
                signal.signal(sig_num, _handle_sig)
                prev_signals.append((sig_num, prev))
            except (ValueError, OSError):
                pass

    def _restore_signals() -> None:
        for sig_num, prev in reversed(prev_signals):
            try:
                signal.signal(sig_num, prev)
            except (ValueError, OSError):
                pass
        prev_signals.clear()

    def _bind_and_start_server(*, lock_held: bool) -> FleetGuiServer:
        nonlocal serve_thread
        srv = create_gui_server(
            config_path=config_path,
            host=host,
            port=port,
            verbose=verbose,
            on_workspace_changed=lambda _old, new: _migrate_instance_record(new),
        )
        srv._managed_by_run_loop = True
        srv._allow_multiple = bool(allow_multiple)
        srv._close_ui_on_shutdown = bool(open_browser) and not bool(allow_multiple)
        srv._ui_window_managed = bool(open_browser)
        if open_browser:
            srv.mark_ui_launch(True)
        srv.on_workspace_changed = _migrate_instance_record
        ws_root = srv.service.load_config(allow_corrupt=True).paths.root
        if not allow_multiple:
            rec_path = _write_instance_record(ws_root, srv, _lock_held=lock_held)
            if rec_path is None:
                _report_gui_message(
                    "Warning: GUI instance record could not be written; duplicate-launch detection may be degraded.",
                    server=srv,
                )
            instance_rec_ref[0] = rec_path
            instance_ws_ref[0] = ws_root if rec_path is not None else None
        serve_thread = threading.Thread(
            target=srv.serve_forever,
            kwargs={"poll_interval": 0.25},
            name="lts-gui-http",
            daemon=True,
        )
        serve_thread.start()
        if not srv._serving_event.wait(timeout=1.0):
            _report_gui_message("GUI HTTP server thread failed to start serving within 1.0s.", server=srv)
            raise RuntimeError("GUI HTTP server thread did not start serving in time.")
        return srv

    try:
        if not allow_multiple:
            inst_dir = _ensure_private_instance_dir()
            if inst_dir is None:
                _report_gui_message("Could not initialize private GUI instance directory.")
                return 1
            lock_path = inst_dir / f"{_instance_digest(probe_ws)}.lock"
            with file_lock(lock_path, timeout_sec=5.0) as got_lock:
                if not got_lock:
                    _report_gui_message(
                        "Another LeftToSolve Fleet GUI launch is already in progress for this workspace."
                    )
                    return 1
                existing_base, relaunch_url, has_live_ui = _probe_existing_instance_info(
                    probe_ws,
                    mint_relaunch=can_reuse_url,
                )
                if existing_base is not None:
                    if can_reuse_url and relaunch_url:
                        return _finish_reuse(existing_base, relaunch_url, try_focus_existing=has_live_ui)
                    return _refuse_duplicate(existing_base)
                _install_signals()
                server = _bind_and_start_server(lock_held=True)
        else:
            _install_signals()
            server = _bind_and_start_server(lock_held=False)

        assert server is not None
        assert serve_thread is not None
        ws_root = server.service.load_config(allow_corrupt=True).paths.root
        use_tray = (
            (sys.platform == "win32" and bool(open_browser))
            if enable_tray is None
            else (bool(enable_tray) and sys.platform == "win32")
        )
        server._close_ui_on_shutdown = bool(open_browser or use_tray) and not bool(allow_multiple)
        server._ui_window_managed = bool(open_browser or use_tray)
        ui_open_lock = threading.Lock()
        last_ui_launch_ts_ref: list[float] = [time.monotonic() if open_browser else 0.0]

        def _reopen_ui_window() -> None:
            with ui_open_lock:
                if server.stop_event.is_set():
                    return
                if focus_existing_ui_window(include_tabs=True):
                    return
                last_ts = last_ui_launch_ts_ref[0]
                if last_ts > 0.0:
                    grace_deadline = last_ts + _REOPEN_LAUNCH_GRACE_SEC
                    while time.monotonic() < grace_deadline:
                        if server.stop_event.is_set():
                            return
                        time.sleep(min(0.15, max(0.01, grace_deadline - time.monotonic())))
                        if server.stop_event.is_set():
                            return
                        if focus_existing_ui_window(include_tabs=True):
                            return
                nonce = server.mint_bootstrap_token()
                reopen_url = f"{server.base_url}/#bootstrap={nonce}"
                server.mark_ui_launch(True)
                last_ui_launch_ts_ref[0] = time.monotonic()
                launched, method, _tmp = launch_ui_window(
                    reopen_url,
                    prefer_app_window=prefer_app_window,
                    use_redirect_file=True,
                    on_temp_dir=server.register_redirect_dir,
                )
                if launched and method != "manual-url":
                    if method.startswith(("app-window", "wsl-app-window")):
                        server._launched_app_window = True
                    last_ui_launch_ts_ref[0] = time.monotonic()
                    server.mark_ui_launch(True)
                else:
                    server.mark_ui_launch(False)
                    last_ui_launch_ts_ref[0] = 0.0
                    _report_gui_message(
                        "Could not open UI window automatically (manual-url). "
                        "Use the tray icon or run 'lts-fleet ui'.",
                        server=server,
                        tray=tray,
                    )

        def _quit_gui_from_tray() -> None:
            if not allow_multiple and not _has_other_live_gui_instance(
                server.service.load_config(allow_corrupt=True).paths.root
            ):
                server.close_ui_windows_once()
            server.request_shutdown()

        def _on_tray_closed() -> None:
            server.tray_active = False

        if use_tray:
            try:
                tray_kwargs: dict[str, Any] = {
                    "on_open_ui": _reopen_ui_window,
                    "on_quit_gui": _quit_gui_from_tray,
                }
                if _fn_accepts_kwarg(create_tray_controller, "on_tray_closed"):
                    tray_kwargs["on_tray_closed"] = _on_tray_closed
                tray = create_tray_controller(server.service, **tray_kwargs)
                if tray is None:
                    server.tray_active = False
                    server.tray_error = "System tray controller is unavailable on this platform."
                    _report_gui_message(server.tray_error, server=server)
                elif tray.start():
                    server.tray_active = True
                    server.tray_error = ""
                    _safe_print(
                        "System tray: active (closing the window stops the fleet and quits by default; change in Settings to keep running in tray)",
                        flush=True,
                    )
                else:
                    server.tray_active = False
                    detail = str(getattr(tray, "last_error", "") or "").strip()
                    server.tray_error = (
                        f"System tray icon failed to start: {sanitize_error_for_client(detail, max_len=240)}"
                        if detail
                        else "System tray icon failed to start."
                    )
                    _report_gui_message(server.tray_error, server=server)
                    try:
                        tray.stop()
                    except Exception:
                        pass
                    tray = None
            except Exception as exc:
                server.tray_active = False
                server.tray_error = sanitize_error_for_client(exc) or "System tray startup failed."
                _report_gui_message(f"System tray unavailable: {server.tray_error}", server=server)
                if tray is not None:
                    try:
                        tray.stop()
                    except Exception:
                        pass
                tray = None

        url = server.bootstrap_url
        _safe_print("=== LeftToSolve Fleet GUI ===", flush=True)
        _safe_print(f"Workspace: {ws_root}", flush=True)
        _safe_print(f"Local URL: {server.base_url}", flush=True)
        if not open_browser:
            _print_bootstrap_url_safe(url)
        _safe_print("Press Ctrl+C to stop the GUI server.", flush=True)

        if open_browser:
            def _open_browser_bg() -> None:
                with ui_open_lock:
                    if server.stop_event.is_set():
                        return
                    if not allow_multiple and not _has_other_live_gui_instance(ws_root):
                        try:
                            if close_existing_ui_windows() > 0:
                                time.sleep(0.15)
                        except Exception:
                            pass
                    server.mark_ui_launch(True)
                    last_ui_launch_ts_ref[0] = time.monotonic()
                    launched, method, _tmp = launch_ui_window(
                        url,
                        prefer_app_window=prefer_app_window,
                        use_redirect_file=True,
                        on_temp_dir=server.register_redirect_dir,
                    )
                    if launched and method != "manual-url":
                        if method.startswith(("app-window", "wsl-app-window")):
                            server._launched_app_window = True
                        last_ui_launch_ts_ref[0] = time.monotonic()
                        server.mark_ui_launch(True)
                        _safe_print(f"Opened UI via: {method}", flush=True)
                    else:
                        server.mark_ui_launch(False)
                        last_ui_launch_ts_ref[0] = 0.0
                        _report_gui_message(
                            "Could not open UI window automatically (manual-url). "
                            "Use the tray icon or run 'lts-fleet ui'.",
                            server=server,
                            tray=tray,
                        )
                        _print_bootstrap_url_safe(url)

            threading.Thread(target=_open_browser_bg, name="lts-gui-browser", daemon=True).start()

        def _handle_all_ui_windows_closed() -> bool:
            try:
                prefs = server.service.get_ui_prefs()
                if not isinstance(prefs, dict):
                    prefs = {}
            except Exception:
                prefs = {}
            close_behavior = str(prefs.get("close_behavior") or "stop_and_quit").strip().lower()
            if close_behavior == "keep_running":
                server.clear_window_close_pending()
                if tray is not None and not server._bg_notice_shown_for_close:
                    try:
                        from .tray import _has_running_processes, collect_tray_snapshot

                        snap = collect_tray_snapshot(server.service)
                        if _has_running_processes(snap):
                            server._bg_notice_shown_for_close = True
                            parts: list[str] = []
                            if snap.pool_running_count > 0:
                                parts.append(
                                    f"{snap.pool_running_count} solver{'s' if snap.pool_running_count != 1 else ''}"
                                )
                            if snap.overseer_running_count > 0:
                                parts.append(
                                    f"{snap.overseer_running_count} overseer{'s' if snap.overseer_running_count != 1 else ''}"
                                )
                            if snap.running_count > 0:
                                parts.append(
                                    f"{snap.running_count} service{'s' if snap.running_count != 1 else ''}"
                                )
                            summary = ", ".join(parts) if parts else "Fleet processes"
                            if hasattr(tray, "_queue_balloon"):
                                tray._queue_balloon(
                                    "LeftToSolve Fleet running in background",
                                    f"{summary} still running. Right-click the tray icon -> Stop Fleet & Quit to stop.",
                                    error=False,
                                )
                    except Exception:
                        pass
                return False

            stop_res = _stop_all_fleet_processes(server.service, timeout_sec=10.0)
            if not stop_res.get("ok", True):
                err_msg = str(
                    stop_res.get("error")
                    or stop_res.get("error_summary")
                    or "Failed to stop fleet processes."
                )
                _report_gui_message(
                    f"App window closed, but failed to stop fleet: {err_msg}",
                    server=server,
                    tray=tray,
                )
                if tray is not None:
                    server.clear_window_close_pending()
                    return False
                return True
            server.stop_event.set()
            return True

        exit_code = 0
        last_absent_check = 0.0
        while not server.stop_event.wait(timeout=0.25):
            if not serve_thread.is_alive():
                _report_gui_message("GUI HTTP server thread exited unexpectedly.", server=server, tray=tray)
                exit_code = 1
                break
            if (
                open_browser
                and server._ui_client_ever_connected
                and server.ui_launch_grace_remaining() <= 0.0
            ):
                now = time.monotonic()
                close_dl = server.get_window_close_deadline()
                if close_dl > 0.0 and now >= close_dl:
                    if (
                        sys.platform == "win32"
                        and server._launched_app_window
                        and _enum_ui_windows(include_tabs=True)
                    ):
                        server.clear_window_close_pending()
                    elif _handle_all_ui_windows_closed():
                        break
                elif (
                    sys.platform == "win32"
                    and server._launched_app_window
                    and (now - last_absent_check) >= _WINDOW_ABSENT_CHECK_INTERVAL_SEC
                ):
                    last_absent_check = now
                    if (
                        (now - server._last_ui_activity_ts) >= 8.0
                        and not _enum_ui_windows(include_tabs=True)
                    ):
                        if server._window_absent_since <= 0.0:
                            server._window_absent_since = now
                        elif (now - server._window_absent_since) >= _WINDOW_ABSENT_CONFIRM_SEC:
                            if _handle_all_ui_windows_closed():
                                break
                    else:
                        server._window_absent_since = 0.0
    except KeyboardInterrupt:
        exit_code = 0
        if server is not None:
            server.stop_event.set()
    except RuntimeError as exc:
        _report_gui_message(sanitize_error_for_client(exc), server=server, tray=tray)
        exit_code = 1
    finally:
        try:
            if (
                server is not None
                and not allow_multiple
                and getattr(server, "_close_ui_on_shutdown", False)
            ):
                try:
                    ws_final = server.service.load_config(allow_corrupt=True).paths.root
                    if not _has_other_live_gui_instance(ws_final):
                        server.close_ui_windows_once()
                except Exception:
                    pass
            if tray is not None:
                try:
                    tray.stop()
                except Exception as exc:
                    if server is not None:
                        server.tray_error = sanitize_error_for_client(exc) or "System tray shutdown failed."
                    _report_gui_message(
                        f"System tray shutdown failed: {sanitize_error_for_client(exc)}",
                        server=server,
                    )
                if server is not None:
                    server.tray_active = False
                tray = None
            if server is not None:
                if serve_thread is not None:
                    try:
                        server.shutdown()
                    except Exception:
                        pass
                    serve_thread.join(timeout=5.0)
                try:
                    server.server_close()
                except Exception:
                    pass
                try:
                    shutdown_fn = getattr(server.service, "shutdown", None)
                    if callable(shutdown_fn):
                        shutdown_fn()
                except Exception:
                    pass
                server.cleanup_redirect_dirs(final=True)
                with instance_rec_lock:
                    _remove_instance_record(instance_rec_ref[0], server.relaunch_secret)
                    instance_rec_ref[0] = None
                    instance_ws_ref[0] = None
        finally:
            _restore_signals()
    return exit_code
