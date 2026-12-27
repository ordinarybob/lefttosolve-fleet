"""Zero-dependency local HTTP GUI server (`127.0.0.1` / `[::1]`) for `lts-fleet ui`.

Security guarantees:
  - Loopback-only binding (`127.0.0.1`, `localhost`, or `::1`), with `SO_EXCLUSIVEADDRUSE` on Windows.
  - Strict `Host` header verification scoped to the bound loopback address family & port (blocks DNS rebinding).
  - Independent permanent session secret (`X-LTS-Token` header only; no cookies) exchanged from a
    short-lived single-use bootstrap nonce (`POST /api/auth/exchange`).
  - Browser auto-launch uses a mode-`0600` HTML redirect inside a mode-`0700` temp directory so no
    secret ever appears in browser `argv` or HTTP query strings.
  - Mutating `POST` routes require `X-LTS-Token`, loopback `Origin` match (if present), strict JSON
    typing, and optional `X-LTS-Workspace` preconditions.
  - Strict `Content-Security-Policy` with zero external CDN dependencies (100% offline).
  - Bounded connection concurrency, finite socket timeouts, strict HTTP/1.1 framing, and static
    asset allowlist inside `lts_fleet/web/`.
"""
from __future__ import annotations

import hashlib
import html
import http.client
import json
import math
import os
import platform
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
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from . import __version__
from .daemon_ctl import _VALID_ONLY
from .resources import host_boot_id, lock_owner_is_alive, process_start_id
from .service import ConflictError, FleetService

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_MAX_BODY_BYTES = 1024 * 1024  # 1 MiB max JSON request body
_MAX_CONCURRENT_CONNECTIONS = 32
_HANDLER_TIMEOUT_SEC = 15.0
_BOOTSTRAP_TTL_SEC = 120.0
_MAX_PENDING_BOOTSTRAP_TOKENS = 64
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
    "/api/auth/exchange": ("POST",),
    "/api/auth/relaunch": ("POST",),
    "/api/bootstrap": ("GET",),
    "/api/overview": ("GET",),
    "/api/harnesses": ("GET",),
    "/api/harnesses/register": ("POST",),
    "/api/backend/health": ("GET",),
    "/api/pools/status": ("GET",),
    "/api/pools/start": ("POST",),
    "/api/pools/stop": ("POST",),
    "/api/doctor": ("GET",),
    "/api/prompts": ("GET",),
    "/api/prompts/regenerate": ("POST",),
    "/api/settings": ("GET", "POST"),
    "/api/wizard/ssh-key": ("POST",),
    "/api/wizard/provision": ("GET", "POST"),
    "/api/daemons/log": ("GET",),
    "/api/daemons/up": ("POST",),
    "/api/daemons/down": ("POST",),
    "/api/daemons/restart": ("POST",),
    "/api/workspace/switch": ("POST",),
    "/api/fleet/pause": ("POST",),
    "/api/fleet/resume": ("POST",),
    "/api/fleet/block": ("POST",),
    "/api/fleet/unblock": ("POST",),
    "/api/fleet/speed": ("POST",),
    "/api/overseer/inbox": ("GET",),
    "/api/overseer/spot-check": ("POST",),
    "/api/overseer/race-check": ("POST",),
    "/api/overseer/nudge": ("POST",),
    "/api/overseer/prune-scratch": ("POST",),
    "/api/overseer/prune-artifacts": ("POST",),
    "/api/shutdown": ("POST",),
}
_WORKSPACE_CHECK_EXEMPT_POSTS = frozenset(
    {
        "/api/auth/exchange",
        "/api/auth/relaunch",
        "/api/workspace/switch",
        "/api/wizard/provision",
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


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid non-standard JSON constant: {token!r}")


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
        return shutil.which("msedge") or shutil.which("chrome")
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
        found = shutil.which(name)
        if found:
            return found
    return None


def _prune_stale_redirect_dirs(max_age_sec: float = _BOOTSTRAP_TTL_SEC + 60.0) -> None:
    """Best-effort cleanup of expired `lts_ui_*` temp redirect dirs owned by the current user."""
    tmp_root = Path(tempfile.gettempdir())
    now = time.time()
    uid = os.getuid() if hasattr(os, "getuid") else None
    try:
        for entry in tmp_root.iterdir():
            if not entry.name.startswith("lts_ui_"):
                continue
            try:
                if entry.is_symlink() or not entry.is_dir():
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


def _create_redirect_file(url: str) -> tuple[Path, Path]:
    """Create a mode-`0700` temp dir containing a mode-`0600` HTML redirect to `url`."""
    _prune_stale_redirect_dirs()
    tmp_dir = Path(tempfile.mkdtemp(prefix="lts_ui_"))
    try:
        if sys.platform != "win32":
            os.chmod(tmp_dir, 0o700)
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
            os.chmod(html_path, 0o600)
        return tmp_dir, html_path
    except BaseException:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise


def _spawn_browser_proc(cmd: list[str], *, poll_sec: float = 0.25) -> bool:
    """Spawn a detached browser process, detect immediate crash, and reap without zombies/ResourceWarning."""
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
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
    """Open the local GUI via a mode-`0600` HTML redirect (no secret in argv) or WSL2 bridge.

    Returns `(launched, method, temp_dir_path)`.
    """
    is_wsl = _is_wsl2()
    if is_wsl:
        # Crossing the WSL2 boundary: Windows Chrome/Edge cannot read Linux `/tmp` redirect paths.
        win_bin = _find_wsl_windows_browser()
        if prefer_app_window and win_bin:
            if _spawn_browser_proc([win_bin, f"--app={url}", "--window-size=1280,860"]):
                return True, f"wsl-app-window ({Path(win_bin).name})", None
        wslview = shutil.which("wslview")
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
    if use_redirect_file and not is_wsl:
        try:
            temp_dir, html_path = _create_redirect_file(url)
            launch_target = html_path.resolve().as_uri()
            if on_temp_dir is not None:
                on_temp_dir(temp_dir)
        except OSError:
            temp_dir = None
            launch_target = url

    if prefer_app_window:
        browser_bin = _find_chromium_app_binary()
        if browser_bin:
            if _spawn_browser_proc([browser_bin, f"--app={launch_target}", "--window-size=1280,860"]):
                return True, f"app-window ({Path(browser_bin).name})", temp_dir

    try:
        if webbrowser.open(launch_target):
            return True, "default-browser", temp_dir
    except Exception:
        pass

    if temp_dir is not None:
        shutil.rmtree(temp_dir, ignore_errors=True)
    return False, "manual-url", None


def _instance_dir() -> Path:
    if sys.platform != "win32" and hasattr(os, "getuid"):
        return Path(tempfile.gettempdir()) / f"lts_fleet_ui_{os.getuid()}"
    return Path(tempfile.gettempdir()) / "lts_fleet_ui"


def _instance_record_path(workspace_root: Path) -> Path:
    digest = hashlib.sha256(str(workspace_root.resolve()).encode("utf-8")).hexdigest()[:16]
    return _instance_dir() / f"{digest}.json"


def _ensure_private_instance_dir() -> Path | None:
    inst_dir = _instance_dir()
    try:
        if inst_dir.is_symlink():
            return None
        inst_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if inst_dir.is_symlink():
            return None
        if sys.platform != "win32":
            st = inst_dir.lstat()
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                return None
            os.chmod(inst_dir, 0o700)
        return inst_dir
    except OSError:
        return None


def _read_instance_record(record_path: Path) -> dict[str, Any] | None:
    try:
        if record_path.is_symlink() or not record_path.is_file():
            return None
        if sys.platform != "win32" and hasattr(os, "getuid"):
            if record_path.lstat().st_uid != os.getuid():
                return None
        data = json.loads(
            record_path.read_text(encoding="utf-8"),
            parse_constant=_reject_json_constant,
        )
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, json.JSONDecodeError):
        return None


def _write_instance_record(workspace_root: Path, server: "FleetGuiServer") -> Path | None:
    inst_dir = _ensure_private_instance_dir()
    if inst_dir is None:
        return None
    record_path = _instance_record_path(workspace_root)
    existing = _read_instance_record(record_path)
    if existing is not None and int(existing.get("pid") or 0) != os.getpid() and lock_owner_is_alive(existing):
        # Preserve an already-live instance record for this workspace.
        return None

    payload = (
        json.dumps(
            {
                "pid": os.getpid(),
                "boot_id": host_boot_id(),
                "proc_start": process_start_id(os.getpid()),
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
        os.replace(tmp, record_path)
        return record_path
    except OSError:
        tmp.unlink(missing_ok=True)
        return None


def _remove_instance_record(record_path: Path | None, relaunch_secret: str) -> None:
    if record_path is None:
        return
    try:
        cur = _read_instance_record(record_path)
        if cur is None:
            return
        if int(cur.get("pid") or 0) != os.getpid():
            return
        if not secrets.compare_digest(str(cur.get("relaunch_secret") or ""), relaunch_secret):
            return
        record_path.unlink(missing_ok=True)
    except OSError:
        pass


def _try_reuse_existing_instance(workspace_root: Path) -> str | None:
    """If a healthy GUI server already serves `workspace_root`, mint a fresh bootstrap URL and return it."""
    record_path = _instance_record_path(workspace_root)
    rec = _read_instance_record(record_path)
    if rec is None:
        return None

    if not lock_owner_is_alive(rec):
        try:
            record_path.unlink(missing_ok=True)
        except OSError:
            pass
        return None

    rec_ws = str(rec.get("workspace_root") or "").strip()
    if rec_ws:
        try:
            if Path(rec_ws).resolve() != workspace_root.resolve():
                return None
        except OSError:
            return None

    raw_host = str(rec.get("host") or "").strip().lower().strip("[]")
    if raw_host not in _LOOPBACK_HOSTS:
        return None
    try:
        rec_port = int(rec.get("port") or 0)
    except (TypeError, ValueError):
        return None
    if rec_port < 1 or rec_port > 65535:
        return None
    relaunch_secret = str(rec.get("relaunch_secret") or "").strip()
    if not relaunch_secret:
        return None

    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection(raw_host, rec_port, timeout=2.0)
        conn.request("GET", "/api/health")
        health_resp = conn.getresponse()
        health_raw = health_resp.read()
        if health_resp.status != HTTPStatus.OK:
            return None
        health_data = json.loads(health_raw.decode("utf-8"), parse_constant=_reject_json_constant)
        if not isinstance(health_data, dict) or not health_data.get("ok"):
            return None

        req_body = json.dumps(
            {
                "relaunch_secret": relaunch_secret,
                "workspace_root": str(workspace_root.resolve()),
            },
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        conn.request(
            "POST",
            "/api/auth/relaunch",
            body=req_body,
            headers={"Content-Type": "application/json"},
        )
        rel_resp = conn.getresponse()
        rel_raw = rel_resp.read()
        if rel_resp.status != HTTPStatus.OK:
            return None
        rel_data = json.loads(rel_raw.decode("utf-8"), parse_constant=_reject_json_constant)
        if not isinstance(rel_data, dict) or not rel_data.get("ok"):
            return None
        nonce = str(rel_data.get("bootstrap_token") or "").strip()
        if not nonce:
            return None
        host_disp = f"[{raw_host}]" if ":" in raw_host else raw_host
        base_url = f"http://{host_disp}:{rec_port}"
        return f"{base_url}/#bootstrap={nonce}"
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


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
        self._bootstrap_lock = threading.Lock()
        self._bootstrap_tokens: dict[str, float] = {}
        self.bootstrap_token = self.mint_bootstrap_token(ttl_sec=_BOOTSTRAP_TTL_SEC)
        self._conn_sem = threading.BoundedSemaphore(_MAX_CONCURRENT_CONNECTIONS)
        self.stop_event = threading.Event()
        self._cleanup_lock = threading.Lock()
        self._redirect_dirs: list[Path] = []
        self._closed = False
        self._managed_by_run_loop = False
        self._serving = False
        self._shutdown_dispatched = False
        self.verbose = verbose
        self.web_dir = _WEB_DIR
        super().__init__((clean_host, port_int), _FleetGuiHandler)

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
        try:
            super().serve_forever(poll_interval=poll_interval)
        finally:
            self._serving = False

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
            request.settimeout(0.5)
            request.sendall(raw_resp)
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
            elif tmp_dir not in self._redirect_dirs:
                self._redirect_dirs.append(tmp_dir)
        if remove_now:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def cleanup_redirect_dirs(self, *, final: bool = False) -> None:
        with self._cleanup_lock:
            if final:
                self._closed = True
            dirs = list(self._redirect_dirs)
            self._redirect_dirs.clear()
        for d in dirs:
            shutil.rmtree(d, ignore_errors=True)

    def request_shutdown(self) -> None:
        """Signal the GUI server to stop cleanly without affecting detached fleet daemons."""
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


class _FleetGuiHandler(BaseHTTPRequestHandler):
    server: FleetGuiServer  # type: ignore[assignment]
    protocol_version = "HTTP/1.1"
    timeout = _HANDLER_TIMEOUT_SEC

    def log_message(self, format: str, *args: Any) -> None:
        if getattr(self.server, "verbose", False):
            super().log_message(format, *args)

    def _common_headers(self, *, content_type: str, content_length: int, extra: dict[str, str] | None = None) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", _CSP_HEADER)
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
        close_connection: bool = False,
    ) -> None:
        hdrs = dict(extra_headers or {})
        if close_connection:
            self.close_connection = True
            hdrs.setdefault("Connection", "close")
        try:
            self.send_response(status)
            self._common_headers(content_type=content_type, content_length=len(body), extra=hdrs)
            self.end_headers()
            if getattr(self, "command", None) != "HEAD" and body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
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
        err_msg = message or (HTTPStatus(code).phrase if code in HTTPStatus._value2member_map_ else "Request error")
        self._send_json(code, {"ok": False, "error": err_msg}, close_connection=True)

    def _check_host(self) -> bool:
        headers_obj = getattr(self, "headers", None)
        if headers_obj is None:
            return False
        host = (headers_obj.get("Host") or "").strip().lower()
        return host in self.server.allowed_hosts()

    def _header_token(self) -> str:
        return (self.headers.get("X-LTS-Token") or "").strip()

    def _has_valid_token(self) -> bool:
        htok = self._header_token()
        return bool(htok and secrets.compare_digest(htok, self.server.auth_token))

    def _check_origin_for_post(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip().lower()
        if not origin:
            return True  # Non-browser API clients (curl/tests/relaunch)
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

    def _read_json_body(self) -> dict[str, Any]:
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
        if length > _MAX_BODY_BYTES:
            raise _HttpRequestError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Request body exceeds {_MAX_BODY_BYTES} byte limit.",
                close_connection=True,
            )
        if length == 0:
            return {}
        try:
            raw = self.rfile.read(length)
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
        if len(raw) != length:
            raise _HttpRequestError(
                HTTPStatus.BAD_REQUEST,
                "Truncated request body.",
                close_connection=True,
            )
        try:
            parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        except Exception as exc:
            raise _HttpRequestError(
                HTTPStatus.BAD_REQUEST,
                f"Invalid JSON request body: {exc}",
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
            "error": str(exc),
        }
        self._send_json(HTTPStatus.CONFLICT, payload)

    def _send_daemon_result(self, res: dict[str, Any]) -> None:
        if res.get("ok"):
            self._send_json(HTTPStatus.OK, res)
            return
        err_msg = str(res.get("error") or "").strip()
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
                if "fail" in act or item_err or (rc is not None and int(rc) != 0):
                    reason = item_err or act or f"rc={rc}"
                    failed_parts.append(f"{item.get('name') or 'daemon'} ({reason})")
            if failed_parts:
                err_msg = "; ".join(failed_parts)
            else:
                err_msg = "One or more daemon operations failed."
        self._send_json(
            HTTPStatus.INTERNAL_SERVER_ERROR,
            {**res, "ok": False, "error": err_msg},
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
        if self._reject_transfer_encoding_if_present():
            return
        if self._reject_nonzero_content_length_if_present():
            return

        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        # Unauthenticated liveness check
        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"ok": True, "version": __version__})
            return

        # Static assets via explicit allowlist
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
            self._send_bytes(HTTPStatus.OK, fpath.read_bytes(), content_type=mime)
            return

        # Workspace-free static HTML shell (auth happens in JS via POST /api/auth/exchange)
        if path in ("/", "/index.html"):
            idx_path = self.server.web_dir / "index.html"
            if not idx_path.is_file():
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "UI index.html missing."})
                return
            self._send_bytes(HTTPStatus.OK, idx_path.read_bytes(), content_type="text/html; charset=utf-8")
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
                self._send_json(HTTPStatus.OK, svc.get_bootstrap())
                return
            if path == "/api/overview":
                win = _qs_int(qs, "window_minutes", default=20)
                self._send_json(HTTPStatus.OK, svc.get_overview(window_minutes=win))
                return
            if path == "/api/harnesses":
                self._send_json(HTTPStatus.OK, svc.get_harnesses())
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
                self._send_json(HTTPStatus.OK, svc.get_doctor())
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
            if path == "/api/overseer/inbox":
                w = (qs.get("worker") or [""])[0]
                unread = (qs.get("unread") or ["0"])[0].lower() in ("1", "true", "yes")
                self._send_json(HTTPStatus.OK, svc.get_worker_inbox(w, unread_only=unread))
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown API endpoint: {path}"})
        except ConflictError as exc:
            self._send_conflict(exc)
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
        except TimeoutError as exc:
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})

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
            body = self._read_json_body()
        except _HttpRequestError as exc:
            self._send_json(exc.status, {"ok": False, "error": str(exc)}, close_connection=exc.close_connection)
            return

        if path == "/api/auth/exchange":
            try:
                nonce = _req_str(body, "bootstrap_token", default="")
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            tok = self.server.redeem_bootstrap_token(nonce)
            if tok is None:
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": "Invalid or expired bootstrap token."},
                )
                return
            self.server.cleanup_redirect_dirs()
            self._send_json(HTTPStatus.OK, {"ok": True, "token": tok})
            return

        if path == "/api/auth/relaunch":
            try:
                secret = _req_str(body, "relaunch_secret", default="")
                req_ws = _req_str(body, "workspace_root", default="")
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            if not secret or not secrets.compare_digest(secret, self.server.relaunch_secret):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Invalid relaunch secret."})
                return
            if req_ws:
                try:
                    self.server.service.assert_workspace(req_ws)
                except ConflictError as exc:
                    self._send_conflict(exc)
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                    return
            self._send_json(HTTPStatus.OK, {"ok": True, "bootstrap_token": self.server.mint_bootstrap_token()})
            return

        if path == "/api/shutdown":
            self._send_json(HTTPStatus.OK, {"ok": True, "stopping": True}, close_connection=True)
            self.server.request_shutdown()
            return

        if path not in _API_ROUTE_METHODS:
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown API endpoint: {path}"})
            return

        svc = self.server.service
        try:
            if path not in _WORKSPACE_CHECK_EXEMPT_POSTS:
                ws_hdr = (self.headers.get("X-LTS-Workspace") or "").strip()
                if ws_hdr:
                    svc.assert_workspace(ws_hdr)

            if path == "/api/workspace/switch":
                res = svc.switch_workspace(
                    _req_str(body, "workspace_dir", default=""),
                    create_dir=_req_bool(body, "create_dir", default=False),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/daemons/up":
                only = (_req_str(body, "only", default="all") or "all").strip().lower()
                if only not in _VALID_ONLY:
                    raise ValueError(f"Field 'only' must be one of: {', '.join(_VALID_ONLY)}.")
                res = svc.start_daemons(only=only)
                self._send_daemon_result(res)
                return
            if path == "/api/daemons/down":
                only = (_req_str(body, "only", default="all") or "all").strip().lower()
                if only not in _VALID_ONLY:
                    raise ValueError(f"Field 'only' must be one of: {', '.join(_VALID_ONLY)}.")
                res = svc.stop_daemons(
                    only=only,
                    timeout_sec=_req_float(body, "timeout_sec", default=5.0, min_val=0.5, max_val=120.0),
                )
                self._send_daemon_result(res)
                return
            if path == "/api/daemons/restart":
                only = (_req_str(body, "only", default="all") or "all").strip().lower()
                if only not in _VALID_ONLY:
                    raise ValueError(f"Field 'only' must be one of: {', '.join(_VALID_ONLY)}.")
                res = svc.restart_daemons(only=only)
                self._send_daemon_result(res)
                return
            if path == "/api/harnesses/register":
                res = svc.register_harness(
                    _req_str(body, "harness", required=True),
                    scope=_req_str(body, "scope", default="workspace") or "workspace",
                    dry_run=_req_bool(body, "dry_run", default=False),
                )
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/pools/start":
                res = svc.start_pool(
                    _req_str(body, "pool", required=True),
                    dry_run=_req_bool(body, "dry_run", default=False),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, res)
                return
            if path == "/api/pools/stop":
                res = svc.stop_pool(
                    _req_str(body, "pool", default=""),
                    timeout_sec=_req_float(body, "timeout_sec", default=10.0, min_val=0.5, max_val=120.0),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.INTERNAL_SERVER_ERROR
                self._send_json(status, res)
                return
            if path == "/api/fleet/pause":
                res = svc.pause(
                    reason=_req_str(body, "reason", default="owner_pause") or "owner_pause",
                    project_wide=_req_bool(body, "project_wide", default=False),
                )
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/fleet/resume":
                res = svc.resume(project_wide=_req_bool(body, "project_wide", default=False))
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/fleet/block":
                res = svc.block_external_state(_req_str(body, "reason", required=True))
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/fleet/unblock":
                res = svc.unblock_external_state()
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/fleet/speed":
                res = svc.set_aggressiveness(_req_str(body, "aggressiveness", default=""))
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, res)
                return
            if path == "/api/overseer/spot-check":
                res = svc.spot_check(
                    recent_minutes=_req_int(body, "recent_minutes", default=45, min_val=1, max_val=1440),
                    worker=_req_str(body, "worker", default=""),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/overseer/race-check":
                res = svc.race_check(
                    auto_nudge=_req_bool(body, "auto_nudge", default=False),
                    touch_unraced=_req_bool(body, "touch_unraced", default=False),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/overseer/nudge":
                rec = svc.send_nudge(
                    _req_str(body, "worker", default=""),
                    _req_str(body, "message", default=""),
                    severity=_req_str(body, "severity", default="warn") or "warn",
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "record": rec})
                return
            if path == "/api/overseer/prune-scratch":
                res = svc.prune_scratch_files(
                    older_than_hours=_req_float(
                        body, "older_than_hours", default=24.0, min_val=0.0, exclusive_min=True, max_val=87600.0
                    ),
                    dry_run=_req_bool(body, "dry_run", default=False),
                    worker=_req_str(body, "worker", default=""),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/overseer/prune-artifacts":
                res = svc.prune_staged_artifacts(
                    older_than_hours=_req_float(
                        body, "older_than_hours", default=48.0, min_val=0.0, exclusive_min=True, max_val=87600.0
                    ),
                    dry_run=_req_bool(body, "dry_run", default=False),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/wizard/ssh-key":
                res = svc.generate_ssh_key(
                    handle=_req_str(body, "handle", default=""),
                    key_path=_req_str(body, "key_path", default=""),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, res)
                return
            if path == "/api/wizard/provision":
                if "skip_clone" in body and body["skip_clone"] is not None:
                    _req_bool(body, "skip_clone")
                if "skip_cache" in body and body["skip_cache"] is not None:
                    _req_bool(body, "skip_cache")
                if "pools" in body and body["pools"] is not None and not isinstance(body["pools"], list):
                    raise ValueError("Field 'pools' must be a list of pool objects.")
                for skey in ("handle", "github_handle", "mode", "submission_mode", "harness", "model", "tier"):
                    if skey in body and body[skey] is not None:
                        _req_str(body, skey)
                if "workers" in body and body["workers"] is not None:
                    _req_int(body, "workers", default=4, min_val=1, max_val=64)
                if "submitters" in body and body["submitters"] is not None:
                    _req_int(body, "submitters", default=1, min_val=1, max_val=4)
                if "register_harnesses" in body and body["register_harnesses"] is not None:
                    _req_str_list(body, "register_harnesses")
                res = svc.start_provision_job(body)
                self._send_json(HTTPStatus.ACCEPTED, {"ok": True, **res})
                return
            if path == "/api/prompts/regenerate":
                res = svc.get_prompts(regenerate=True)
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/settings":
                res = svc.save_settings(
                    body,
                    auto_regen_prompts=_req_bool(body, "_auto_regen_prompts", default=True),
                    expected_config_version=_req_str(body, "config_version", default=""),
                    force_overwrite_corrupt=_req_bool(body, "force_overwrite_corrupt", default=False),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, res)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown API endpoint: {path}"})
        except ConflictError as exc:
            self._send_conflict(exc)
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
        except TimeoutError as exc:
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})


def create_gui_server(
    config_path: str | Path | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    auth_token: str | None = None,
    verbose: bool = False,
) -> FleetGuiServer:
    """Create a loopback-bound `FleetGuiServer` ready for `serve_forever()`."""
    clean_host = _normalize_loopback_host(host)
    port_int = int(port)
    if port_int < 0 or port_int > 65535:
        raise ValueError(f"Invalid port {port_int}: must be 0..65535.")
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
    verbose: bool = False,
) -> int:
    """Start the local GUI server, open browser/app window asynchronously, and wait for clean shutdown."""
    if reuse_existing and open_browser and int(port) == 0:
        probe_ws = FleetService(config_path=config_path).load_config(allow_corrupt=True).paths.root
        relaunch_url = _try_reuse_existing_instance(probe_ws)
        if relaunch_url:
            print("=== LeftToSolve Fleet GUI (Already Running) ===", flush=True)
            print(f"Workspace: {probe_ws}", flush=True)
            print(f"Local URL: {relaunch_url}", flush=True)
            _launched, method, _tmp_dir = launch_ui_window(
                relaunch_url,
                prefer_app_window=prefer_app_window,
                use_redirect_file=True,
            )
            print(f"Opened UI via: {method}", flush=True)
            return 0

    server = create_gui_server(config_path=config_path, host=host, port=port, verbose=verbose)
    server._managed_by_run_loop = True
    instance_rec_path: Path | None = None
    serve_thread: threading.Thread | None = None
    prev_signals: list[tuple[int, Any]] = []

    def _handle_sig(_signum: int, _frame: Any) -> None:
        server.stop_event.set()

    try:
        cfg = server.service.load_config(allow_corrupt=True)
        ws_root = cfg.paths.root
        if reuse_existing:
            instance_rec_path = _write_instance_record(ws_root, server)

        for sig_name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
            sig_num = getattr(signal, sig_name, None)
            if sig_num is None:
                continue
            try:
                prev = signal.getsignal(sig_num)
                signal.signal(sig_num, _handle_sig)
                prev_signals.append((sig_num, prev))
            except (ValueError, OSError):
                pass

        serve_thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.25},
            name="lts-gui-http",
            daemon=True,
        )
        serve_thread.start()

        url = server.bootstrap_url
        print("=== LeftToSolve Fleet GUI ===", flush=True)
        print(f"Workspace: {ws_root}", flush=True)
        print(f"Local URL: {url}", flush=True)
        print("Press Ctrl+C to stop the GUI server (running background daemons stay alive).", flush=True)

        if open_browser:
            def _open_browser_bg() -> None:
                if server.stop_event.is_set():
                    return
                _launched, method, _tmp = launch_ui_window(
                    url,
                    prefer_app_window=prefer_app_window,
                    use_redirect_file=True,
                    on_temp_dir=server.register_redirect_dir,
                )
                print(f"Opened UI via: {method}", flush=True)

            threading.Thread(target=_open_browser_bg, name="lts-gui-browser", daemon=True).start()

        while not server.stop_event.wait(timeout=0.25):
            if not serve_thread.is_alive():
                break
    except KeyboardInterrupt:
        server.stop_event.set()
    finally:
        for sig_num, prev in reversed(prev_signals):
            try:
                signal.signal(sig_num, prev)
            except (ValueError, OSError):
                pass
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
        _remove_instance_record(instance_rec_path, server.relaunch_secret)
    return 0
