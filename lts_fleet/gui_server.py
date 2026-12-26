"""Zero-dependency local HTTP GUI server (`127.0.0.1`) for `lts-fleet ui`.

Security guarantees:
  - Loopback-only binding (`127.0.0.1`, `localhost`, or `::1`).
  - Strict `Host` header verification matching the bound address & port (blocks DNS rebinding).
  - Per-launch cryptographic session token (`secrets.token_urlsafe(24)`).
  - Mutating `POST` routes require the `X-LTS-Token` header AND loopback `Origin` match (blocks CSRF).
  - Strict `Content-Security-Policy` with zero external CDN dependencies (100% offline).
  - Static assets served strictly via an explicit filename allowlist inside `lts_fleet/web/`.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import signal
import socketserver
import subprocess
import sys
import threading
import webbrowser
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .service import FleetService

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_MAX_BODY_BYTES = 1024 * 1024  # 1 MiB max JSON request body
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


def _find_chromium_app_binary() -> str | None:
    """Locate Edge/Chrome/Chromium for optional chromeless `--app=` desktop window mode."""
    if sys.platform == "win32":
        cands = [
            Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Google" / "Chrome" / "Application" / "chrome.exe",
            Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")) / "Google" / "Chrome" / "Application" / "chrome.exe",
            Path(os.environ.get("LOCALAPPDATA", "")) / "Google" / "Chrome" / "Application" / "chrome.exe",
        ]
        for p in cands:
            if p.is_file():
                return str(p)
        return shutil.which("msedge") or shutil.which("chrome")
    if sys.platform == "darwin":
        cands = [
            Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            Path("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
            Path("/Applications/Chromium.app/Contents/MacOS/Chromium"),
        ]
        for p in cands:
            if p.is_file():
                return str(p)
        return None
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"):
        found = shutil.which(name)
        if found:
            return found
    return None


def launch_ui_window(url: str, *, prefer_app_window: bool = True) -> str:
    """Open the local GUI in a chromeless Chromium/Edge app window or fall back to the default browser."""
    if prefer_app_window:
        browser_bin = _find_chromium_app_binary()
        if browser_bin:
            try:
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
                subprocess.Popen([browser_bin, f"--app={url}", "--window-size=1280,860"], **kwargs)
                return f"app-window ({Path(browser_bin).name})"
            except OSError:
                pass
    try:
        if webbrowser.open(url):
            return "default-browser"
    except Exception:
        pass
    return "manual-url"


class FleetGuiServer(ThreadingHTTPServer):
    """Loopback ThreadingHTTPServer carrying the shared `FleetService` and session token."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        service: FleetService,
        *,
        auth_token: str | None = None,
        verbose: bool = False,
    ):
        self.service = service
        self.auth_token = auth_token or secrets.token_urlsafe(24)
        self.verbose = verbose
        self.web_dir = _WEB_DIR
        super().__init__(server_address, _FleetGuiHandler)

    def server_bind(self) -> None:
        """Bind loopback socket directly without HTTPServer's slow `socket.getfqdn()` reverse-DNS lookup."""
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
        host_display = f"[{self.bound_host}]" if ":" in self.bound_host else self.bound_host
        return f"http://{host_display}:{self.bound_port}"

    @property
    def tokenized_url(self) -> str:
        return f"{self.base_url}/?token={self.auth_token}"

    def allowed_hosts(self) -> set[str]:
        p = self.bound_port
        return {
            f"127.0.0.1:{p}",
            f"localhost:{p}",
            f"[::1]:{p}",
            f"{self.bound_host}:{p}",
        }

    def allowed_origins(self) -> set[str]:
        return {f"http://{h}" for h in self.allowed_hosts()}


class _FleetGuiHandler(BaseHTTPRequestHandler):
    server: FleetGuiServer  # type: ignore[assignment]
    protocol_version = "HTTP/1.1"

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
    ) -> None:
        self.send_response(status)
        self._common_headers(content_type=content_type, content_length=len(body), extra=extra_headers)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, data: Any) -> None:
        body = (json.dumps(data, separators=(",", ":")) + "\n").encode("utf-8")
        self._send_bytes(status, body, content_type="application/json; charset=utf-8")

    def _check_host(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        return host in self.server.allowed_hosts()

    def _cookie_token(self) -> str:
        raw = self.headers.get("Cookie") or ""
        if not raw:
            return ""
        c = SimpleCookie()
        try:
            c.load(raw)
        except Exception:
            return ""
        morsel = c.get("lts_token")
        return morsel.value if morsel is not None else ""

    def _header_token(self) -> str:
        return (self.headers.get("X-LTS-Token") or "").strip()

    def _has_valid_token(self, *, require_header: bool = False) -> bool:
        expected = self.server.auth_token
        htok = self._header_token()
        if htok and secrets.compare_digest(htok, expected):
            return True
        if require_header:
            return False
        ctok = self._cookie_token()
        return bool(ctok and secrets.compare_digest(ctok, expected))

    def _check_origin_for_post(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip().lower()
        if not origin:
            return True  # Non-browser API clients (curl/tests) sending X-LTS-Token
        return origin in self.server.allowed_origins()

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header.") from exc
        if length < 0 or length > _MAX_BODY_BYTES:
            raise ValueError(f"Request body exceeds {_MAX_BODY_BYTES} byte limit.")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"Invalid JSON request body: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON request body must be an object.")
        return parsed

    def _serve_unauthorized_page(self) -> None:
        html = (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>LeftToSolve Fleet — Session Required</title></head>"
            "<body style='font-family:system-ui,sans-serif;padding:2rem;max-width:560px;margin:auto;color:#1f2937;'>"
            "<h2>Session Token Required</h2>"
            "<p>Open LeftToSolve Fleet using the tokenized local URL printed by <code>lts-fleet ui</code> "
            "(or launch from the desktop shortcut).</p>"
            "</body></html>"
        ).encode("utf-8")
        self._send_bytes(HTTPStatus.UNAUTHORIZED, html, content_type="text/html; charset=utf-8")

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        if not self._check_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid Host header."})
            return

        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        # Health endpoint (unauthenticated minimal liveness check for packaging smoke tests)
        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"ok": True, "service": "lefttosolve-fleet-gui"})
            return

        # Static assets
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

        # Root HTML shell with one-time query-token -> cookie bootstrap
        if path in ("/", "/index.html"):
            qtok = (qs.get("token") or [""])[0].strip()
            if qtok:
                if secrets.compare_digest(qtok, self.server.auth_token):
                    cookie = f"lts_token={self.server.auth_token}; Path=/; SameSite=Strict"
                    self._send_bytes(
                        HTTPStatus.FOUND,
                        b"",
                        content_type="text/plain; charset=utf-8",
                        extra_headers={"Set-Cookie": cookie, "Location": "/"},
                    )
                    return
                self._serve_unauthorized_page()
                return

            if not self._has_valid_token(require_header=False):
                self._serve_unauthorized_page()
                return

            idx_path = self.server.web_dir / "index.html"
            if not idx_path.is_file():
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "UI index.html missing."})
                return
            self._send_bytes(HTTPStatus.OK, idx_path.read_bytes(), content_type="text/html; charset=utf-8")
            return

        # Authenticated API GET routes
        if not path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})
            return

        if not self._has_valid_token(require_header=False):
            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Unauthorized: missing or invalid session token."})
            return

        svc = self.server.service
        try:
            if path == "/api/bootstrap":
                self._send_json(HTTPStatus.OK, svc.get_bootstrap())
                return
            if path == "/api/overview":
                win = int((qs.get("window_minutes") or ["20"])[0])
                self._send_json(HTTPStatus.OK, svc.get_overview(window_minutes=win))
                return
            if path == "/api/doctor":
                self._send_json(HTTPStatus.OK, svc.get_doctor())
                return
            if path == "/api/prompts":
                regen = (qs.get("regenerate") or ["0"])[0].lower() in ("1", "true", "yes")
                self._send_json(HTTPStatus.OK, svc.get_prompts(regenerate=regen))
                return
            if path == "/api/settings":
                self._send_json(HTTPStatus.OK, svc.get_settings())
                return
            if path == "/api/wizard/provision":
                since = int((qs.get("since") or ["0"])[0])
                self._send_json(HTTPStatus.OK, svc.get_provision_job(since=since))
                return
            if path == "/api/daemons/log":
                dname = (qs.get("name") or [""])[0]
                max_l = int((qs.get("lines") or ["120"])[0])
                self._send_json(HTTPStatus.OK, svc.get_daemon_log(dname, max_lines=max_l))
                return
            if path == "/api/overseer/inbox":
                w = (qs.get("worker") or [""])[0]
                unread = (qs.get("unread") or ["0"])[0].lower() in ("1", "true", "yes")
                self._send_json(HTTPStatus.OK, svc.get_worker_inbox(w, unread_only=unread))
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown API endpoint: {path}"})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})

    def do_POST(self) -> None:
        if not self._check_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid Host header."})
            return

        if not self._check_origin_for_post():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Cross-origin POST rejected."})
            return

        if not self._has_valid_token(require_header=True):
            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Missing or invalid X-LTS-Token header."})
            return

        parsed = urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        svc = self.server.service
        try:
            if path == "/api/workspace/switch":
                res = svc.switch_workspace(
                    str(body.get("workspace_dir") or ""),
                    create_dir=bool(body.get("create_dir", False)),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/daemons/up":
                res = svc.start_daemons(only=str(body.get("only") or "all"))
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/daemons/down":
                res = svc.stop_daemons(
                    only=str(body.get("only") or "all"),
                    timeout_sec=float(body.get("timeout_sec", 5.0)),
                )
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/daemons/restart":
                res = svc.restart_daemons(only=str(body.get("only") or "all"))
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/fleet/pause":
                res = svc.pause(
                    reason=str(body.get("reason") or "owner_pause"),
                    project_wide=bool(body.get("project_wide", False)),
                )
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/fleet/resume":
                res = svc.resume(project_wide=bool(body.get("project_wide", False)))
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/fleet/speed":
                res = svc.set_aggressiveness(str(body.get("aggressiveness") or ""))
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, res)
                return
            if path == "/api/overseer/spot-check":
                res = svc.spot_check(
                    recent_minutes=int(body.get("recent_minutes", 45)),
                    worker=str(body.get("worker") or ""),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/overseer/race-check":
                res = svc.race_check(
                    auto_nudge=bool(body.get("auto_nudge", False)),
                    touch_unraced=bool(body.get("touch_unraced", False)),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/overseer/nudge":
                rec = svc.send_nudge(
                    str(body.get("worker") or ""),
                    str(body.get("message") or ""),
                    severity=str(body.get("severity") or "warn"),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "record": rec})
                return
            if path == "/api/overseer/prune-scratch":
                res = svc.prune_scratch_files(
                    older_than_hours=float(body.get("older_than_hours", 24.0)),
                    dry_run=bool(body.get("dry_run", False)),
                    worker=str(body.get("worker") or ""),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/overseer/prune-artifacts":
                res = svc.prune_staged_artifacts(
                    older_than_hours=float(body.get("older_than_hours", 48.0)),
                    dry_run=bool(body.get("dry_run", False)),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/wizard/ssh-key":
                res = svc.generate_ssh_key(
                    handle=str(body.get("handle") or ""),
                    key_path=str(body.get("key_path") or ""),
                )
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, res)
                return
            if path == "/api/wizard/provision":
                res = svc.start_provision_job(body)
                self._send_json(HTTPStatus.ACCEPTED, {"ok": True, **res})
                return
            if path == "/api/prompts/regenerate":
                res = svc.get_prompts(regenerate=True)
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            if path == "/api/settings":
                res = svc.save_settings(body, auto_regen_prompts=bool(body.get("_auto_regen_prompts", True)))
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
                self._send_json(status, res)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown API endpoint: {path}"})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
        except RuntimeError as exc:
            self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error": str(exc)})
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
    clean_host = (host or "127.0.0.1").strip()
    if clean_host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to bind GUI to non-loopback host {clean_host!r}. "
            f"Allowed hosts: {', '.join(sorted(_LOOPBACK_HOSTS))}."
        )
    if port < 0 or port > 65535:
        raise ValueError(f"Invalid port {port}: must be 0..65535.")
    service = FleetService(config_path=config_path)
    return FleetGuiServer((clean_host, int(port)), service, auth_token=auth_token, verbose=verbose)


def run_gui_server(
    config_path: str | Path | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    open_browser: bool = True,
    prefer_app_window: bool = True,
    verbose: bool = False,
) -> int:
    """Start the local GUI server, open browser/app window, and block until Ctrl+C / SIGTERM."""
    server = create_gui_server(config_path=config_path, host=host, port=port, verbose=verbose)
    url = server.tokenized_url
    print("=== LeftToSolve Fleet GUI ===", flush=True)
    print(f"Workspace: {server.service.config_path.parent}", flush=True)
    print(f"Local URL: {url}", flush=True)
    print("Press Ctrl+C to stop the GUI server (running background daemons stay alive).", flush=True)

    if open_browser:
        mode = launch_ui_window(url, prefer_app_window=prefer_app_window)
        print(f"Opened UI via: {mode}", flush=True)

    stop_event = threading.Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    prev_int = signal.getsignal(signal.SIGINT)
    prev_term = signal.getsignal(signal.SIGTERM) if hasattr(signal, "SIGTERM") else None
    try:
        signal.signal(signal.SIGINT, _handle_sig)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _handle_sig)
    except ValueError:
        # Not main thread (e.g. embedded test runner)
        pass

    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        try:
            signal.signal(signal.SIGINT, prev_int)
            if prev_term is not None and hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, prev_term)
        except ValueError:
            pass
    return 0
