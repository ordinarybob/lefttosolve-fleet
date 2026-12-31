"""HTTP+JSON remote compile worker daemon (`CompileWorkerServer`) and client (`HTTPCompileBackend`)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import platform
import re
import secrets
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zlib
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from ..armada.contracts import ArmadaError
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
    _validate_oma_check_verdict,
)
from ..config import (
    CONFIG_FIELD_BOUNDS,
    DEFAULT_COMPILE_WORKER_PORT,
    REDACTED_SENTINEL,
    FleetConfig,
    build_clean_subprocess_env,
    derive_rss_cap_mb,
    is_blocked_metadata_or_link_local_host,
    is_link_or_junction,
    is_workspace_trusted_for_plugins,
    redact_text_secrets,
    replace_with_retry,
    sanitize_error_for_client,
    validate_problem_id,
)
from ..resources import (
    AGGRESSIVENESS_PROFILES,
    ManagedProcResult,
    _assign_win_job,
    _close_win_handle,
    _create_win_kill_on_close_job,
    _decode_stream,
    _linux_tree_rss_mb,
    _macos_tree_rss_mb,
    _win_tree_rss_mb,
    apply_nice_prefix,
    compute_budget,
    lock_owner_is_alive,
    probe_host,
    process_start_id,
    run_managed_subprocess,
    terminate_process_tree,
)
from . import (
    MAX_OLEAN_TRANSFER_BYTES,
    _acquire_lake_build_lock,
    _collect_compile_bundle,
    _collect_verify_data_files,
    _collect_verify_prereqs,
    _extract_fc_imports,
    _extract_oma_imports,
    _fallback_local_enabled,
    _local_toolchain_sha256,
    _package_local_transfer_batch,
    _reject_json_constant,
    _release_lake_build_lock,
    _resolve_fc_write,
    _resolve_olean_out,
    _resolve_oma_write,
    _safe_rel_path,
    _should_retry_verify_with_longtail_data,
    _toolchain_sha256,
    _validate_extra_args,
    _validate_fc_module,
    _validate_fc_write_rel,
    cleanup_packaged_batch_rows,
    compute_remote_slots,
    encode_olean_artifact,
    has_functional_local_lake,
    inject_transfer_batch_blobs,
    is_oma_tree_fresh,
    olean_platform_subdir,
    oma_root_lock_name,
    order_prereq_rels,
    remote_oma_verify_lock,
    resolve_remote_compile_limits,
    strip_lean_guillemets,
    sync_verify_data_files,
    write_if_changed,
    write_olean_and_trace,
    write_oma_trace,
)

_DEFAULT_RUN_MANAGED_SUBPROCESS = run_managed_subprocess

_MAX_REQUEST_BYTES = 16 * 1024 * 1024  # 16 MiB hard body cap
_MAX_RESPONSE_BYTES = 32 * 1024 * 1024  # 32 MiB hard client response cap
_MAX_ERROR_BODY_BYTES = 65536
_MAX_JSON_DEPTH = 128
_MAX_HEALTH_TIMEOUT_SEC = 15.0
_MAX_CONCURRENT_REQUESTS = 16
_MAX_CONCURRENT_VERIFY_REQUESTS = 4
_TRANSIENT_HTTP_CODES: frozenset[int] = frozenset({429, 502, 503, 504})
_PERMANENT_HTTP_CODES: frozenset[int] = frozenset({400, 401, 403, 404, 405, 411, 413, 414, 415, 422})
_TOKEN_HEADER = "X-LTS-Worker-Token"
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z")
_ALREADY_QUEUED_RE = re.compile(r"\balready queued\b", re.I)
_RES_BOUNDS = CONFIG_FIELD_BOUNDS["resources"]
_THREADS_MIN = int(_RES_BOUNDS["lean_threads"]["min"])
_THREADS_MAX = int(_RES_BOUNDS["lean_threads"]["max"])
_MEM_MIN_MB = int(_RES_BOUNDS["lean_memory_mb"]["min"])
_MEM_MAX_MB = int(_RES_BOUNDS["lean_memory_mb"]["max"])
_COMPILE_TIMEOUT_MIN = int(_RES_BOUNDS["compile_timeout_sec"]["min"])
_COMPILE_TIMEOUT_MAX = int(_RES_BOUNDS["compile_timeout_sec"]["max"])
_SLOT_WAIT_MIN = float(_RES_BOUNDS["slot_wait_timeout_sec"]["min"])
_SLOT_WAIT_MAX = float(_RES_BOUNDS["slot_wait_timeout_sec"]["max"])
_LAKE_LOCK_MIN_STALE_SEC = 4200.0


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


def _sanitize_worker_error(
    exc_or_msg: Any,
    *,
    extra_secrets: tuple[str, ...] = (),
    max_len: int = 240,
) -> str:
    raw = "" if exc_or_msg is None else (exc_or_msg if isinstance(exc_or_msg, str) else str(exc_or_msg))
    for sec in sorted({s for s in extra_secrets if s and len(s) >= 6}, key=len, reverse=True):
        raw = raw.replace(sec, REDACTED_SENTINEL)
    return sanitize_error_for_client(raw, max_len=max_len)


def _bounded_node_float(
    raw: Any,
    *,
    default: float,
    lo: float,
    hi: float | None = None,
) -> float:
    if raw is None or isinstance(raw, bool):
        val = float(default)
    else:
        try:
            val = float(raw)
        except (TypeError, ValueError, OverflowError):
            val = float(default)
        if not math.isfinite(val):
            val = float(default)
    val = max(lo, val)
    if hi is not None:
        val = min(hi, val)
    return val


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
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {"metadata.google.internal", "metadata.goog", "instance-data"}
)


def _is_loopback_host(host: str) -> bool:
    h = str(host or "").strip().lower()
    if not h:
        return False
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def _is_blocked_metadata_or_link_local(host: str) -> bool:
    return is_blocked_metadata_or_link_local_host(host)


def _validate_http_worker_url(url: str, *, allow_insecure_http: bool = False) -> str:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError(f"HTTP worker URL contains invalid control characters: {sanitize_error_for_client(url)!r}")
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported HTTP worker URL scheme {scheme!r}: expected http or https.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError(f"HTTP worker URL is missing hostname: {sanitize_error_for_client(url)!r}")
    if _is_blocked_metadata_or_link_local(host):
        raise ValueError(f"Refusing link-local or cloud metadata HTTP worker host: {host!r}")
    if scheme == "http" and not _is_loopback_host(host) and not allow_insecure_http:
        raise ValueError(
            f"Refusing plaintext HTTP compile-worker URL for non-loopback host {host!r}. "
            "Use an SSH tunnel to http://127.0.0.1:<port>, use https://, or explicitly set "
            "allow_insecure_http=True on a trusted private network."
        )
    return url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable HTTP redirects so X-LTS-Worker-Token is never forwarded or downgraded."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are disabled for compile-worker requests",
            headers,
            fp,
        )


def _clamp_int(raw: Any, *, default: int, lo: int, hi: int, field: str) -> int:
    if raw is None:
        val = default
    elif isinstance(raw, bool):
        raise ValueError(f"{field!r} must be an integer, not bool.")
    elif isinstance(raw, float) and not math.isfinite(raw):
        raise ValueError(f"{field!r} must be a finite integer.")
    else:
        try:
            val = int(raw)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"{field!r} must be an integer.") from exc
    return max(lo, min(hi, val))


def _clamp_float(raw: Any, *, default: float, lo: float, hi: float, field: str) -> float:
    if raw is None:
        val = default
    elif isinstance(raw, bool):
        raise ValueError(f"{field!r} must be a number, not bool.")
    else:
        try:
            val = float(raw)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"{field!r} must be a number.") from exc
    if not math.isfinite(val):
        raise ValueError(f"{field!r} must be finite.")
    return max(lo, min(hi, val))


def _reap_dead_oma_batch_locks(oma_dir: Path, *, grace_sec: float = 15.0) -> None:
    """Safely remove confirmed dead-PID `.oma/batch/{lock,send.lock}` artifacts before running `oma.sh`."""
    batch_dir = Path(oma_dir) / ".oma" / "batch"
    if is_link_or_junction(Path(oma_dir) / ".oma") or is_link_or_junction(batch_dir):
        return
    if not batch_dir.is_dir():
        return
    now = time.time()
    for name in ("lock", "send.lock"):
        lock_entry = batch_dir / name
        if is_link_or_junction(lock_entry) or not lock_entry.exists():
            continue
        pid_file = (lock_entry / "pid") if lock_entry.is_dir() else lock_entry
        if is_link_or_junction(pid_file) or not pid_file.is_file():
            continue
        try:
            mtime = max(lock_entry.stat().st_mtime, pid_file.stat().st_mtime)
            if (now - mtime) < grace_sec:
                continue
            raw = pid_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if not raw:
            continue
        meta: dict[str, Any] | None = None
        if raw.startswith("{"):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    meta = parsed
            except Exception:
                meta = None
        elif _ASCII_DIGITS_RE.fullmatch(raw):
            pid_val = int(raw)
            if pid_val > 0:
                meta = {"pid": pid_val}
                if lock_entry.is_dir():
                    for key in ("boot_id", "proc_start"):
                        aux_f = lock_entry / key
                        if aux_f.is_file() and not is_link_or_junction(aux_f):
                            try:
                                aux_val = aux_f.read_text(encoding="utf-8", errors="replace").strip()
                            except OSError:
                                aux_val = ""
                            if aux_val:
                                meta[key] = aux_val
        if meta is None or lock_owner_is_alive(meta):
            continue
        try:
            if lock_entry.is_dir():
                for fname in ("pid", "boot_id", "proc_start", "ts", "host"):
                    fp = lock_entry / fname
                    if fp.is_file() and not is_link_or_junction(fp):
                        fp.unlink(missing_ok=True)
                lock_entry.rmdir()
            else:
                lock_entry.unlink(missing_ok=True)
        except OSError:
            pass


def _is_explicit_resource_setting(
    sources: tuple[dict[str, Any] | None, ...],
    key: str,
) -> bool:
    for src in sources:
        if not isinstance(src, dict) or key not in src:
            continue
        val = src[key]
        if val is None or isinstance(val, bool):
            continue
        if isinstance(val, str) and val.strip().lower() == "auto":
            continue
        return True
    return False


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


class _WorkerRequestError(Exception):
    def __init__(self, status: int, message: str, *, close_connection: bool = False):
        super().__init__(message)
        self.status = int(status)
        self.close_connection = bool(close_connection)


class _CompileWorkerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30.0
    server: "CompileWorkerServer"

    def log_message(self, format: str, *args: Any) -> None:
        if getattr(self.server, "verbose", False):
            sys.stderr.write(f"[compile-worker] {self.address_string()} - {format % args}\n")

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        close_connection: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = (json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(str(k), str(v))
        if close_connection:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(raw)

    def _check_auth(self) -> bool:
        expected = (getattr(self.server, "auth_token", "") or "").strip()
        if not expected:
            return False
        provided = (self.headers.get(_TOKEN_HEADER) or "").strip()
        if not provided:
            return False
        return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))

    def _read_json_body(self) -> dict[str, Any]:
        if self.headers.get_all("Transfer-Encoding"):
            raise _WorkerRequestError(
                HTTPStatus.BAD_REQUEST,
                "Transfer-Encoding is not supported; send explicit Content-Length.",
                close_connection=True,
            )
        cl_values = self.headers.get_all("Content-Length")
        if not cl_values:
            raise _WorkerRequestError(
                HTTPStatus.LENGTH_REQUIRED,
                "Content-Length header is required.",
                close_connection=True,
            )
        if len(cl_values) != 1:
            raise _WorkerRequestError(
                HTTPStatus.BAD_REQUEST,
                "Multiple Content-Length headers are not permitted.",
                close_connection=True,
            )
        cl_str = cl_values[0].strip()
        if not _ASCII_DIGITS_RE.fullmatch(cl_str):
            raise _WorkerRequestError(
                HTTPStatus.BAD_REQUEST,
                "Invalid Content-Length header.",
                close_connection=True,
            )
        if len(cl_str) > 32:
            raise _WorkerRequestError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Request body exceeds {_MAX_REQUEST_BYTES} byte limit.",
                close_connection=True,
            )
        length = int(cl_str)
        if length > _MAX_REQUEST_BYTES:
            raise _WorkerRequestError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Request body exceeds {_MAX_REQUEST_BYTES} byte limit.",
                close_connection=True,
            )
        if length == 0:
            raw = b"{}"
        else:
            try:
                raw = self.rfile.read(length)
            except (TimeoutError, socket.timeout) as exc:
                raise _WorkerRequestError(
                    HTTPStatus.REQUEST_TIMEOUT,
                    "Timed out reading HTTP request body.",
                    close_connection=True,
                ) from exc
            if len(raw) != length:
                raise _WorkerRequestError(
                    HTTPStatus.BAD_REQUEST,
                    "Truncated HTTP request body.",
                    close_connection=True,
                )
        try:
            decoded = raw.decode("utf-8")
            _check_json_nesting_depth(decoded, _MAX_JSON_DEPTH)
            data = json.loads(decoded, parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            err_msg = _sanitize_worker_error(
                exc,
                extra_secrets=(getattr(self.server, "auth_token", ""),),
            )
            raise _WorkerRequestError(HTTPStatus.BAD_REQUEST, f"Invalid JSON body: {err_msg}") from exc
        if not isinstance(data, dict):
            raise _WorkerRequestError(HTTPStatus.BAD_REQUEST, "JSON request body must be an object.")
        return data

    def do_GET(self) -> None:
        if not self._check_auth():
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"ok": False, "error": f"Missing or invalid {_TOKEN_HEADER} header."},
                close_connection=True,
            )
            return
        path = urlparse(self.path).path.rstrip("/") or "/"
        # Keep /v1/health outside _req_sem so health probes stay responsive under full load.
        if path == "/v1/health":
            info = self.server.health_payload()
            status = HTTPStatus.SERVICE_UNAVAILABLE if self.server.maintenance else HTTPStatus.OK
            self._send_json(status, info)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown route: {path}"})

    def do_POST(self) -> None:
        if not self._check_auth():
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"ok": False, "error": f"Missing or invalid {_TOKEN_HEADER} header."},
                close_connection=True,
            )
            return
        path = urlparse(self.path).path.rstrip("/") or "/"
        node_agent_routes = (
            "/v1/check-fast",
            "/v1/verify-full",
            "/v1/audit-tier15",
            "/v1/exec-search",
            "/v1/lsp-query",
        )
        if path not in ("/v1/compile", "/v1/verify", "/v1/stage", *node_agent_routes):
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "error": f"Unknown route: {path}"},
                close_connection=True,
            )
            return
        if self.server.maintenance:
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {
                    "ok": False,
                    "error": "Compile worker is in maintenance mode.",
                    "maintenance": True,
                    "busy": False,
                    "saturated": False,
                    "node_id": self.server.node_id,
                },
                close_connection=True,
            )
            return
        is_verify = path in ("/v1/verify", "/v1/verify-full")
        sem = self.server._verify_sem if is_verify else self.server._req_sem
        if not sem.acquire(blocking=False):
            lane = "verify lane" if is_verify else "concurrency limit"
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {
                    "ok": False,
                    "error": f"Compile worker {lane} saturated (busy).",
                    "busy": True,
                    "saturated": True,
                    "maintenance": False,
                    "node_id": self.server.node_id,
                },
                close_connection=True,
                extra_headers={"Retry-After": "5"},
            )
            return
        cur_thread = threading.current_thread()
        self.server._register_handler(cur_thread)
        try:
            try:
                body = self._read_json_body()
            except _WorkerRequestError as exc:
                self._send_json(exc.status, {"ok": False, "error": str(exc)}, close_connection=exc.close_connection)
                return

            try:
                if path == "/v1/compile":
                    res = self.server.handle_compile(body)
                elif path == "/v1/verify":
                    res = self.server.handle_verify(body)
                elif path == "/v1/stage":
                    if (
                        "root_id" in body
                        and "prereqs" not in body
                        and "modules" not in body
                        and "build_missing" not in body
                    ):
                        res = self.server.node_agent.handle_stage(body)
                    else:
                        res = self.server.handle_stage(body)
                elif path == "/v1/check-fast":
                    try:
                        self.server._acquire_slot(
                            timeout_sec=self.server.slot_wait_timeout_sec,
                            priority="interactive",
                        )
                    except TimeoutError as exc:
                        self._send_json(
                            HTTPStatus.SERVICE_UNAVAILABLE,
                            {
                                "ok": False,
                                "error": _sanitize_worker_error(exc),
                                "busy": True,
                                "saturated": True,
                                "node_id": self.server.node_id,
                            },
                            close_connection=True,
                            extra_headers={"Retry-After": "5"},
                        )
                        return
                    try:
                        res = self.server.node_agent.handle_check_fast(body)
                    finally:
                        self.server._release_slot(priority="interactive")
                elif path == "/v1/verify-full":
                    with self.server._slot_cond:
                        self.server._active_verifies += 1
                    slot_held = False
                    try:
                        try:
                            self.server._acquire_slot(
                                timeout_sec=self.server.slot_wait_timeout_sec,
                                priority="shipping",
                            )
                            slot_held = True
                        except TimeoutError as exc:
                            self._send_json(
                                HTTPStatus.SERVICE_UNAVAILABLE,
                                {
                                    "ok": False,
                                    "error": _sanitize_worker_error(exc),
                                    "busy": True,
                                    "saturated": True,
                                    "node_id": self.server.node_id,
                                },
                                close_connection=True,
                                extra_headers={"Retry-After": "5"},
                            )
                            return
                        res = self.server.node_agent.handle_verify_full(body)
                    finally:
                        if slot_held:
                            self.server._release_slot(priority="shipping")
                        with self.server._slot_cond:
                            self.server._active_verifies = max(0, self.server._active_verifies - 1)
                elif path == "/v1/audit-tier15":
                    res = self.server.node_agent.handle_audit_tier15(body)
                elif path == "/v1/exec-search":
                    res = self.server.node_agent.handle_exec_search(body)
                else:
                    res = self.server.node_agent.handle_lsp_query(body)
                self._send_json(HTTPStatus.OK, res)
            except ArmadaError as exc:
                payload = exc.to_dict()
                payload["message"] = _sanitize_worker_error(
                    payload.get("message", ""),
                    extra_secrets=(getattr(self.server, "auth_token", ""),),
                    max_len=400,
                )
                self._send_json(exc.status_code, payload)
            except ValueError as exc:
                err_msg = _sanitize_worker_error(
                    exc,
                    extra_secrets=(getattr(self.server, "auth_token", ""),),
                )
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err_msg})
            except Exception as exc:
                if getattr(self.server, "verbose", False):
                    err_msg = _sanitize_worker_error(
                        exc,
                        extra_secrets=(getattr(self.server, "auth_token", ""),),
                    )
                else:
                    err_msg = "Internal compile worker error."
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": err_msg})
        finally:
            self.server._unregister_handler(cur_thread)
            sem.release()


class CompileWorkerServer(ThreadingHTTPServer):
    """Standalone HTTP+JSON remote Lean compile & verify worker daemon."""

    daemon_threads = True
    allow_reuse_address = sys.platform != "win32"

    def __init__(
        self,
        server_address: tuple[str, int],
        cfg: FleetConfig,
        *,
        token: str | None = None,
        node_id: str | None = None,
        fc_dir: Path | None = None,
        oma_dir: Path | None = None,
        max_slots: int | None = None,
        lean_threads: int | None = None,
        lean_memory_mb: int | None = None,
        aggressiveness: str | None = None,
        maintenance: bool = False,
        verbose: bool = False,
        shutdown_grace_sec: float = 3.0,
        node_agent: Any = None,
    ):
        host, port = server_address
        host_norm = str(host).strip()
        is_loopback = _is_loopback_host(host_norm)
        if token is None:
            stripped_token = (os.environ.get("LTS_WORKER_TOKEN") or "").strip()
        else:
            stripped_token = str(token).strip()
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in stripped_token):
            raise ValueError("Auth token must not contain control characters.")
        if not stripped_token:
            if not is_loopback:
                raise ValueError(
                    "A non-empty auth token (via LTS_WORKER_TOKEN, --token-file, or token=) "
                    "is required on non-loopback binds."
                )
            self.auth_token: str = secrets.token_urlsafe(32)
            self._ephemeral_token: bool = True
        else:
            self.auth_token = stripped_token
            self._ephemeral_token = False

        self.address_family = socket.AF_INET6 if ":" in host_norm else socket.AF_INET
        self.cfg = cfg
        self.node_id: str = (node_id or socket.gethostname() or "http-worker").strip()
        self.fc_dir: Path = (fc_dir or cfg.paths.fc_root).resolve()
        self.oma_dir: Path = (oma_dir or cfg.paths.oma_root).resolve()
        self.verbose = bool(verbose)
        self.maintenance = bool(maintenance)
        self.stop_event = threading.Event()
        self._shutdown_grace_sec = max(0.1, float(shutdown_grace_sec))

        cand_aggr = aggressiveness.strip().lower() if isinstance(aggressiveness, str) else ""
        self.aggressiveness = cand_aggr if cand_aggr in AGGRESSIVENESS_PROFILES else "max"

        snap = probe_host()
        self._logical_cpus = max(1, int(getattr(snap, "logical_cpus", 0) or os.cpu_count() or 1))
        server_opts: dict[str, Any] = {"aggressiveness": self.aggressiveness}
        if max_slots is not None:
            server_opts["max_slots"] = max_slots
        if lean_threads is not None:
            server_opts["lean_threads"] = lean_threads
        if lean_memory_mb is not None:
            server_opts["lean_memory_mb"] = lean_memory_mb
        limits = resolve_remote_compile_limits(cfg, node_cfg=None, options=server_opts, host_snap=snap)

        res_cfg = cfg.data.get("resources") if isinstance(cfg.data, dict) else None
        eff_max_slots_override = max_slots
        if eff_max_slots_override is None and _is_explicit_resource_setting((res_cfg,), "max_concurrent_compiles"):
            eff_max_slots_override = limits["max_concurrent_compiles"]
        self.max_slots = compute_remote_slots(
            snap.total_ram_gb,
            max_slots_override=eff_max_slots_override,
            logical_cpus=snap.logical_cpus,
            aggressiveness=self.aggressiveness,
        )
        self.lean_threads = limits["lean_threads"]
        self.lean_memory_mb = limits["lean_memory_mb"]
        self.rss_cap_mb = limits["rss_cap_mb"]
        self.compile_timeout_sec = limits["compile_timeout_sec"]
        self.slot_wait_timeout_sec = limits["slot_wait_timeout_sec"]

        self._req_sem = threading.BoundedSemaphore(_MAX_CONCURRENT_REQUESTS)
        self._verify_sem = threading.BoundedSemaphore(_MAX_CONCURRENT_VERIFY_REQUESTS)
        self._slot_cond = threading.Condition(threading.Lock())
        self._active_slots = 0
        self._active_interactive = 0
        self._active_verifies = 0
        self._root_locks_guard = threading.Lock()
        self._root_locks: dict[str, threading.Lock] = {}
        self._worker_locks_guard = threading.Lock()
        self._worker_locks: dict[str, threading.Lock] = {}
        self._active_procs_lock = threading.Lock()
        self._active_procs: dict[int, str] = {}
        self._active_handlers_lock = threading.Lock()
        self._active_handlers: set[threading.Thread] = set()
        self._node_agent_lock = threading.Lock()
        self._node_agent: Any = node_agent
        super().__init__((host_norm, int(port)), _CompileWorkerHandler)

    @property
    def node_agent(self) -> Any:
        if self._node_agent is None:
            with self._node_agent_lock:
                if self._node_agent is None:
                    from ..exec_guard import ExecGuard
                    from ..node_agent import NodeAgentRuntime
                    from ..tmpfs_slots import TmpfsSlotAllocator

                    cleaned_nid = re.sub(r"[^a-z0-9_-]+", "-", str(self.node_id or "").strip().lower()).strip("-_")
                    if not cleaned_nid or not cleaned_nid[0].isalnum():
                        cleaned_nid = f"n-{cleaned_nid}" if cleaned_nid else "http-worker"
                    safe_nid = cleaned_nid[:64]
                    fallback_root = Path(tempfile.gettempdir()) / "lts-node-slots"
                    self._node_agent = NodeAgentRuntime(
                        safe_nid,
                        tmpfs=TmpfsSlotAllocator(safe_nid, fallback_root=fallback_root),
                        exec_guard=ExecGuard(config_enabled=False, cli_enabled=False),
                        lsp_pool=None,
                        toolchain_sha256=_toolchain_sha256(self.fc_dir),
                    )
        return self._node_agent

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
        h = self.bound_host
        disp = f"[{h}]" if ":" in h else h
        return f"http://{disp}:{self.bound_port}"

    def set_maintenance(self, enabled: bool) -> None:
        self.maintenance = bool(enabled)

    def _register_handler(self, thread: threading.Thread) -> None:
        with self._active_handlers_lock:
            self._active_handlers.add(thread)

    def _unregister_handler(self, thread: threading.Thread) -> None:
        with self._active_handlers_lock:
            self._active_handlers.discard(thread)

    def terminate_active_subprocesses(self, *, grace_sec: float = 2.0) -> int:
        """Terminate all tracked active child process trees after verifying process start IDs."""
        with self._active_procs_lock:
            procs = list(self._active_procs.items())
        terminated = 0
        for pid, start_id in procs:
            if terminate_process_tree(pid, expected_start_id=start_id, grace_sec=grace_sec):
                terminated += 1
        return terminated

    def drain_active_work(self, *, grace_sec: float | None = None) -> None:
        """Enter maintenance, wait briefly for active handlers, and terminate surviving child trees."""
        self.set_maintenance(True)
        self.stop_event.set()
        with self._slot_cond:
            self._slot_cond.notify_all()
        wait_total = self._shutdown_grace_sec if grace_sec is None else max(0.0, float(grace_sec))
        deadline = time.monotonic() + wait_total
        cur = threading.current_thread()
        while time.monotonic() < deadline:
            with self._active_handlers_lock:
                pending = [t for t in self._active_handlers if t is not cur and t.is_alive()]
            if not pending:
                break
            time.sleep(min(0.05, max(0.005, deadline - time.monotonic())))
        self.terminate_active_subprocesses(grace_sec=min(2.0, max(0.2, wait_total)))
        join_deadline = time.monotonic() + 1.5
        with self._active_handlers_lock:
            remaining = [t for t in self._active_handlers if t is not cur and t.is_alive()]
        for t in remaining:
            rem = join_deadline - time.monotonic()
            if rem <= 0:
                break
            t.join(timeout=rem)

    def shutdown(self) -> None:
        self.set_maintenance(True)
        self.stop_event.set()
        with self._slot_cond:
            self._slot_cond.notify_all()
        super().shutdown()
        self.drain_active_work(grace_sec=self._shutdown_grace_sec)

    def _run_tracked_subprocess(
        self,
        cmd: list[str],
        *,
        cwd: str | Path | None = None,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        budget: Any = None,
        rss_cap_mb: int = 0,
    ) -> ManagedProcResult:
        """Run a subprocess tracked in `_active_procs` so worker shutdown cleans up child trees."""
        if self.stop_event.is_set():
            return ManagedProcResult(
                returncode=143,
                stdout="",
                stderr="WORKER_SHUTTING_DOWN: refusing to spawn subprocess during shutdown",
                timed_out=False,
                rss_exceeded=False,
            )
        if run_managed_subprocess is not _DEFAULT_RUN_MANAGED_SUBPROCESS:
            return run_managed_subprocess(
                cmd,
                cwd=cwd,
                env=env,
                timeout=timeout,
                budget=budget,
                rss_cap_mb=rss_cap_mb,
            )

        final_cmd = apply_nice_prefix(cmd, budget) if budget is not None else list(cmd)
        kwargs: dict[str, Any] = {
            "cwd": str(cwd) if cwd else None,
            "env": env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
        }
        job: Any = None
        if sys.platform == "win32":
            cflags = subprocess.CREATE_NEW_PROCESS_GROUP | int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
            if budget is not None and getattr(budget, "win_priority", 0):
                cflags |= budget.win_priority
            kwargs["creationflags"] = cflags
            job = _create_win_kill_on_close_job()
        else:
            kwargs["start_new_session"] = True

        proc: subprocess.Popen[bytes] | None = None
        root_start_id = ""
        wd_stop = threading.Event()
        wd_thread: threading.Thread | None = None
        rss_state: dict[str, Any] = {"exceeded": False, "rss_mb": 0.0}
        try:
            proc = subprocess.Popen(final_cmd, **kwargs)
            root_start_id = process_start_id(proc.pid)
            if job:
                _assign_win_job(job, proc.pid, handle=getattr(proc, "_handle", None))
            with self._active_procs_lock:
                self._active_procs[proc.pid] = root_start_id
            if self.stop_event.is_set():
                if job:
                    _close_win_handle(job)
                    job = None
                terminate_process_tree(proc.pid, expected_start_id=root_start_id, grace_sec=1.0)
                try:
                    proc.kill()
                except OSError:
                    pass
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                try:
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
                return ManagedProcResult(
                    returncode=143,
                    stdout="",
                    stderr="WORKER_SHUTTING_DOWN: subprocess aborted during shutdown",
                    timed_out=False,
                    rss_exceeded=False,
                )

            if rss_cap_mb > 0:
                tree_rss_fn: Any = None
                if sys.platform.startswith("linux") and Path("/proc").is_dir():
                    tree_rss_fn = lambda p, thresh: _linux_tree_rss_mb(p, use_pss_if_above_mb=thresh)
                elif sys.platform == "darwin":
                    tree_rss_fn = lambda p, _thresh: _macos_tree_rss_mb(p)
                elif sys.platform == "win32":
                    tree_rss_fn = lambda p, _thresh: _win_tree_rss_mb(p)
                if tree_rss_fn is not None:
                    cap_val = float(rss_cap_mb)
                    high_thresh = cap_val * 0.75
                    target_pid = proc.pid
                    exp_start = root_start_id

                    def _rss_watchdog() -> None:
                        poll_wait = 0.5
                        while not wd_stop.wait(poll_wait):
                            if proc is None or proc.poll() is not None:
                                return
                            rss_mb = tree_rss_fn(target_pid, high_thresh)
                            if rss_mb > cap_val:
                                if wd_stop.is_set() or proc.poll() is not None:
                                    return
                                rss_state["exceeded"] = True
                                rss_state["rss_mb"] = rss_mb
                                terminate_process_tree(target_pid, expected_start_id=exp_start)
                                return
                            poll_wait = 0.5 if rss_mb >= high_thresh else 2.0

                    wd_thread = threading.Thread(target=_rss_watchdog, daemon=True)
                    wd_thread.start()

            out_b, err_b = proc.communicate(timeout=timeout)
            wd_stop.set()
            if wd_thread is not None:
                wd_thread.join(timeout=1.5)
            out_s = _decode_stream(out_b)
            err_s = _decode_stream(err_b)
            if rss_state["exceeded"]:
                note = (
                    f"RSS_CAP_EXCEEDED: {rss_state['rss_mb']:.0f} MiB > {int(rss_cap_mb)} MiB "
                    "— killed to protect host; split or optimize kernel reduction"
                )
                err_s = f"{err_s}\n{note}".strip()
                return ManagedProcResult(137, out_s, err_s, timed_out=False, rss_exceeded=True)
            return ManagedProcResult(int(proc.returncode or 0), out_s, err_s, timed_out=False, rss_exceeded=False)
        except subprocess.TimeoutExpired:
            wd_stop.set()
            if wd_thread is not None:
                wd_thread.join(timeout=1.5)
            if job:
                _close_win_handle(job)
                job = None
            if proc is not None:
                terminate_process_tree(proc.pid, expected_start_id=root_start_id)
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    out_b, err_b = proc.communicate(timeout=5)
                except Exception:
                    out_b, err_b = b"", b""
                    for stream in (proc.stdout, proc.stderr):
                        if stream is not None:
                            try:
                                stream.close()
                            except OSError:
                                pass
            else:
                out_b, err_b = b"", b""
            return ManagedProcResult(124, _decode_stream(out_b), _decode_stream(err_b), timed_out=True, rss_exceeded=False)
        except BaseException:
            wd_stop.set()
            if wd_thread is not None:
                wd_thread.join(timeout=1.5)
            if job:
                _close_win_handle(job)
                job = None
            if proc is not None:
                terminate_process_tree(proc.pid, expected_start_id=root_start_id)
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass
            raise
        finally:
            wd_stop.set()
            if wd_thread is not None:
                wd_thread.join(timeout=1.5)
            if proc is not None:
                with self._active_procs_lock:
                    self._active_procs.pop(proc.pid, None)
            if job:
                _close_win_handle(job)

    def _get_root_lock(self, lock_name: str) -> threading.Lock:
        with self._root_locks_guard:
            lk = self._root_locks.get(lock_name)
            if lk is None:
                lk = threading.Lock()
                self._root_locks[lock_name] = lk
            return lk

    def _get_worker_lock(self, worker: str) -> threading.Lock:
        key = re.sub(r"[^a-zA-Z0-9_-]", "_", str(worker or "").strip().lower())[:48] or "default"
        with self._worker_locks_guard:
            lk = self._worker_locks.get(key)
            if lk is None:
                lk = threading.Lock()
                self._worker_locks[key] = lk
            return lk

    def _can_admit_locked(self, priority: str) -> bool:
        if self._active_slots >= self.max_slots:
            return False
        if priority != "shipping" and self._active_verifies > 0:
            if self.max_slots <= 1:
                return False
            shipping_reserved = min(self.max_slots - 1, max(1, self._active_verifies))
            interactive_cap = max(1, self.max_slots - shipping_reserved)
            if self._active_interactive >= interactive_cap:
                return False
        return True

    def _try_acquire_slot(self, *, priority: str = "interactive") -> bool:
        prio = "shipping" if priority == "shipping" else "interactive"
        with self._slot_cond:
            if not self._can_admit_locked(prio):
                return False
            self._active_slots += 1
            if prio != "shipping":
                self._active_interactive += 1
            return True

    def _acquire_slot(self, timeout_sec: float = 900.0, *, priority: str = "interactive") -> float:
        prio = "shipping" if priority == "shipping" else "interactive"
        t0 = time.monotonic()
        deadline = t0 + max(0.1, float(timeout_sec))
        with self._slot_cond:
            while not self._can_admit_locked(prio):
                if self.stop_event.is_set():
                    raise TimeoutError("Compile worker is shutting down.")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"Timed out waiting for worker compile slot ({self.max_slots} busy).")
                self._slot_cond.wait(timeout=min(0.5, remaining))
            if self.stop_event.is_set():
                raise TimeoutError("Compile worker is shutting down.")
            self._active_slots += 1
            if prio != "shipping":
                self._active_interactive += 1
        return round(time.monotonic() - t0, 2)

    def _release_slot(self, *, priority: str = "interactive") -> None:
        prio = "shipping" if priority == "shipping" else "interactive"
        with self._slot_cond:
            self._active_slots = max(0, self._active_slots - 1)
            if prio != "shipping":
                self._active_interactive = max(0, self._active_interactive - 1)
            self._slot_cond.notify_all()

    def health_payload(self) -> dict[str, Any]:
        snap = probe_host()
        with self._slot_cond:
            active = self._active_slots
        free = max(0, self.max_slots - active)
        saturated = active >= self.max_slots
        tc_sha = _toolchain_sha256(self.fc_dir)
        payload: dict[str, Any] = {
            "ok": not self.maintenance,
            "node_id": self.node_id,
            "os": sys.platform,
            "arch": platform.machine(),
            "cores": snap.logical_cpus,
            "ram_gb": snap.total_ram_gb,
            "max_slots": self.max_slots,
            "active_slots": active,
            "free_slots": free,
            "toolchain_sha256": tc_sha,
            "maintenance": self.maintenance,
            "busy": saturated,
            "saturated": saturated,
        }
        meta = self.node_agent.health_metadata()
        for key in ("capabilities", "tmpfs_active", "tmpfs_free_gb", "lsp_pool_size", "warm_roots"):
            if key in meta:
                payload[key] = meta[key]
        if not payload["toolchain_sha256"] and meta.get("toolchain_sha256"):
            payload["toolchain_sha256"] = meta["toolchain_sha256"]
        return payload

    def _max_client_lean_threads(self) -> int:
        ncpu = max(1, int(getattr(self, "_logical_cpus", 0) or os.cpu_count() or 1))
        per_slot = max(1, ncpu // max(1, self.max_slots))
        return max(1, min(int(self.lean_threads), per_slot))

    def _resolve_verify_rss_cap_mb(self, raw_req_rss: Any = None) -> int:
        server_cap = derive_rss_cap_mb(self.lean_memory_mb, verify=True)
        if raw_req_rss is None:
            return server_cap
        if isinstance(raw_req_rss, bool):
            raise ValueError("'rss_cap_mb' must be an integer, not bool.")
        if isinstance(raw_req_rss, float) and not math.isfinite(raw_req_rss):
            raise ValueError("'rss_cap_mb' must be a finite integer.")
        try:
            req_rss = int(raw_req_rss)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("'rss_cap_mb' must be an integer.") from exc
        return max(512, min(req_rss, server_cap)) if req_rss > 0 else server_cap

    def _prepare_prereqs(
        self,
        prereqs: list[dict[str, Any]],
        *,
        allow_oma: bool = False,
    ) -> list[tuple[str, Path, Path | None, bytes]]:
        prepared: list[tuple[str, Path, Path | None, bytes]] = []
        for pr in prereqs:
            if not isinstance(pr, dict) or not isinstance(pr.get("rel"), str) or not isinstance(pr.get("b64"), str):
                raise ValueError("Each prereq must be an object with string 'rel' and 'b64' fields.")
            rel = pr["rel"]
            if rel.startswith("oma:"):
                if not allow_oma:
                    raise ValueError(f"'oma:' prerequisite writes are only permitted on /v1/verify: {rel!r}")
                dst = _resolve_oma_write(self.oma_dir, rel[4:])
                fc_rel_p: Path | None = None
            else:
                rel_norm = _validate_fc_write_rel(rel)
                dst = _resolve_fc_write(self.fc_dir, rel_norm)
                fc_rel_p = _safe_rel_path(rel_norm)
            try:
                raw = base64.b64decode(pr["b64"].encode("ascii"), validate=True)
            except Exception as exc:
                raise ValueError(f"Invalid base64 for prereq {rel!r}: {exc}") from exc
            prepared.append((rel, dst, fc_rel_p, raw))
        return prepared

    def _run_root_locked_build(
        self,
        lock_name: str,
        is_fresh_fn: Any,
        build_fn: Any,
        *,
        before_check_fn: Any = None,
        timeout_sec: float,
        priority: str = "interactive",
    ) -> tuple[bool, str]:
        """Acquire per-root Lake lock FIRST, then try_acquire_slot non-blocking (zero hold-and-wait)."""
        lock_path = self.fc_dir / ".lake" / lock_name
        root_lk = self._get_root_lock(lock_name)
        stale_sec = max(_LAKE_LOCK_MIN_STALE_SEC, float(timeout_sec) + 600.0)
        deadline = time.monotonic() + max(5.0, float(timeout_sec))
        while True:
            if self.stop_event.is_set():
                return False, "Compile worker is shutting down."
            if before_check_fn is None and is_fresh_fn():
                return True, ""
            with root_lk:
                tok = _acquire_lake_build_lock(
                    lock_path,
                    timeout_sec=min(300.0, max(5.0, deadline - time.monotonic())),
                    stale_sec=stale_sec,
                )
                slot_held = False
                try:
                    if before_check_fn is not None:
                        before_check_fn()
                    if is_fresh_fn():
                        return True, ""
                    if build_fn is None:
                        return False, ""
                    slot_held = self._try_acquire_slot(priority=priority)
                    if slot_held:
                        return build_fn()
                finally:
                    if slot_held:
                        self._release_slot(priority=priority)
                    _release_lake_build_lock(lock_path, tok)
            if time.monotonic() >= deadline:
                return False, f"Timed out waiting for compile slot while building {lock_name}"
            time.sleep(0.25)

    def _sync_prereqs_and_build(
        self,
        prereqs: list[dict[str, Any]],
        *,
        prepared_prereqs: list[tuple[str, Path, Path | None, bytes]] | None = None,
        modules: list[str] | None = None,
        build_missing: bool = True,
        timeout_sec: int | None = None,
        threads: int | None = None,
        mem_mb: int | None = None,
        rss_cap_mb: int | None = None,
        priority: str = "interactive",
        allow_oma: bool = False,
        exclude_dependents_of: str | None = None,
        target_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        written: list[str] = []
        unchanged: list[str] = []
        fresh: list[str] = []
        stale: list[str] = []
        built: list[str] = []
        errors: list[str] = []
        lean_texts: list[str] = []

        prepared = (
            prepared_prereqs
            if prepared_prereqs is not None
            else self._prepare_prereqs(prereqs, allow_oma=allow_oma)
        )
        validated_modules: list[str] = []
        for m in (modules or []):
            vm = _validate_fc_module(m)
            if vm not in validated_modules:
                validated_modules.append(vm)

        eff_timeout = max(
            _COMPILE_TIMEOUT_MIN,
            min(_COMPILE_TIMEOUT_MAX, int(timeout_sec if timeout_sec is not None else self.compile_timeout_sec)),
        )
        max_threads = self._max_client_lean_threads()
        max_mem = max(_MEM_MIN_MB, min(_MEM_MAX_MB, int(self.lean_memory_mb)))
        eff_threads = max(_THREADS_MIN, min(max_threads, int(threads if threads is not None else max_threads)))
        eff_mem = max(_MEM_MIN_MB, min(max_mem, int(mem_mb if mem_mb is not None else max_mem)))
        server_rss_cap = max(512, min(int(self.rss_cap_mb), max_mem + 1024))
        eff_rss_cap = (
            max(512, min(int(rss_cap_mb), server_rss_cap))
            if (rss_cap_mb is not None and int(rss_cap_mb) > 0)
            else min(server_rss_cap, eff_mem + 1024)
        )
        budget = compute_budget(self.aggressiveness, overrides=self.cfg.data.get("resources"))

        # Topologically sort prerequisites so OMAStatements always precede OMAReductions,
        # and exclude dependents of target_rel when compiling a target.
        by_rel: dict[str, tuple[str, Path, Path | None, bytes]] = {}
        prereq_bytes_map: dict[str, bytes] = {}
        for item in prepared:
            rel, dst, fc_rel_p, raw = item
            by_rel[rel] = item
            prereq_bytes_map[rel] = raw
            if fc_rel_p is None:
                if write_if_changed(dst, raw):
                    written.append(rel)
                else:
                    unchanged.append(rel)

        ordered_rels = order_prereq_rels(
            prereq_bytes_map,
            exclude_dependents_of=exclude_dependents_of,
            target_bytes=target_bytes,
        )
        ordered_fc_items: list[tuple[str, Path, Path, bytes]] = []
        for rel in ordered_rels:
            _, dst, fc_rel_p, raw = by_rel[rel]
            if fc_rel_p is None:
                continue
            ordered_fc_items.append((rel, dst, fc_rel_p, raw))
            lean_texts.append(raw.decode("utf-8", errors="replace"))

        req_mods: list[str] = list(validated_modules)
        for txt in lean_texts:
            for fm in _extract_fc_imports(txt):
                if fm not in req_mods:
                    req_mods.append(fm)

        env = build_clean_subprocess_env(self.cfg.resolve_elan_env(clean_secrets=True))
        env["LEAN_NUM_THREADS"] = str(eff_threads)
        lake_bin = self.cfg.resolve_lake(env)
        fc_ok = has_functional_local_lake(self.fc_dir)
        tc_sha = _toolchain_sha256(self.fc_dir)

        # Check/build FormalConjectures.* modules under dedicated per-FC lock with zero hold-and-wait
        for mod in req_mods:
            _validate_fc_module(mod)
            rel_mod = Path(*strip_lean_guillemets(mod).split(".")).with_suffix(".lean")
            if is_oma_tree_fresh(self.fc_dir, rel_mod):
                fresh.append(mod)
                continue
            stale.append(mod)
            if build_missing and fc_ok and lake_bin:
                def _build_fc(m_name: str = mod) -> tuple[bool, str]:
                    proc = self._run_tracked_subprocess(
                        [lake_bin, "build", m_name],
                        cwd=self.fc_dir,
                        env=env,
                        timeout=eff_timeout,
                        budget=budget,
                        rss_cap_mb=eff_rss_cap,
                    )
                    if proc.returncode == 0:
                        return True, ""
                    err_snip = redact_text_secrets((proc.stdout + proc.stderr).strip())
                    if self.auth_token and len(self.auth_token) >= 6:
                        err_snip = err_snip.replace(self.auth_token, REDACTED_SENTINEL)
                    return False, f"{m_name}: exit {proc.returncode}: {err_snip[:500]}"

                ok_b, err_b = self._run_root_locked_build(
                    oma_root_lock_name(mod),
                    lambda r=rel_mod: is_oma_tree_fresh(self.fc_dir, r),
                    _build_fc,
                    timeout_sec=float(eff_timeout),
                    priority=priority,
                )
                if ok_b:
                    built.append(mod)
                else:
                    errors.append(err_b)

        # Check/build OMAStatements / OMAReductions prerequisites in topological order.
        # Write .lean strictly inside the per-root lock and hash pre-compile bytes for .trace.
        rebuilt_mods: set[str] = set()
        for rel, dst, rel_p, raw in ordered_fc_items:
            is_oma_unit = bool(rel_p.parts and rel_p.parts[0] in ("OMAStatements", "OMAReductions"))
            if not is_oma_unit:
                with self._get_root_lock(oma_root_lock_name(rel)):
                    if write_if_changed(dst, raw):
                        written.append(rel)
                    else:
                        unchanged.append(rel)
                continue

            rel_str = rel_p.as_posix()
            raw_text = raw.decode("utf-8", errors="replace")
            mod_name = strip_lean_guillemets(rel_str[:-5] if rel_str.endswith(".lean") else rel_str).replace("/", ".")
            imp_mods = {strip_lean_guillemets(m) for m in _extract_oma_imports(raw_text)}
            upstream_dirty = bool(imp_mods & rebuilt_mods)
            write_state = {"recorded": False, "changed": False}
            fresh_state = {"seen_fresh": False}

            def _write_under_lock(
                d: Path = dst,
                b: bytes = raw,
                ws: dict[str, bool] = write_state,
            ) -> None:
                ch = write_if_changed(d, b)
                if not ws["recorded"]:
                    ws["recorded"] = True
                    ws["changed"] = ch

            def _check_fresh(
                r: Path = rel_p,
                dirty: bool = upstream_dirty,
                fs: dict[str, bool] = fresh_state,
            ) -> bool:
                if dirty:
                    return False
                is_f = is_oma_tree_fresh(self.fc_dir, r)
                if is_f:
                    fs["seen_fresh"] = True
                return is_f

            can_build = bool(build_missing and fc_ok and lake_bin)

            def _build_oma(
                rp: Path = rel_p,
                rs: str = rel_str,
                pre_bytes: bytes = raw,
            ) -> tuple[bool, str]:
                src = self.fc_dir / rp
                lib_dir = self.fc_dir / ".lake" / "build" / "lib" / "lean"
                ol_dst = lib_dir / rp.with_suffix(".olean")
                tr_dst = lib_dir / rp.with_suffix(".trace")
                ol_dst.parent.mkdir(parents=True, exist_ok=True)
                tmp_ol: Path | None = ol_dst.parent / f".{ol_dst.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
                try:
                    proc = self._run_tracked_subprocess(
                        [
                            lake_bin,
                            "env",
                            "lean",
                            "-j",
                            str(eff_threads),
                            "-M",
                            str(eff_mem),
                            "-DautoImplicit=true",
                            "-DrelaxedAutoImplicit=true",
                            "-o",
                            str(tmp_ol),
                            str(src),
                        ],
                        cwd=self.fc_dir,
                        env=env,
                        timeout=eff_timeout,
                        budget=budget,
                        rss_cap_mb=eff_rss_cap,
                    )
                    if proc.returncode == 0 and tmp_ol is not None and tmp_ol.is_file() and tmp_ol.stat().st_size > 0:
                        replace_with_retry(tmp_ol, ol_dst)
                        tmp_ol = None
                        write_oma_trace(tr_dst, pre_bytes, toolchain_sha256=tc_sha)
                        return True, ""
                    err_snip = redact_text_secrets((proc.stdout + proc.stderr).strip())
                    if self.auth_token and len(self.auth_token) >= 6:
                        err_snip = err_snip.replace(self.auth_token, REDACTED_SENTINEL)
                    return False, f"{rs}: exit {proc.returncode}: {err_snip[:500]}"
                finally:
                    if tmp_ol is not None:
                        tmp_ol.unlink(missing_ok=True)

            ok_o, err_o = self._run_root_locked_build(
                oma_root_lock_name(rel_str),
                _check_fresh,
                _build_oma if can_build else None,
                before_check_fn=_write_under_lock,
                timeout_sec=float(eff_timeout),
                priority=priority,
            )
            if write_state["changed"]:
                written.append(rel)
            else:
                unchanged.append(rel)
            if fresh_state["seen_fresh"] and ok_o:
                fresh.append(rel_str)
            else:
                stale.append(rel_str)
                if ok_o and can_build:
                    built.append(rel_str)
                    rebuilt_mods.add(mod_name)
                elif not ok_o and err_o:
                    errors.append(err_o)

        return {
            "ok": not errors,
            "node_id": self.node_id,
            "written": written,
            "unchanged": unchanged,
            "fresh": fresh,
            "stale": stale,
            "built": built,
            "errors": errors,
            "elapsed_sec": round(time.monotonic() - t0, 2),
        }

    def handle_stage(self, body: dict[str, Any]) -> dict[str, Any]:
        prereqs = body.get("prereqs")
        if prereqs is None:
            prereqs = []
        if not isinstance(prereqs, list):
            raise ValueError("'prereqs' must be a list.")
        raw_modules = body.get("modules")
        if raw_modules is None:
            modules: list[str] = []
        elif not isinstance(raw_modules, list):
            raise ValueError("'modules' must be a list.")
        else:
            modules = [_validate_fc_module(m) for m in raw_modules]
        build_missing = bool(body.get("build_missing", True))
        timeout_sec = _clamp_int(
            body.get("timeout_sec"),
            default=self.compile_timeout_sec,
            lo=_COMPILE_TIMEOUT_MIN,
            hi=_COMPILE_TIMEOUT_MAX,
            field="timeout_sec",
        )
        return self._sync_prereqs_and_build(
            prereqs,
            modules=modules,
            build_missing=build_missing,
            timeout_sec=timeout_sec,
        )

    def handle_compile(self, body: dict[str, Any]) -> dict[str, Any]:
        target_rel = body.get("target_rel")
        target_b64 = body.get("target_b64")
        if not isinstance(target_rel, str) or not isinstance(target_b64, str):
            raise ValueError("'target_rel' and 'target_b64' must be strings.")
        target_dst = _resolve_fc_write(self.fc_dir, target_rel)
        try:
            target_raw = base64.b64decode(target_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 target payload: {exc}") from exc

        prereqs = body.get("prereqs")
        if prereqs is None:
            prereqs = []
        if not isinstance(prereqs, list):
            raise ValueError("'prereqs' must be a list.")
        prepared_prereqs = self._prepare_prereqs(prereqs, allow_oma=False)

        raw_modules = body.get("modules")
        if raw_modules is None:
            explicit_modules: list[str] = []
        elif not isinstance(raw_modules, list):
            raise ValueError("'modules' must be a list.")
        else:
            explicit_modules = [_validate_fc_module(m) for m in raw_modules]

        timeout_sec = _clamp_int(
            body.get("timeout_sec"),
            default=self.compile_timeout_sec,
            lo=_COMPILE_TIMEOUT_MIN,
            hi=_COMPILE_TIMEOUT_MAX,
            field="timeout_sec",
        )
        slot_wait_timeout_sec = _clamp_float(
            body.get("slot_wait_timeout_sec"),
            default=self.slot_wait_timeout_sec,
            lo=_SLOT_WAIT_MIN,
            hi=_SLOT_WAIT_MAX,
            field="slot_wait_timeout_sec",
        )
        max_heartbeats = _clamp_int(body.get("max_heartbeats"), default=0, lo=0, hi=100_000_000, field="max_heartbeats")
        max_threads = self._max_client_lean_threads()
        max_mem_mb = max(_MEM_MIN_MB, min(_MEM_MAX_MB, int(self.lean_memory_mb)))
        threads = _clamp_int(
            body.get("lean_threads"),
            default=max_threads,
            lo=_THREADS_MIN,
            hi=max_threads,
            field="lean_threads",
        )
        mem_mb = _clamp_int(
            body.get("lean_memory_mb"),
            default=max_mem_mb,
            lo=_MEM_MIN_MB,
            hi=max_mem_mb,
            field="lean_memory_mb",
        )
        server_rss_cap = max(512, min(int(self.rss_cap_mb), max_mem_mb + 1024))
        raw_rss_cap = body.get("rss_cap_mb")
        if isinstance(raw_rss_cap, bool):
            raise ValueError("'rss_cap_mb' must be an integer, not bool.")
        if raw_rss_cap is not None:
            if isinstance(raw_rss_cap, float) and not math.isfinite(raw_rss_cap):
                raise ValueError("'rss_cap_mb' must be a finite integer.")
            try:
                req_rss = int(raw_rss_cap)
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError("'rss_cap_mb' must be an integer.") from exc
            rss_cap_mb = max(512, min(req_rss, server_rss_cap)) if req_rss > 0 else server_rss_cap
        else:
            rss_cap_mb = min(server_rss_cap, mem_mb + 1024)

        extra_args = _validate_extra_args(body.get("extra_args"))
        olean_out_rel = body.get("olean_out_rel")
        ol_dst: Path | None = None
        if olean_out_rel is not None:
            if not isinstance(olean_out_rel, str):
                raise ValueError("'olean_out_rel' must be a string or null.")
            if olean_out_rel:
                ol_dst = _resolve_olean_out(self.fc_dir, olean_out_rel)

        if not has_functional_local_lake(self.fc_dir):
            return {
                "exit_code": 2,
                "elapsed_sec": 0.0,
                "wait_sec": 0.0,
                "output": f"ERROR: worker formal-conjectures missing Lake manifest at {self.fc_dir}",
                "diagnostics": [],
                "node_id": self.node_id,
            }

        tc_sha = _toolchain_sha256(self.fc_dir)
        worker_tag = str(body.get("worker") or "").strip()
        worker_lk = self._get_worker_lock(worker_tag) if worker_tag else None
        if worker_lk is not None:
            lk_deadline = time.monotonic() + slot_wait_timeout_sec
            while not worker_lk.acquire(timeout=min(0.5, max(0.01, lk_deadline - time.monotonic()))):
                if self.stop_event.is_set() or time.monotonic() >= lk_deadline:
                    return {
                        "exit_code": 124,
                        "elapsed_sec": 0.0,
                        "wait_sec": 0.0,
                        "output": "SLOT_WAIT_TIMEOUT: timed out waiting for per-worker compile lock.",
                        "diagnostics": [],
                        "node_id": self.node_id,
                    }
        try:
            target_lock_name = oma_root_lock_name(target_rel)
            target_lock_path = self.fc_dir / ".lake" / target_lock_name
            target_root_lk = self._get_root_lock(target_lock_name)
            fc_imports = list(explicit_modules)
            for fm in _extract_fc_imports(target_raw.decode("utf-8", errors="replace")):
                if fm not in fc_imports:
                    fc_imports.append(fm)

            if prepared_prereqs or fc_imports:
                stage_res = self._sync_prereqs_and_build(
                    prereqs,
                    prepared_prereqs=prepared_prereqs,
                    modules=fc_imports,
                    build_missing=True,
                    timeout_sec=timeout_sec,
                    threads=threads,
                    mem_mb=mem_mb,
                    rss_cap_mb=rss_cap_mb,
                    priority="interactive",
                    exclude_dependents_of=target_rel,
                    target_bytes=target_raw,
                )
                if not stage_res.get("ok"):
                    err_txt = "\n".join(stage_res.get("errors") or ["Prerequisite build failed."])
                    return {
                        "exit_code": 1,
                        "elapsed_sec": stage_res.get("elapsed_sec", 0.0),
                        "wait_sec": 0.0,
                        "output": err_txt,
                        "diagnostics": _extract_diagnostics(err_txt),
                        "node_id": self.node_id,
                    }

            env = build_clean_subprocess_env(self.cfg.resolve_elan_env(clean_secrets=True))
            env["LEAN_NUM_THREADS"] = str(threads)
            lake_bin = self.cfg.resolve_lake(env)
            if not lake_bin:
                return {
                    "exit_code": 127,
                    "elapsed_sec": 0.0,
                    "wait_sec": 0.0,
                    "output": "ERROR: worker `lake` binary not found.",
                    "diagnostics": [],
                    "node_id": self.node_id,
                }

            wait_t0 = time.monotonic()
            slot_deadline = wait_t0 + max(0.1, float(slot_wait_timeout_sec))
            lake_stale_sec = max(_LAKE_LOCK_MIN_STALE_SEC, float(timeout_sec) + 600.0)
            wait_sec = 0.0
            root_lk_held = False
            lake_tok: str | None = None
            slot_acquired = False
            t0 = time.monotonic()
            tmp_ol: Path | None = None
            olean_b64: str | None = None
            trace_b64: str | None = None
            try:
                # Acquire per-root lock before trying a compile slot (zero hold-and-wait,
                # matching `_run_root_locked_build`) and hold it across write -> compile ->
                # .olean replace -> .trace write -> artifact read/encode so concurrent
                # requests on the same root cannot mix source, trace, and .olean bytes.
                while True:
                    if self.stop_event.is_set():
                        raise TimeoutError("Compile worker is shutting down.")
                    remaining = slot_deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError(
                            f"Timed out waiting for worker compile slot ({self.max_slots} busy)."
                        )
                    root_lk_held = target_root_lk.acquire(timeout=min(0.5, max(0.01, remaining)))
                    if not root_lk_held:
                        continue
                    try:
                        if self.stop_event.is_set():
                            raise TimeoutError("Compile worker is shutting down.")
                        rem_lake = max(1.0, slot_deadline - time.monotonic())
                        lake_tok = _acquire_lake_build_lock(
                            target_lock_path,
                            timeout_sec=min(300.0, rem_lake),
                            stale_sec=lake_stale_sec,
                        )
                        slot_acquired = self._try_acquire_slot(priority="interactive")
                        if slot_acquired:
                            wait_sec = round(time.monotonic() - wait_t0, 2)
                            break
                    finally:
                        if not slot_acquired:
                            if lake_tok is not None:
                                _release_lake_build_lock(target_lock_path, lake_tok)
                                lake_tok = None
                            target_root_lk.release()
                            root_lk_held = False
                    if time.monotonic() >= slot_deadline:
                        raise TimeoutError(
                            f"Timed out waiting for worker compile slot ({self.max_slots} busy)."
                        )
                    time.sleep(0.25)

                t0 = time.monotonic()
                write_if_changed(target_dst, target_raw)
                cmd = [lake_bin, "env", "lean", "-j", str(threads), "-M", str(mem_mb)]
                if max_heartbeats > 0:
                    cmd.append(f"-DmaxHeartbeats={max_heartbeats}")
                cmd.extend(extra_args)
                if ol_dst is not None:
                    ol_dst.parent.mkdir(parents=True, exist_ok=True)
                    tmp_ol = ol_dst.parent / f".{ol_dst.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
                    cmd.extend(["-o", str(tmp_ol)])
                cmd.append(str(target_dst))

                budget = compute_budget(self.aggressiveness, overrides=self.cfg.data.get("resources"))
                proc = self._run_tracked_subprocess(
                    cmd,
                    cwd=self.fc_dir,
                    env=env,
                    timeout=timeout_sec,
                    budget=budget,
                    rss_cap_mb=rss_cap_mb,
                )
                out = (proc.stdout + "\n" + proc.stderr).strip()
                rc = proc.returncode
                if proc.timed_out:
                    out = f"COMPILE_TIMEOUT: exceeded {timeout_sec}s\n{out}".strip()
                elif rc == 0 and tmp_ol is not None and ol_dst is not None:
                    if tmp_ol.is_file() and tmp_ol.stat().st_size > 0:
                        replace_with_retry(tmp_ol, ol_dst)
                        tmp_ol = None
                        tr_dst = ol_dst.with_suffix(".trace")
                        write_oma_trace(tr_dst, target_raw, toolchain_sha256=tc_sha)
                        try:
                            olean_b64 = encode_olean_artifact(ol_dst, max_bytes=MAX_OLEAN_TRANSFER_BYTES)
                            trace_b64 = base64.b64encode(tr_dst.read_bytes()).decode("ascii")
                        except (ValueError, OSError) as exc:
                            rc = 1
                            out = f"ERROR: Failed to encode .olean artifact for transfer: {exc}\n{out}".strip()
                    else:
                        rc = 1
                        out = f"ERROR: Lean exited 0 but produced empty .olean for {ol_dst.name}\n{out}".strip()
            except TimeoutError as exc:
                return {
                    "exit_code": 124,
                    "elapsed_sec": 0.0,
                    "wait_sec": round(time.monotonic() - wait_t0, 2),
                    "output": f"SLOT_WAIT_TIMEOUT: {exc}",
                    "diagnostics": [],
                    "node_id": self.node_id,
                }
            finally:
                if tmp_ol is not None:
                    tmp_ol.unlink(missing_ok=True)
                if slot_acquired:
                    self._release_slot(priority="interactive")
                if lake_tok is not None:
                    _release_lake_build_lock(target_lock_path, lake_tok)
                if root_lk_held:
                    target_root_lk.release()

            resp: dict[str, Any] = {
                "exit_code": rc,
                "elapsed_sec": round(time.monotonic() - t0, 2),
                "wait_sec": wait_sec,
                "output": out,
                "diagnostics": _extract_diagnostics(out),
                "node_id": self.node_id,
                "os": sys.platform,
                "arch": platform.machine(),
                "toolchain_sha256": tc_sha,
            }
            if olean_b64 is not None:
                resp["olean_b64"] = olean_b64
            if trace_b64 is not None:
                resp["trace_b64"] = trace_b64
            return resp
        finally:
            if worker_lk is not None:
                worker_lk.release()

    def handle_verify(self, body: dict[str, Any]) -> dict[str, Any]:
        target_rel = body.get("target_rel")
        target_b64 = body.get("target_b64")
        raw_problem_id = body.get("problem_id")
        if not isinstance(target_rel, str) or not isinstance(target_b64, str) or not isinstance(raw_problem_id, str):
            raise ValueError("'target_rel', 'target_b64', and 'problem_id' are required strings.")
        problem_id = validate_problem_id(raw_problem_id)
        if problem_id != raw_problem_id:
            raise ValueError(f"Invalid problem_id {raw_problem_id!r}.")
        target_rel_norm = target_rel.replace("\\", "/")
        allowed_verify_rels = {f"proofs/{problem_id}.lean", f"reductions/{problem_id}.lean"}
        if target_rel_norm not in allowed_verify_rels:
            raise ValueError(
                f"target_rel {target_rel!r} does not match problem_id {problem_id!r} "
                f"(expected one of {sorted(allowed_verify_rels)})."
            )
        target_dst = _resolve_oma_write(self.oma_dir, target_rel_norm)
        try:
            target_raw = base64.b64decode(target_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 target payload: {exc}") from exc

        prereqs = body.get("prereqs")
        if prereqs is None:
            prereqs = []
        if not isinstance(prereqs, list):
            raise ValueError("'prereqs' must be a list.")
        prepared_prereqs = self._prepare_prereqs(prereqs, allow_oma=True)

        check_only = bool(body.get("check_only", False))
        timeout_sec = _clamp_int(
            body.get("timeout_sec"),
            default=1800,
            lo=_COMPILE_TIMEOUT_MIN,
            hi=_COMPILE_TIMEOUT_MAX,
            field="timeout_sec",
        )
        slot_wait_timeout_sec = _clamp_float(
            body.get("slot_wait_timeout_sec"),
            default=self.slot_wait_timeout_sec,
            lo=_SLOT_WAIT_MIN,
            hi=_SLOT_WAIT_MAX,
            field="slot_wait_timeout_sec",
        )
        verify_rss_cap_mb = self._resolve_verify_rss_cap_mb(body.get("rss_cap_mb"))

        # Check tools before acquiring locks or writing staged files into shared oma_dir.
        oma_sh = self.oma_dir / "tools" / "oma.sh"
        if not oma_sh.is_file():
            return {
                "exit_code": 2,
                "elapsed_sec": 0.0,
                "wait_sec": 0.0,
                "output": f"ERROR: worker tools/oma.sh not found at {oma_sh}",
                "node_id": self.node_id,
                "transfer_batch": None,
            }
        bash_bin = self.cfg.resolve_bash()
        if not bash_bin:
            return {
                "exit_code": 127,
                "elapsed_sec": 0.0,
                "wait_sec": 0.0,
                "output": "ERROR: worker `bash` binary not found.",
                "node_id": self.node_id,
                "transfer_batch": None,
            }

        wait_t0 = time.monotonic()
        with remote_oma_verify_lock(self.oma_dir, timeout_sec=slot_wait_timeout_sec) as have_verify_lock:
            if not have_verify_lock:
                return {
                    "exit_code": 124,
                    "elapsed_sec": 0.0,
                    "wait_sec": round(time.monotonic() - wait_t0, 2),
                    "output": f"SLOT_WAIT_TIMEOUT: timed out waiting for verify lock on {self.oma_dir}",
                    "node_id": self.node_id,
                    "transfer_batch": None,
                }

            _reap_dead_oma_batch_locks(self.oma_dir)

            lake_stale_sec = max(_LAKE_LOCK_MIN_STALE_SEC, float(timeout_sec) + 600.0)
            for rel, dst, fc_rel_p, raw in prepared_prereqs:
                if fc_rel_p is not None:
                    lock_name = oma_root_lock_name(rel)
                    lock_path = self.fc_dir / ".lake" / lock_name
                    root_lk = self._get_root_lock(lock_name)
                    acquired_root = False
                    while not acquired_root:
                        if self.stop_event.is_set():
                            return {
                                "exit_code": 124,
                                "elapsed_sec": 0.0,
                                "wait_sec": round(time.monotonic() - wait_t0, 2),
                                "output": "SLOT_WAIT_TIMEOUT: Compile worker is shutting down.",
                                "node_id": self.node_id,
                                "transfer_batch": None,
                            }
                        rem_root = slot_wait_timeout_sec - (time.monotonic() - wait_t0)
                        if rem_root <= 0:
                            return {
                                "exit_code": 124,
                                "elapsed_sec": 0.0,
                                "wait_sec": round(time.monotonic() - wait_t0, 2),
                                "output": f"SLOT_WAIT_TIMEOUT: timed out waiting for root lock {lock_name}",
                                "node_id": self.node_id,
                                "transfer_batch": None,
                            }
                        acquired_root = root_lk.acquire(timeout=min(0.5, max(0.01, rem_root)))
                    lake_tok: str | None = None
                    try:
                        rem_lake = max(1.0, slot_wait_timeout_sec - (time.monotonic() - wait_t0))
                        lake_tok = _acquire_lake_build_lock(
                            lock_path,
                            timeout_sec=min(300.0, rem_lake),
                            stale_sec=lake_stale_sec,
                        )
                        write_if_changed(dst, raw)
                    except TimeoutError as exc:
                        return {
                            "exit_code": 124,
                            "elapsed_sec": 0.0,
                            "wait_sec": round(time.monotonic() - wait_t0, 2),
                            "output": f"SLOT_WAIT_TIMEOUT: {exc}",
                            "node_id": self.node_id,
                            "transfer_batch": None,
                        }
                    finally:
                        if lake_tok is not None:
                            _release_lake_build_lock(lock_path, lake_tok)
                        root_lk.release()
                else:
                    write_if_changed(dst, raw)
            write_if_changed(target_dst, target_raw)
            cat_gz_b64 = body.get("catalog_gz_b64")
            if isinstance(cat_gz_b64, str) and cat_gz_b64:
                cat_dir = self.oma_dir / "data"
                cat_dst = cat_dir / "catalog.json"
                if is_link_or_junction(cat_dir) or is_link_or_junction(cat_dst):
                    return {
                        "exit_code": 2,
                        "elapsed_sec": 0.0,
                        "wait_sec": round(time.monotonic() - wait_t0, 2),
                        "output": "ERROR: refusing to sync catalog.json through symlink/junction",
                        "node_id": self.node_id,
                        "transfer_batch": None,
                    }
                want_cat_sha = str(body.get("catalog_sha256") or "").strip().lower()
                cur_cat_sha = ""
                if cat_dst.is_file():
                    try:
                        cur_cat_sha = hashlib.sha256(cat_dst.read_bytes()).hexdigest().lower()
                    except OSError:
                        cur_cat_sha = ""
                if not (want_cat_sha and cur_cat_sha == want_cat_sha):
                    try:
                        raw_cat_gz = base64.b64decode(cat_gz_b64.encode("ascii"), validate=True)
                        decomp = zlib.decompressobj()
                        cat_raw = decomp.decompress(raw_cat_gz, 16 * 1024 * 1024 + 1)
                        if len(cat_raw) > 16 * 1024 * 1024 or decomp.unconsumed_tail:
                            raise ValueError("catalog.json exceeds 16 MiB decompressed limit")
                        cat_obj = json.loads(cat_raw.decode("utf-8"))
                        if not isinstance(cat_obj, dict) or "problems" not in cat_obj:
                            raise ValueError("catalog.json must be a JSON object containing 'problems'")
                        write_if_changed(cat_dst, cat_raw)
                    except Exception as exc:
                        return {
                            "exit_code": 2,
                            "elapsed_sec": 0.0,
                            "wait_sec": round(time.monotonic() - wait_t0, 2),
                            "output": f"ERROR: invalid catalog.json sync payload: {exc}",
                            "node_id": self.node_id,
                            "transfer_batch": None,
                        }
            if body.get("data_files") is not None:
                try:
                    sync_verify_data_files(self.oma_dir, body.get("data_files"))
                except Exception as exc:
                    return {
                        "exit_code": 2,
                        "elapsed_sec": 0.0,
                        "wait_sec": round(time.monotonic() - wait_t0, 2),
                        "output": f"ERROR: invalid data_files sync payload: {exc}",
                        "node_id": self.node_id,
                        "transfer_batch": None,
                    }

            with self._slot_cond:
                self._active_verifies += 1
            slot_acquired = False
            try:
                remaining_wait = max(0.1, slot_wait_timeout_sec - (time.monotonic() - wait_t0))
                try:
                    self._acquire_slot(timeout_sec=remaining_wait, priority="shipping")
                    slot_acquired = True
                    wait_sec = round(time.monotonic() - wait_t0, 2)
                except TimeoutError as exc:
                    return {
                        "exit_code": 124,
                        "elapsed_sec": 0.0,
                        "wait_sec": round(time.monotonic() - wait_t0, 2),
                        "output": f"SLOT_WAIT_TIMEOUT: {exc}",
                        "node_id": self.node_id,
                        "transfer_batch": None,
                    }

                t0 = time.monotonic()
                queue_tsv = self.oma_dir / ".oma" / "batch" / "queue.tsv"
                pre_lines: set[str] = set()
                if queue_tsv.is_file():
                    try:
                        pre_lines = {
                            ln.rstrip("\r\n")
                            for ln in queue_tsv.read_text(encoding="utf-8", errors="replace").splitlines()
                            if ln.strip()
                        }
                    except OSError:
                        pass

                env = build_clean_subprocess_env(
                    self.cfg.resolve_oma_env(
                        self.fc_dir,
                        bash_bin=bash_bin,
                        disable_auto_send=True,
                        clear_credentials=True,
                    ),
                    extra_strip=("OMA_SUBMIT", "OMA_SSH_KEY"),
                )
                budget = compute_budget(self.aggressiveness, overrides=self.cfg.data.get("resources"))
                action = "check" if check_only else "submit"
                if check_only:
                    (self.oma_dir / ".oma" / "verdict.json").unlink(missing_ok=True)
                proc = self._run_tracked_subprocess(
                    [bash_bin, str(oma_sh), action, problem_id],
                    cwd=self.oma_dir,
                    env=env,
                    timeout=timeout_sec,
                    budget=budget,
                    rss_cap_mb=verify_rss_cap_mb,
                )
                out = (proc.stdout + "\n" + proc.stderr).strip()
                rc = proc.returncode
                if proc.timed_out:
                    out = f"VERIFY_TIMEOUT: oma.sh {action} exceeded {timeout_sec}s\n{out}".strip()
                elif check_only and rc == 0:
                    ok_v, v_err = _validate_oma_check_verdict(self.oma_dir, oma_sh, target_dst)
                    if not ok_v:
                        rc = 2
                        out = f"{v_err}\n{out}".strip()

                transfer_batch: dict[str, Any] | None = None
                if rc == 0 and not check_only:
                    git_bin = self.cfg.tool_bin("git_bin", ("git",)) or "git"
                    transfer_batch = _package_local_transfer_batch(
                        self.oma_dir,
                        problem_id,
                        target_dst,
                        pre_lines,
                        git_bin=git_bin,
                        include_existing_if_empty=bool(_ALREADY_QUEUED_RE.search(out)),
                    )
                    dropped_missing_blob = (
                        int(transfer_batch.get("dropped_missing_blob") or 0)
                        if isinstance(transfer_batch, dict)
                        else 0
                    )
                    if dropped_missing_blob > 0:
                        rc = 1
                        out = (
                            f"ERROR: TRANSFER_BATCH_MISSING_BLOB: {dropped_missing_blob} matching queue row(s) "
                            f"for {target_rel_norm} had no readable blob\n{out}"
                        ).strip()
                        transfer_batch = None
                    else:
                        packaged_rows = transfer_batch.get("queue_rows") if isinstance(transfer_batch, dict) else None
                        if isinstance(packaged_rows, list) and packaged_rows:
                            try:
                                cleanup_packaged_batch_rows(self.oma_dir, packaged_rows)
                            except (OSError, RuntimeError, TimeoutError, ValueError) as exc:
                                sys.stderr.write(
                                    f"[compile-worker] warning: failed to clean up packaged batch rows "
                                    f"for {problem_id}: {exc}\n"
                                )
                                sys.stderr.flush()
            finally:
                if slot_acquired:
                    self._release_slot(priority="shipping")
                with self._slot_cond:
                    self._active_verifies = max(0, self._active_verifies - 1)
                    self._slot_cond.notify_all()

        return {
            "exit_code": rc,
            "elapsed_sec": round(time.monotonic() - t0, 2),
            "wait_sec": wait_sec,
            "output": out,
            "node_id": self.node_id,
            "transfer_batch": transfer_batch,
        }


def run_compile_worker_server(
    cfg: FleetConfig,
    *,
    host: str = "127.0.0.1",
    port: int = DEFAULT_COMPILE_WORKER_PORT,
    token: str | None = None,
    node_id: str | None = None,
    fc_dir: Path | None = None,
    oma_dir: Path | None = None,
    max_slots: int | None = None,
    lean_threads: int | None = None,
    lean_memory_mb: int | None = None,
    verbose: bool = False,
) -> int:
    """Run `CompileWorkerServer` until SIGINT/SIGTERM with clean shutdown."""
    server = CompileWorkerServer(
        (host, int(port)),
        cfg,
        token=token,
        node_id=node_id,
        fc_dir=fc_dir,
        oma_dir=oma_dir,
        max_slots=max_slots,
        lean_threads=lean_threads,
        lean_memory_mb=lean_memory_mb,
        verbose=verbose,
    )
    prev_signals: list[tuple[int, Any]] = []

    def _handle_sig(_signum: int, _frame: Any) -> None:
        server.stop_event.set()

    serve_thread: threading.Thread | None = None
    try:
        for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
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
            name="lts-compile-worker",
            daemon=True,
        )
        serve_thread.start()

        print(f"=== LeftToSolve Compile Worker ({server.node_id}) ===", flush=True)
        print(f"Listening: {server.base_url}", flush=True)
        print(f"Capacity:  max_slots={server.max_slots}, lean -j {server.lean_threads} -M {server.lean_memory_mb}", flush=True)
        if getattr(server, "_ephemeral_token", False) and _is_loopback_host(server.bound_host):
            print(
                f"Auth:      ephemeral {_TOKEN_HEADER}={server.auth_token} "
                "(loopback only; set LTS_WORKER_TOKEN or --token-file to pin)",
                flush=True,
            )
        else:
            print(f"Auth:      {_TOKEN_HEADER} configured", flush=True)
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
            server.drain_active_work(grace_sec=server._shutdown_grace_sec)
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass
    return 0


class HTTPCompileBackend:
    """HTTP+JSON client implementing `ComputeBackend` against a `CompileWorkerServer`."""

    name = "http"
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
        self.node_id = str(self.node_cfg.get("id") or self.options.get("id") or "http").strip() or "http"
        self.url = str(self.node_cfg.get("url") or self.options.get("url") or "").strip().rstrip("/")
        self.allow_insecure_http = bool(
            self.node_cfg.get("allow_insecure_http")
            if "allow_insecure_http" in self.node_cfg
            else self.options.get("allow_insecure_http", False)
        )
        if self.url:
            _validate_http_worker_url(self.url, allow_insecure_http=self.allow_insecure_http)
        self._opener = urllib.request.build_opener(_NoRedirectHandler())
        if "token" in self.node_cfg and self.node_cfg["token"] is not None:
            raw_tok_val: Any = self.node_cfg["token"]
        elif "token" in self.options and self.options["token"] is not None:
            raw_tok_val = self.options["token"]
        else:
            raw_tok_val = os.environ.get("LTS_WORKER_TOKEN", "")
        raw_tok = str(raw_tok_val).strip()
        if raw_tok.startswith("$") and len(raw_tok) > 1:
            var_name = raw_tok[1:].strip()
            if not re.fullmatch(r"LTS_WORKER_TOKEN(?:_[A-Z0-9_]+)?", var_name) and not is_workspace_trusted_for_plugins(
                self.cfg.paths.root
            ):
                raise ValueError(
                    f"Refusing arbitrary environment variable indirection {raw_tok!r} in HTTP worker token; "
                    "use $LTS_WORKER_TOKEN or $LTS_WORKER_TOKEN_<NAME> (or trust this workspace)."
                )
            raw_tok = os.environ.get(var_name, "").strip()
        self.token = raw_tok
        res_cfg = self.cfg.data.get("resources") if isinstance(self.cfg.data, dict) else None
        limit_sources = (self.node_cfg, self.options, res_cfg)
        limits = resolve_remote_compile_limits(cfg, node_cfg=self.node_cfg, options=self.options)
        self.lean_threads: int | None = (
            limits["lean_threads"]
            if _is_explicit_resource_setting(limit_sources, "lean_threads")
            else None
        )
        self.lean_memory_mb: int | None = (
            limits["lean_memory_mb"]
            if _is_explicit_resource_setting(limit_sources, "lean_memory_mb")
            else None
        )
        self.rss_cap_mb: int = limits["rss_cap_mb"]
        self.slot_wait_timeout_sec: float = limits["slot_wait_timeout_sec"]
        self.retries = _bounded_node_int(
            _resolve_node_value(self.node_cfg, self.options, "retries"),
            default=2,
            lo=0,
            hi=5,
        )
        self.health_timeout_sec = _bounded_node_float(
            _resolve_node_value(self.node_cfg, self.options, "health_timeout_sec"),
            default=5.0,
            lo=1.0,
            hi=_MAX_HEALTH_TIMEOUT_SEC,
        )
        self.fallback_local = _fallback_local_enabled(cfg, self.options, self.node_cfg)
        raw_tags = self.node_cfg.get("tags") or self.options.get("tags") or []
        self.tags: tuple[str, ...] = tuple(str(t).strip() for t in raw_tags if str(t).strip()) if isinstance(raw_tags, list) else ()

    def _resolve_node_cfg(self, explicit: dict[str, Any] | None) -> dict[str, Any]:
        if isinstance(explicit, dict):
            return dict(explicit)
        if self.options.get("url"):
            return dict(self.options)
        bcfg = self.cfg.data.get("backend") if isinstance(self.cfg.data, dict) else {}
        nodes = bcfg.get("nodes") if isinstance(bcfg, dict) else None
        if isinstance(nodes, list):
            for node in nodes:
                if isinstance(node, dict) and str(node.get("transport") or "").strip().lower() == "http":
                    return dict(node)
        return {}

    def _extra_secrets(self) -> tuple[str, ...]:
        secrets_list: list[str] = []
        if self.token:
            secrets_list.append(self.token)
        if self.url:
            try:
                pw = urlparse(self.url).password
            except ValueError:
                pw = None
            if pw:
                secrets_list.append(pw)
                decoded_pw = unquote(pw)
                if decoded_pw and decoded_pw != pw:
                    secrets_list.append(decoded_pw)
        return tuple(secrets_list)

    def _sanitize_error(self, exc_or_msg: Any, *, max_len: int = 240) -> str:
        return _sanitize_worker_error(
            exc_or_msg,
            extra_secrets=self._extra_secrets(),
            max_len=max_len,
        )

    def _request_json(
        self,
        method: str,
        route: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout_sec: float = 30.0,
        retries: int | None = None,
    ) -> tuple[int, dict[str, Any] | None, str]:
        if not self.url:
            return 0, None, "HTTP worker URL is not configured."
        try:
            _validate_http_worker_url(self.url, allow_insecure_http=self.allow_insecure_http)
        except ValueError as exc:
            return 0, None, self._sanitize_error(exc)

        endpoint = f"{self.url}{route}"
        data: bytes | None = None
        headers: dict[str, str] = {"Accept": "application/json"}
        if self.token:
            headers[_TOKEN_HEADER] = self.token
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"

        max_retries = self.retries if retries is None else max(0, int(retries))
        last_err = "unknown HTTP worker error"
        last_status = 0
        last_body: dict[str, Any] | None = None

        for attempt in range(max_retries + 1):
            req = urllib.request.Request(endpoint, data=data, headers=headers, method=method)
            try:
                with self._opener.open(req, timeout=timeout_sec) as resp:
                    status = int(getattr(resp, "status", 200))
                    raw = resp.read(_MAX_RESPONSE_BYTES + 1)
                    if len(raw) > _MAX_RESPONSE_BYTES:
                        return 0, None, f"HTTP worker response exceeded {_MAX_RESPONSE_BYTES} byte limit."
                    parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
                    if not isinstance(parsed, dict):
                        return status, None, "HTTP worker returned non-object JSON."
                    return status, parsed, ""
            except urllib.error.HTTPError as exc:
                last_status = int(exc.code)
                try:
                    raw = exc.read(_MAX_ERROR_BODY_BYTES)
                    parsed_err = json.loads(raw.decode("utf-8", errors="replace"), parse_constant=_reject_json_constant)
                    last_body = parsed_err if isinstance(parsed_err, dict) else None
                except Exception:
                    last_body = None
                finally:
                    try:
                        exc.close()
                    except Exception:
                        pass
                last_err = self._sanitize_error(
                    f"HTTP {last_status}: {(last_body or {}).get('error') or exc.reason}"
                )
                if last_status in _TRANSIENT_HTTP_CODES and attempt < max_retries:
                    time.sleep(min(4.0, 0.3 * (2**attempt)))
                    continue
                return last_status, last_body, last_err
            except (
                urllib.error.URLError,
                TimeoutError,
                socket.timeout,
                ConnectionError,
                http.client.HTTPException,
                OSError,
            ) as exc:
                last_err = self._sanitize_error(f"Connection error: {exc}")
                if attempt < max_retries:
                    time.sleep(min(4.0, 0.3 * (2**attempt)))
                    continue
                return 0, None, last_err
            except Exception as exc:
                return 0, None, self._sanitize_error(f"Unexpected HTTP client error: {exc}")

        return last_status, last_body, last_err

    def compile(self, req: CompileRequest) -> CompileResult:
        t0 = time.monotonic()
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

        bundle = _collect_compile_bundle(
            req,
            lean_threads=self.lean_threads,
            lean_memory_mb=self.lean_memory_mb,
            rss_cap_mb=self.rss_cap_mb,
            slot_wait_timeout_sec=self.slot_wait_timeout_sec,
        )
        bundle["worker"] = str(req.worker or "")
        status, data, err = self._request_json(
            "POST",
            "/v1/compile",
            bundle,
            timeout_sec=max(30.0, float(req.timeout_sec or 600) + 60.0),
            retries=0,
        )
        if status != 200 or data is None:
            if status in _PERMANENT_HTTP_CODES:
                return CompileResult(
                    exit_code=2,
                    elapsed_sec=round(time.monotonic() - t0, 2),
                    wait_sec=0.0,
                    output=f"REMOTE_REJECTED ({self.node_id}, HTTP {status}): {err}",
                    diagnostics=[],
                    backend_name=self.name,
                    node_id=self.node_id,
                )
            if self.fallback_local and has_functional_local_lake(req.fc_dir):
                sys.stderr.write(
                    f"[http-worker] remote_fallback_local ({self.node_id}): "
                    f"{err or f'HTTP {status}'}; falling back to local backend.\n"
                )
                sys.stderr.flush()
                return LocalBackend(self.cfg, options=self.options).compile(req)
            return CompileResult(
                exit_code=75,
                elapsed_sec=round(time.monotonic() - t0, 2),
                wait_sec=0.0,
                output=f"REMOTE_UNAVAILABLE ({self.node_id}): {err}",
                diagnostics=[],
                backend_name=self.name,
                node_id=self.node_id,
            )

        rc = int(data.get("exit_code", 1))
        out = str(data.get("output") or "")
        diags = data.get("diagnostics")
        if not isinstance(diags, list):
            diags = _extract_diagnostics(out)
        if rc == 0 and req.olean_out is not None:
            raw_ol_b64 = data.get("olean_b64")
            if not isinstance(raw_ol_b64, str) or not raw_ol_b64:
                return CompileResult(
                    exit_code=1,
                    elapsed_sec=round(float(data.get("elapsed_sec") or (time.monotonic() - t0)), 2),
                    wait_sec=round(float(data.get("wait_sec") or 0.0), 2),
                    output=(
                        f"ERROR: Remote worker exited 0 but omitted requested .olean artifact for "
                        f"{req.olean_out.name}\n{out}"
                    ).strip(),
                    diagnostics=[str(d) for d in diags],
                    backend_name=self.name,
                    node_id=str(data.get("node_id") or self.node_id),
                )
            local_os = sys.platform
            local_arch = platform.machine()
            local_tc = _local_toolchain_sha256(self.cfg, req.fc_dir)
            remote_os = str(data.get("os") or "").strip()
            remote_arch = str(data.get("arch") or "").strip()
            remote_tc = str(data.get("toolchain_sha256") or "").strip()
            platform_known = bool(remote_os or remote_arch)
            platform_differs = (
                platform_known
                and olean_platform_subdir(remote_os or local_os, remote_arch or local_arch)
                != olean_platform_subdir(local_os, local_arch)
            )
            tc_differs = bool(remote_tc and local_tc and remote_tc != local_tc)
            dest_ol = req.olean_out
            if (not platform_known) or platform_differs or tc_differs:
                if not (remote_os or remote_arch or remote_tc):
                    plat_sub = olean_platform_subdir("unknown", "unknown", "unknown")
                else:
                    plat_sub = olean_platform_subdir(
                        remote_os or ("unknown" if not platform_known else local_os),
                        remote_arch or ("unknown" if not platform_known else local_arch),
                        remote_tc or ("" if not platform_known else local_tc),
                    )
                lib_root = req.fc_dir.resolve() / ".lake" / "build" / "lib" / "lean"
                try:
                    rel_ol = req.olean_out.resolve().relative_to(lib_root)
                    dest_ol = lib_root / ".remote" / plat_sub / rel_ol
                except ValueError:
                    dest_ol = req.olean_out.parent / ".remote" / plat_sub / req.olean_out.name
                sys.stderr.write(
                    f"[http-worker] isolated remote .olean for {plat_sub}: {dest_ol}\n"
                )
                sys.stderr.flush()
            try:
                src_bytes = req.file_path.read_bytes()
            except OSError:
                src_bytes = None
            raw_tr_b64 = data.get("trace_b64")
            try:
                write_olean_and_trace(
                    dest_ol,
                    raw_ol_b64,
                    trace_b64=raw_tr_b64 if isinstance(raw_tr_b64, str) and raw_tr_b64 else None,
                    src_bytes=src_bytes,
                    toolchain_sha256=remote_tc or ("" if not platform_known else local_tc),
                    max_bytes=MAX_OLEAN_TRANSFER_BYTES,
                )
            except (ValueError, OSError) as exc:
                return CompileResult(
                    exit_code=1,
                    elapsed_sec=round(float(data.get("elapsed_sec") or (time.monotonic() - t0)), 2),
                    wait_sec=round(float(data.get("wait_sec") or 0.0), 2),
                    output=f"ERROR: Failed to store remote .olean artifact: {self._sanitize_error(exc)}\n{out}".strip(),
                    diagnostics=[str(d) for d in diags],
                    backend_name=self.name,
                    node_id=str(data.get("node_id") or self.node_id),
                )

        return CompileResult(
            exit_code=rc,
            elapsed_sec=round(float(data.get("elapsed_sec") or (time.monotonic() - t0)), 2),
            wait_sec=round(float(data.get("wait_sec") or 0.0), 2),
            output=out,
            diagnostics=[str(d) for d in diags],
            backend_name=self.name,
            node_id=str(data.get("node_id") or self.node_id),
        )

    def verify(self, req: VerifyRequest) -> VerifyResult:
        t0 = time.monotonic()
        if not req.proof_path.is_file():
            return VerifyResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: Proof file not found: {req.proof_path}",
                backend_name=self.name,
                node_id=self.node_id,
            )

        oma_resolved = req.oma_dir.resolve()
        proof_resolved = req.proof_path.resolve()
        try:
            target_rel = proof_resolved.relative_to(oma_resolved).as_posix()
        except ValueError:
            target_rel = f"proofs/{req.problem_id}.lean"

        payload = {
            "submitter_name": req.submitter_name,
            "problem_id": req.problem_id,
            "target_rel": target_rel,
            "target_b64": base64.b64encode(proof_resolved.read_bytes()).decode("ascii"),
            "prereqs": _collect_verify_prereqs(req.oma_dir, req.fc_dir, proof_resolved),
            "timeout_sec": int(req.timeout_sec or 1800),
            "slot_wait_timeout_sec": self.slot_wait_timeout_sec,
            "check_only": bool(req.check_only),
        }
        cat_p = req.oma_dir / "data" / "catalog.json"
        try:
            if cat_p.is_file() and not cat_p.is_symlink():
                cat_st = cat_p.stat()
                if 0 < cat_st.st_size <= 16 * 1024 * 1024:
                    cat_bytes = cat_p.read_bytes()
                    payload["catalog_sha256"] = hashlib.sha256(cat_bytes).hexdigest()
                    payload["catalog_gz_b64"] = base64.b64encode(zlib.compress(cat_bytes, level=6)).decode("ascii")
        except OSError:
            pass
        base_data_files = _collect_verify_data_files(
            req.oma_dir,
            include_longtail=False,
            problem_id=req.problem_id,
            max_compressed_bytes=10 * 1024 * 1024,
        )
        if base_data_files:
            payload["data_files"] = base_data_files
        status, data, err = self._request_json(
            "POST",
            "/v1/verify",
            payload,
            timeout_sec=max(30.0, float(req.timeout_sec or 1800) + 60.0),
            retries=0,
        )
        if status != 200 or data is None:
            if status in _PERMANENT_HTTP_CODES:
                return VerifyResult(
                    exit_code=2,
                    elapsed_sec=round(time.monotonic() - t0, 2),
                    wait_sec=0.0,
                    output=f"REMOTE_REJECTED ({self.node_id}, HTTP {status}): {err}",
                    backend_name=self.name,
                    node_id=self.node_id,
                )
            if self.fallback_local and has_functional_local_lake(req.fc_dir):
                sys.stderr.write(
                    f"[http-worker] remote_fallback_local ({self.node_id}): "
                    f"{err or f'HTTP {status}'}; falling back to local backend.\n"
                )
                sys.stderr.flush()
                return LocalBackend(self.cfg, options=self.options).verify(req)
            return VerifyResult(
                exit_code=75,
                elapsed_sec=round(time.monotonic() - t0, 2),
                wait_sec=0.0,
                output=f"REMOTE_UNAVAILABLE ({self.node_id}): {err}",
                backend_name=self.name,
                node_id=self.node_id,
            )

        rc = int(data.get("exit_code", 1))
        out = str(data.get("output") or "")
        if _should_retry_verify_with_longtail_data(rc, out):
            full_data_files = _collect_verify_data_files(
                req.oma_dir,
                include_longtail=True,
                problem_id=req.problem_id,
                max_compressed_bytes=10 * 1024 * 1024,
            )
            base_names = {d["name"] for d in base_data_files}
            if any(d["name"] not in base_names for d in full_data_files):
                payload["data_files"] = full_data_files
                status2, data2, _err2 = self._request_json(
                    "POST",
                    "/v1/verify",
                    payload,
                    timeout_sec=max(30.0, float(req.timeout_sec or 1800) + 60.0),
                    retries=0,
                )
                if status2 == 200 and data2 is not None:
                    data = data2
                    rc = int(data.get("exit_code", 1))
                    out = str(data.get("output") or "")
        transfer_batch = data.get("transfer_batch") if isinstance(data.get("transfer_batch"), dict) else None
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
                    elapsed_sec=round(float(data.get("elapsed_sec") or (time.monotonic() - t0)), 2),
                    wait_sec=round(float(data.get("wait_sec") or 0.0), 2),
                    output=(
                        "TRANSFER_BATCH_INJECT_FAILED: REMOTE_ALREADY_QUEUED_WITHOUT_TRANSFER: "
                        f"remote reported already queued without a queue_rows entry\n{out}"
                    ).strip(),
                    backend_name=self.name,
                    node_id=str(data.get("node_id") or self.node_id),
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
                        output=f"TRANSFER_BATCH_INJECT_FAILED: {self._sanitize_error(exc)}\n{out}".strip(),
                        backend_name=self.name,
                        node_id=str(data.get("node_id") or self.node_id),
                        transfer_batch=None,
                    )
                transfer_batch = None

        return VerifyResult(
            exit_code=rc,
            elapsed_sec=round(float(data.get("elapsed_sec") or (time.monotonic() - t0)), 2),
            wait_sec=round(float(data.get("wait_sec") or 0.0), 2),
            output=out,
            backend_name=self.name,
            node_id=str(data.get("node_id") or self.node_id),
            transfer_batch=transfer_batch,
        )

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        return LocalBackend(self.cfg).refresh_queues(req)

    def health_check(self, *, timeout_sec: float | None = None) -> BackendHealth:
        eff_timeout = min(float(self.health_timeout_sec), _MAX_HEALTH_TIMEOUT_SEC)
        if timeout_sec is not None and not isinstance(timeout_sec, bool):
            try:
                req_t = float(timeout_sec)
                if math.isfinite(req_t) and req_t > 0.0:
                    eff_timeout = max(0.1, min(eff_timeout, req_t))
            except (TypeError, ValueError, OverflowError):
                pass
        t0 = time.monotonic()
        status, data, err = self._request_json(
            "GET",
            "/v1/health",
            timeout_sec=eff_timeout,
            retries=0,
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if data is None:
            msg = self._sanitize_error(f"http worker '{self.node_id}' unreachable: {err}")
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
                        "transport": "http",
                        "tags": list(self.tags),
                        "ok": False,
                        "max_slots": 0,
                        "free_slots": 0,
                        "latency_ms": latency_ms,
                        "message": msg,
                    }
                ],
            )

        maint = bool(data.get("maintenance", False))
        saturated = bool(data.get("saturated", False) or data.get("busy", False)) or (status == 503 and not maint)
        remote_tc = str(data.get("toolchain_sha256") or "")
        local_tc = _local_toolchain_sha256(self.cfg)
        local_missing_only = bool(remote_tc) and not bool(local_tc)
        tc_known = bool(local_tc) and bool(remote_tc)
        tc_match = (local_tc == remote_tc) if tc_known else local_missing_only
        max_slots = max(0, int(data.get("max_slots") or 0))
        active_slots = max(0, int(data.get("active_slots") or 0))
        free_slots = max(0, int(data.get("free_slots", max(0, max_slots - active_slots))))
        ok = status == 200 and bool(data.get("ok", False)) and not maint and not saturated and tc_match

        if maint:
            msg = f"http worker '{self.node_id}' in maintenance mode"
        elif saturated:
            msg = f"http worker '{self.node_id}' busy/saturated (status={status})"
        elif not remote_tc:
            missing_side = "local and remote" if not local_tc else "remote"
            msg = f"lean-toolchain missing on {missing_side} worker"
        elif not tc_match:
            msg = f"lean-toolchain mismatch (local={local_tc[:10]} vs remote={remote_tc[:10]})"
        elif not ok:
            msg = self._sanitize_error(err or f"http worker '{self.node_id}' unhealthy (status={status})")
        elif local_missing_only:
            msg = f"http ready ({free_slots}/{max_slots} slots free, {latency_ms:.0f}ms; local lean-toolchain not provisioned yet)"
        else:
            msg = f"http ready ({free_slots}/{max_slots} slots free, {latency_ms:.0f}ms)"

        return BackendHealth(
            ok=ok,
            backend_name=self.name,
            message=msg,
            latency_ms=latency_ms,
            total_slots=max_slots if ok else 0,
            free_slots=free_slots if ok else 0,
            nodes=[
                {
                    "id": str(data.get("node_id") or self.node_id),
                    "transport": "http",
                    "tags": list(self.tags),
                    "ok": ok,
                    "os": str(data.get("os") or ""),
                    "arch": str(data.get("arch") or ""),
                    "cores": int(data.get("cores") or 0),
                    "ram_gb": float(data.get("ram_gb") or 0.0),
                    "active_slots": active_slots,
                    "max_slots": max_slots,
                    "free_slots": free_slots if ok else 0,
                    "toolchain_sha256": remote_tc,
                    "toolchain_match": tc_match,
                    "maintenance": maint,
                    "busy": saturated,
                    "saturated": saturated,
                    "latency_ms": latency_ms,
                    "message": msg,
                }
            ],
        )

    def status(self) -> dict[str, Any]:
        return self.health_check().to_dict()
