"""HTTP+JSON remote compile worker daemon (`CompileWorkerServer`) and client (`HTTPCompileBackend`)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import math
import os
import platform
import re
import secrets
import signal
import socket
import socketserver
import sys
import threading
import time
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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
from ..config import FleetConfig
from ..resources import compute_budget, probe_host, run_managed_subprocess
from . import (
    _acquire_lake_build_lock,
    _collect_compile_bundle,
    _collect_verify_prereqs,
    _extract_fc_imports,
    _fallback_local_enabled,
    _local_toolchain_sha256,
    _package_local_transfer_batch,
    _reject_json_constant,
    _release_lake_build_lock,
    _resolve_fc_write,
    _resolve_olean_out,
    _resolve_oma_write,
    _safe_rel_path,
    _toolchain_sha256,
    _validate_extra_args,
    _validate_fc_module,
    _validate_fc_write_rel,
    _validate_problem_id,
    compute_remote_slots,
    has_functional_local_lake,
    inject_transfer_batch_blobs,
    is_oma_tree_fresh,
    oma_root_lock_name,
    strip_lean_guillemets,
    write_if_changed,
)

_MAX_REQUEST_BYTES = 16 * 1024 * 1024  # 16 MiB hard body cap
_MAX_CONCURRENT_REQUESTS = 16
_TRANSIENT_HTTP_CODES: frozenset[int] = frozenset({502, 503, 504})
_TOKEN_HEADER = "X-LTS-Worker-Token"
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z")


def _clamp_int(raw: Any, *, default: int, lo: int, hi: int, field: str) -> int:
    if raw is None:
        val = default
    elif isinstance(raw, bool):
        raise ValueError(f"{field!r} must be an integer, not bool.")
    else:
        try:
            val = int(raw)
        except (TypeError, ValueError) as exc:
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
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{field!r} must be a number.") from exc
    if not math.isfinite(val):
        raise ValueError(f"{field!r} must be finite.")
    return max(lo, min(hi, val))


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
    ) -> None:
        raw = (json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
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
            data = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise _WorkerRequestError(HTTPStatus.BAD_REQUEST, f"Invalid JSON body: {exc}") from exc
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
        if not self.server._req_sem.acquire(blocking=False):
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"ok": False, "error": "Compile worker concurrency limit reached."},
                close_connection=True,
            )
            return
        try:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path == "/v1/health":
                info = self.server.health_payload()
                status = HTTPStatus.SERVICE_UNAVAILABLE if self.server.maintenance else HTTPStatus.OK
                self._send_json(status, info)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown route: {path}"})
        finally:
            self.server._req_sem.release()

    def do_POST(self) -> None:
        if not self._check_auth():
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"ok": False, "error": f"Missing or invalid {_TOKEN_HEADER} header."},
                close_connection=True,
            )
            return
        if not self.server._req_sem.acquire(blocking=False):
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"ok": False, "error": "Compile worker concurrency limit reached."},
                close_connection=True,
            )
            return
        try:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path not in ("/v1/compile", "/v1/verify", "/v1/stage"):
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"ok": False, "error": f"Unknown route: {path}"},
                    close_connection=True,
                )
                return

            if self.server.maintenance:
                self._send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {"ok": False, "error": "Compile worker is in maintenance mode.", "maintenance": True, "node_id": self.server.node_id},
                    close_connection=True,
                )
                return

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
                else:
                    res = self.server.handle_stage(body)
                self._send_json(HTTPStatus.OK, res)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
        finally:
            self.server._req_sem.release()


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
        maintenance: bool = False,
        verbose: bool = False,
    ):
        host, port = server_address
        host_norm = str(host).strip()
        is_loopback = host_norm.lower() in ("127.0.0.1", "::1", "localhost")
        stripped_token = "" if token is None else str(token).strip()
        if not stripped_token:
            if token is not None and not is_loopback:
                raise ValueError("Empty auth token is forbidden on non-loopback binds")
            self.auth_token: str = secrets.token_urlsafe(32)
        else:
            self.auth_token = stripped_token

        self.address_family = socket.AF_INET6 if ":" in host_norm else socket.AF_INET
        self.cfg = cfg
        self.node_id: str = (node_id or socket.gethostname() or "http-worker").strip()
        self.fc_dir: Path = (fc_dir or cfg.paths.fc_root).resolve()
        self.oma_dir: Path = (oma_dir or cfg.paths.oma_root).resolve()
        self.verbose = bool(verbose)
        self.maintenance = bool(maintenance)
        self.stop_event = threading.Event()

        snap = probe_host()
        budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
        self.max_slots = compute_remote_slots(snap.total_ram_gb, max_slots_override=max_slots)
        self.lean_threads = max(1, min(64, int(lean_threads or budget.lean_threads)))
        self.lean_memory_mb = max(512, min(65536, int(lean_memory_mb or budget.lean_memory_mb)))

        self._req_sem = threading.BoundedSemaphore(_MAX_CONCURRENT_REQUESTS)
        self._slot_cond = threading.Condition(threading.Lock())
        self._active_slots = 0
        self._active_interactive = 0
        self._active_verifies = 0
        self._root_locks_guard = threading.Lock()
        self._root_locks: dict[str, threading.Lock] = {}
        self._worker_locks_guard = threading.Lock()
        self._worker_locks: dict[str, threading.Lock] = {}
        super().__init__((host_norm, int(port)), _CompileWorkerHandler)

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

    def _get_root_lock(self, lock_name: str) -> threading.Lock:
        with self._root_locks_guard:
            lk = self._root_locks.get(lock_name)
            if lk is None:
                lk = threading.Lock()
                self._root_locks[lock_name] = lk
            return lk

    def _get_worker_lock(self, worker: str) -> threading.Lock:
        key = re.sub(r"[^a-zA-Z0-9_-]", "", str(worker or "").strip().lower())[:48] or "default"
        with self._worker_locks_guard:
            lk = self._worker_locks.get(key)
            if lk is None:
                lk = threading.Lock()
                self._worker_locks[key] = lk
            return lk

    def _can_admit_locked(self, priority: str) -> bool:
        if self._active_slots >= self.max_slots:
            return False
        if priority != "shipping" and self.max_slots >= 2 and self._active_verifies > 0:
            interactive_cap = 1 if self.max_slots <= 3 else self.max_slots - 1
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
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"Timed out waiting for worker compile slot ({self.max_slots} busy).")
                self._slot_cond.wait(timeout=min(0.5, remaining))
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
        return {
            "ok": not self.maintenance,
            "node_id": self.node_id,
            "os": sys.platform,
            "arch": platform.machine(),
            "cores": snap.logical_cpus,
            "ram_gb": snap.total_ram_gb,
            "max_slots": self.max_slots,
            "active_slots": active,
            "free_slots": free,
            "toolchain_sha256": _toolchain_sha256(self.fc_dir),
            "maintenance": self.maintenance,
        }

    def _prepare_prereqs(
        self, prereqs: list[dict[str, Any]]
    ) -> list[tuple[str, Path, Path | None, bytes]]:
        prepared: list[tuple[str, Path, Path | None, bytes]] = []
        for pr in prereqs:
            if not isinstance(pr, dict) or not isinstance(pr.get("rel"), str) or not isinstance(pr.get("b64"), str):
                raise ValueError("Each prereq must be an object with string 'rel' and 'b64' fields.")
            rel = pr["rel"]
            if rel.startswith("oma:"):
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
        timeout_sec: float,
        priority: str = "interactive",
    ) -> tuple[bool, str]:
        """Acquire per-root Lake lock FIRST, then try_acquire_slot non-blocking (zero hold-and-wait)."""
        lock_path = self.fc_dir / ".lake" / lock_name
        root_lk = self._get_root_lock(lock_name)
        deadline = time.monotonic() + max(5.0, float(timeout_sec))
        while True:
            if is_fresh_fn():
                return True, ""
            with root_lk:
                tok = _acquire_lake_build_lock(lock_path, timeout_sec=min(300.0, max(5.0, deadline - time.monotonic())))
                slot_held = False
                try:
                    if is_fresh_fn():
                        return True, ""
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
        modules: list[str] | None = None,
        build_missing: bool = True,
        timeout_sec: int = 600,
        threads: int | None = None,
        mem_mb: int | None = None,
        priority: str = "interactive",
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        written: list[str] = []
        unchanged: list[str] = []
        fresh: list[str] = []
        stale: list[str] = []
        built: list[str] = []
        errors: list[str] = []
        lean_texts: list[str] = []

        prepared = self._prepare_prereqs(prereqs)
        validated_modules: list[str] = []
        for m in (modules or []):
            vm = _validate_fc_module(m)
            if vm not in validated_modules:
                validated_modules.append(vm)

        eff_timeout = max(5, min(3600, int(timeout_sec)))
        eff_threads = max(1, min(64, int(threads if threads is not None else self.lean_threads)))
        eff_mem = max(512, min(65536, int(mem_mb if mem_mb is not None else self.lean_memory_mb)))

        # Write prerequisite files atomically (write_if_changed preserves mtime on unchanged files)
        synced_fc_rels: list[Path] = []
        for rel, dst, fc_rel_p, raw in prepared:
            if fc_rel_p is not None:
                synced_fc_rels.append(fc_rel_p)
                lean_texts.append(raw.decode("utf-8", errors="replace"))
            if write_if_changed(dst, raw):
                written.append(rel)
            else:
                unchanged.append(rel)

        req_mods: list[str] = list(validated_modules)
        for txt in lean_texts:
            for fm in _extract_fc_imports(txt):
                if fm not in req_mods:
                    req_mods.append(fm)

        env = self.cfg.resolve_elan_env()
        lake_bin = self.cfg.resolve_lake(env)
        fc_ok = has_functional_local_lake(self.fc_dir)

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
                    proc = run_managed_subprocess(
                        [lake_bin, "build", m_name],
                        cwd=self.fc_dir,
                        env=env,
                        timeout=eff_timeout,
                    )
                    if proc.returncode == 0:
                        return True, ""
                    return False, f"{m_name}: exit {proc.returncode}: {(proc.stdout + proc.stderr).strip()[:500]}"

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

        # Check/build OMAStatements / OMAReductions prerequisites per problem root (parallel across disjoint roots!)
        for rel_p in synced_fc_rels:
            if not rel_p.parts or rel_p.parts[0] not in ("OMAStatements", "OMAReductions"):
                continue
            rel_str = rel_p.as_posix()
            if is_oma_tree_fresh(self.fc_dir, rel_p):
                fresh.append(rel_str)
                continue
            stale.append(rel_str)
            if build_missing and fc_ok and lake_bin:
                def _build_oma(rp: Path = rel_p, rs: str = rel_str) -> tuple[bool, str]:
                    src = self.fc_dir / rp
                    lib_dir = self.fc_dir / ".lake" / "build" / "lib" / "lean"
                    ol_dst = lib_dir / rp.with_suffix(".olean")
                    tr_dst = lib_dir / rp.with_suffix(".trace")
                    ol_dst.parent.mkdir(parents=True, exist_ok=True)
                    tmp_ol: Path | None = ol_dst.parent / f".{ol_dst.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
                    try:
                        proc = run_managed_subprocess(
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
                        )
                        if proc.returncode == 0 and tmp_ol is not None and tmp_ol.is_file() and tmp_ol.stat().st_size > 0:
                            tmp_ol.replace(ol_dst)
                            tmp_ol = None
                            tr_hash = hashlib.sha256(src.read_bytes()).hexdigest()
                            write_if_changed(tr_dst, (json.dumps({"src_sha256": tr_hash}) + "\n").encode("utf-8"))
                            return True, ""
                        return False, f"{rs}: exit {proc.returncode}: {(proc.stdout + proc.stderr).strip()[:500]}"
                    finally:
                        if tmp_ol is not None:
                            tmp_ol.unlink(missing_ok=True)

                ok_o, err_o = self._run_root_locked_build(
                    oma_root_lock_name(rel_str),
                    lambda r=rel_p: is_oma_tree_fresh(self.fc_dir, r),
                    _build_oma,
                    timeout_sec=float(eff_timeout),
                    priority=priority,
                )
                if ok_o:
                    built.append(rel_str)
                else:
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
        timeout_sec = _clamp_int(body.get("timeout_sec"), default=600, lo=5, hi=3600, field="timeout_sec")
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
        self._prepare_prereqs(prereqs)

        raw_modules = body.get("modules")
        if raw_modules is None:
            explicit_modules: list[str] = []
        elif not isinstance(raw_modules, list):
            raise ValueError("'modules' must be a list.")
        else:
            explicit_modules = [_validate_fc_module(m) for m in raw_modules]

        timeout_sec = _clamp_int(body.get("timeout_sec"), default=600, lo=5, hi=3600, field="timeout_sec")
        slot_wait_timeout_sec = _clamp_float(
            body.get("slot_wait_timeout_sec"), default=900.0, lo=5.0, hi=3600.0, field="slot_wait_timeout_sec"
        )
        max_heartbeats = _clamp_int(body.get("max_heartbeats"), default=0, lo=0, hi=100_000_000, field="max_heartbeats")
        threads = _clamp_int(body.get("lean_threads"), default=self.lean_threads, lo=1, hi=64, field="lean_threads")
        mem_mb = _clamp_int(body.get("lean_memory_mb"), default=self.lean_memory_mb, lo=512, hi=65536, field="lean_memory_mb")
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

        worker_tag = str(body.get("worker") or "").strip()
        worker_lk = self._get_worker_lock(worker_tag) if worker_tag else None
        if worker_lk is not None:
            worker_lk.acquire()
        try:
            write_if_changed(target_dst, target_raw)
            fc_imports = list(explicit_modules)
            for fm in _extract_fc_imports(target_raw.decode("utf-8", errors="replace")):
                if fm not in fc_imports:
                    fc_imports.append(fm)

            if prereqs or fc_imports:
                stage_res = self._sync_prereqs_and_build(
                    prereqs,
                    modules=fc_imports,
                    build_missing=True,
                    timeout_sec=timeout_sec,
                    threads=threads,
                    mem_mb=mem_mb,
                    priority="interactive",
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

            try:
                wait_sec = self._acquire_slot(timeout_sec=slot_wait_timeout_sec, priority="interactive")
            except TimeoutError as exc:
                return {
                    "exit_code": 124,
                    "elapsed_sec": 0.0,
                    "wait_sec": 0.0,
                    "output": f"SLOT_WAIT_TIMEOUT: {exc}",
                    "diagnostics": [],
                    "node_id": self.node_id,
                }

            t0 = time.monotonic()
            tmp_ol: Path | None = None
            olean_b64: str | None = None
            try:
                env = self.cfg.resolve_elan_env()
                lake_bin = self.cfg.resolve_lake(env)
                if not lake_bin:
                    return {
                        "exit_code": 127,
                        "elapsed_sec": 0.0,
                        "wait_sec": wait_sec,
                        "output": "ERROR: worker `lake` binary not found.",
                        "diagnostics": [],
                        "node_id": self.node_id,
                    }

                cmd = [lake_bin, "env", "lean", "-j", str(threads), "-M", str(mem_mb)]
                if max_heartbeats > 0:
                    cmd.append(f"-DmaxHeartbeats={max_heartbeats}")
                cmd.extend(extra_args)
                if ol_dst is not None:
                    ol_dst.parent.mkdir(parents=True, exist_ok=True)
                    tmp_ol = ol_dst.parent / f".{ol_dst.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
                    cmd.extend(["-o", str(tmp_ol)])
                cmd.append(str(target_dst))

                budget = compute_budget(self.cfg.aggressiveness, overrides=self.cfg.data.get("resources"))
                proc = run_managed_subprocess(
                    cmd,
                    cwd=self.fc_dir,
                    env=env,
                    timeout=timeout_sec,
                    budget=budget,
                )
                out = (proc.stdout + "\n" + proc.stderr).strip()
                rc = proc.returncode
                if proc.timed_out:
                    out = f"COMPILE_TIMEOUT: exceeded {timeout_sec}s\n{out}".strip()
                elif rc == 0 and tmp_ol is not None and ol_dst is not None:
                    if tmp_ol.is_file() and tmp_ol.stat().st_size > 0:
                        tmp_ol.replace(ol_dst)
                        tmp_ol = None
                        tr_hash = hashlib.sha256(target_raw).hexdigest()
                        write_if_changed(
                            ol_dst.with_suffix(".trace"),
                            (json.dumps({"src_sha256": tr_hash}) + "\n").encode("utf-8"),
                        )
                        ol_bytes = ol_dst.read_bytes()
                        if len(ol_bytes) <= _MAX_REQUEST_BYTES:
                            olean_b64 = base64.b64encode(ol_bytes).decode("ascii")
                    else:
                        rc = 1
                        out = f"ERROR: Lean exited 0 but produced empty .olean for {ol_dst.name}\n{out}".strip()
            finally:
                if tmp_ol is not None:
                    tmp_ol.unlink(missing_ok=True)
                self._release_slot(priority="interactive")

            resp: dict[str, Any] = {
                "exit_code": rc,
                "elapsed_sec": round(time.monotonic() - t0, 2),
                "wait_sec": wait_sec,
                "output": out,
                "diagnostics": _extract_diagnostics(out),
                "node_id": self.node_id,
            }
            if olean_b64 is not None:
                resp["olean_b64"] = olean_b64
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
        problem_id = _validate_problem_id(raw_problem_id)
        target_dst = _resolve_oma_write(self.oma_dir, target_rel)
        try:
            target_raw = base64.b64decode(target_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 target payload: {exc}") from exc

        prereqs = body.get("prereqs")
        if prereqs is None:
            prereqs = []
        if not isinstance(prereqs, list):
            raise ValueError("'prereqs' must be a list.")
        prepared_prereqs = self._prepare_prereqs(prereqs)

        check_only = bool(body.get("check_only", False))
        timeout_sec = _clamp_int(body.get("timeout_sec"), default=1800, lo=5, hi=3600, field="timeout_sec")
        slot_wait_timeout_sec = _clamp_float(
            body.get("slot_wait_timeout_sec"), default=900.0, lo=5.0, hi=3600.0, field="slot_wait_timeout_sec"
        )

        for _, dst, _, raw in prepared_prereqs:
            write_if_changed(dst, raw)
        write_if_changed(target_dst, target_raw)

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

        with self._slot_cond:
            self._active_verifies += 1
        slot_acquired = False
        try:
            try:
                wait_sec = self._acquire_slot(timeout_sec=slot_wait_timeout_sec, priority="shipping")
                slot_acquired = True
            except TimeoutError as exc:
                return {
                    "exit_code": 124,
                    "elapsed_sec": 0.0,
                    "wait_sec": 0.0,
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

            env = self.cfg.resolve_oma_env(self.fc_dir, bash_bin=bash_bin, disable_auto_send=True)
            budget = compute_budget(self.cfg.aggressiveness, overrides=self.cfg.data.get("resources"))
            action = "check" if check_only else "submit"
            proc = run_managed_subprocess(
                [bash_bin, str(oma_sh), action, problem_id],
                cwd=self.oma_dir,
                env=env,
                timeout=timeout_sec,
                budget=budget,
            )
            out = (proc.stdout + "\n" + proc.stderr).strip()
            rc = proc.returncode
            if proc.timed_out:
                out = f"VERIFY_TIMEOUT: oma.sh {action} exceeded {timeout_sec}s\n{out}".strip()

            transfer_batch: dict[str, Any] | None = None
            if rc == 0 and not check_only:
                git_bin = self.cfg.tool_bin("git_bin", ("git",)) or "git"
                transfer_batch = _package_local_transfer_batch(
                    self.oma_dir, problem_id, target_dst, pre_lines, git_bin=git_bin
                )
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
    port: int = 8742,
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
        if not (token or "").strip():
            print(f"Auth:      generated ephemeral {_TOKEN_HEADER} (pass --token to pin)", flush=True)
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
    return 0


class HTTPCompileBackend:
    """HTTP+JSON client implementing `ComputeBackend` against a `CompileWorkerServer`."""

    name = "http"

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
        if self.url:
            scheme = urlparse(self.url).scheme.lower()
            if scheme not in ("http", "https"):
                raise ValueError(f"Unsupported HTTP worker URL scheme {scheme!r}: expected http or https.")
        raw_tok = str(
            self.node_cfg.get("token")
            or self.options.get("token")
            or os.environ.get("LTS_WORKER_TOKEN")
            or ""
        ).strip()
        if raw_tok.startswith("$") and len(raw_tok) > 1:
            raw_tok = os.environ.get(raw_tok[1:], "").strip()
        self.token = raw_tok
        self.lean_threads = max(1, int(self.node_cfg.get("lean_threads") or self.options.get("lean_threads") or 4))
        self.lean_memory_mb = max(
            1024, int(self.node_cfg.get("lean_memory_mb") or self.options.get("lean_memory_mb") or 10240)
        )
        self.retries = max(0, min(5, int(self.node_cfg.get("retries", self.options.get("retries", 2)))))
        self.health_timeout_sec = max(
            1.0, float(self.node_cfg.get("health_timeout_sec") or self.options.get("health_timeout_sec") or 5.0)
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
                with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                    status = int(getattr(resp, "status", 200))
                    raw = resp.read()
                    parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
                    if not isinstance(parsed, dict):
                        return status, None, "HTTP worker returned non-object JSON."
                    return status, parsed, ""
            except urllib.error.HTTPError as exc:
                last_status = int(exc.code)
                try:
                    raw = exc.read()
                    parsed_err = json.loads(raw.decode("utf-8", errors="replace"), parse_constant=_reject_json_constant)
                    last_body = parsed_err if isinstance(parsed_err, dict) else None
                except Exception:
                    last_body = None
                last_err = f"HTTP {last_status}: {(last_body or {}).get('error') or exc.reason}"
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
                last_err = f"Connection error: {exc}"
                if attempt < max_retries:
                    time.sleep(min(4.0, 0.3 * (2**attempt)))
                    continue
                return 0, None, last_err
            except Exception as exc:
                return 0, None, f"Unexpected HTTP client error: {exc}"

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
        )
        bundle["worker"] = str(req.worker or "")
        status, data, err = self._request_json(
            "POST",
            "/v1/compile",
            bundle,
            timeout_sec=max(30.0, float(req.timeout_sec or 600) + 60.0),
        )
        if status != 200 or data is None:
            if self.fallback_local and has_functional_local_lake(req.fc_dir):
                return LocalBackend(self.cfg).compile(req)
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
        if rc == 0 and req.olean_out is not None and isinstance(data.get("olean_b64"), str):
            try:
                ol_bytes = base64.b64decode(data["olean_b64"].encode("ascii"), validate=True)
                if ol_bytes:
                    write_if_changed(req.olean_out, ol_bytes)
            except Exception:
                pass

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
            "check_only": bool(req.check_only),
        }
        status, data, err = self._request_json(
            "POST",
            "/v1/verify",
            payload,
            timeout_sec=max(30.0, float(req.timeout_sec or 1800) + 60.0),
        )
        if status != 200 or data is None:
            if self.fallback_local and has_functional_local_lake(req.fc_dir):
                return LocalBackend(self.cfg).verify(req)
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
        transfer_batch = data.get("transfer_batch") if isinstance(data.get("transfer_batch"), dict) else None
        if rc == 0 and not req.check_only and transfer_batch is not None and (req.oma_dir / ".git").exists():
            git_bin = self.cfg.tool_bin("git_bin", ("git",)) or "git"
            try:
                inject_transfer_batch_blobs(req.oma_dir, transfer_batch, git_bin=git_bin)
            except Exception as exc:
                return VerifyResult(
                    exit_code=1,
                    elapsed_sec=round(time.monotonic() - t0, 2),
                    wait_sec=0.0,
                    output=f"TRANSFER_BATCH_INJECT_FAILED: {exc}\n{out}".strip(),
                    backend_name=self.name,
                    node_id=str(data.get("node_id") or self.node_id),
                    transfer_batch=transfer_batch,
                )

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

    def health_check(self) -> BackendHealth:
        t0 = time.monotonic()
        status, data, err = self._request_json(
            "GET",
            "/v1/health",
            timeout_sec=self.health_timeout_sec,
            retries=0,
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if data is None:
            msg = f"http worker '{self.node_id}' unreachable: {err}"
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

        maint = bool(data.get("maintenance", False)) or status == 503
        remote_tc = str(data.get("toolchain_sha256") or "")
        local_tc = _local_toolchain_sha256(self.cfg)
        tc_match = (not local_tc) or (not remote_tc) or (local_tc == remote_tc)
        max_slots = max(0, int(data.get("max_slots") or 0))
        active_slots = max(0, int(data.get("active_slots") or 0))
        free_slots = max(0, int(data.get("free_slots", max(0, max_slots - active_slots))))
        ok = status == 200 and bool(data.get("ok", False)) and not maint and tc_match

        if maint:
            msg = f"http worker '{self.node_id}' in maintenance mode"
        elif not tc_match:
            msg = f"lean-toolchain mismatch (local={local_tc[:10]} vs remote={remote_tc[:10]})"
        elif not ok:
            msg = err or f"http worker '{self.node_id}' unhealthy (status={status})"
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
                    "latency_ms": latency_ms,
                    "message": msg,
                }
            ],
        )

    def status(self) -> dict[str, Any]:
        return self.health_check().to_dict()
