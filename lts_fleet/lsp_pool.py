"""Warm Lean 4 LSP worker pool with Content-Length framing, RAM gating, and idle recycling.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import json
import math
import os
import queue
import re
import subprocess
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

from .armada.contracts import ArmadaError, ERR_LSP_INSUFFICIENT_RAM
from .config import (
    build_clean_subprocess_env,
    is_link_or_junction,
    is_unc_or_network_path,
    reject_json_constant,
)
from .resources import (
    hidden_subprocess_kwargs,
    is_protected_pid,
    probe_host,
    process_start_id,
    terminate_process_tree,
)

MAX_LSP_POOL_SIZE: int = 8
MAX_LSP_HEADER_BYTES: int = 8192
MAX_LSP_HEADER_LINES: int = 64
MAX_LSP_BODY_BYTES: int = 16 * 1024 * 1024
MAX_LSP_INBOX_SIZE: int = 64
MAX_LSP_DIAGNOSTICS_CACHE: int = 64
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z")
_SUPPORTED_METHODS: frozenset[str] = frozenset({"hover", "diagnostics", "check"})


def encode_lsp_message(payload: dict[str, Any]) -> bytes:
    """Encode a JSON-RPC dict using LSP `Content-Length: N\\r\\n\\r\\n` framing."""
    if not isinstance(payload, dict):
        raise ValueError("LSP payload must be a dict.")
    body = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    return header + body


def read_lsp_message(stream: BinaryIO, *, max_bytes: int = MAX_LSP_BODY_BYTES) -> dict[str, Any] | None:
    """Decode one LSP framed message from `stream`, returning `None` on clean EOF before headers."""
    content_length: int | None = None
    lines_read = 0
    while True:
        raw_line = stream.readline(MAX_LSP_HEADER_BYTES + 1)
        if not raw_line:
            if lines_read == 0:
                return None
            raise EOFError("Unexpected EOF while reading LSP headers.")
        if len(raw_line) > MAX_LSP_HEADER_BYTES:
            raise ValueError("LSP header line exceeds maximum length.")
        lines_read += 1
        if lines_read > MAX_LSP_HEADER_LINES:
            raise ValueError("Too many LSP header lines.")
        if raw_line in (b"\r\n", b"\n"):
            break
        try:
            line = raw_line.decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise ValueError("Invalid non-ASCII LSP header.") from exc
        if ":" not in line:
            raise ValueError(f"Malformed LSP header line: {line!r}")
        key, value = line.split(":", 1)
        if key.strip().lower() == "content-length":
            if content_length is not None:
                raise ValueError("Duplicate Content-Length header.")
            raw_len = value.strip()
            if not _ASCII_DIGITS_RE.fullmatch(raw_len):
                raise ValueError(f"Invalid Content-Length header: {value!r}")
            content_length = int(raw_len)

    if content_length is None or content_length < 0 or content_length > max_bytes:
        raise ValueError(f"Missing or out-of-range LSP Content-Length: {content_length!r}")

    chunks: list[bytes] = []
    remaining = content_length
    while remaining > 0:
        part = stream.read(remaining)
        if not part:
            raise EOFError(f"Unexpected EOF reading LSP body ({remaining} bytes remaining).")
        chunks.append(part)
        remaining -= len(part)

    raw_body = b"".join(chunks)
    parsed = json.loads(raw_body.decode("utf-8"), parse_constant=reject_json_constant)
    if not isinstance(parsed, dict):
        raise ValueError("LSP message body must be a JSON object.")
    return parsed


@dataclass
class _LspSlot:
    index: int
    lock: threading.Lock = field(default_factory=threading.Lock)
    proc: Any | None = None
    pid: int | None = None
    start_id: str = ""
    managed_os_pid: bool = False
    inbox: queue.Queue[dict[str, Any] | Exception | None] | None = None
    stop_event: threading.Event | None = None
    reader_thread: threading.Thread | None = None
    initialized: bool = False
    next_id: int = 1
    last_used_at: float = 0.0
    doc_versions: dict[str, int] = field(default_factory=dict)
    diagnostics_cache: OrderedDict[str, list[dict[str, Any]]] = field(default_factory=OrderedDict)


def _put_with_stop(
    inbox: queue.Queue[dict[str, Any] | Exception | None],
    item: dict[str, Any] | Exception | None,
    stop_event: threading.Event,
) -> bool:
    while not stop_event.is_set():
        try:
            inbox.put(item, timeout=0.1)
            return True
        except queue.Full:
            continue
    return False


def _reader_loop(
    stdout: BinaryIO,
    inbox: queue.Queue[dict[str, Any] | Exception | None],
    stop_event: threading.Event,
) -> None:
    try:
        while not stop_event.is_set():
            msg = read_lsp_message(stdout)
            if msg is None:
                _put_with_stop(inbox, None, stop_event)
                return
            if not _put_with_stop(inbox, msg, stop_event):
                return
    except Exception as exc:
        _put_with_stop(inbox, exc, stop_event)


def _parse_nonneg_int(val: Any, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ArmadaError(
            400,
            "invalid_lsp_params",
            f"LSP position {field_name!r} must be a non-negative integer.",
        )
    return int(val)


def _is_error_diagnostic(diag: Any) -> bool:
    if not isinstance(diag, dict):
        return False
    sev = diag.get("severity", 1)
    if isinstance(sev, bool):
        return False
    if isinstance(sev, int):
        return sev == 1
    if isinstance(sev, float):
        return math.isfinite(sev) and sev == 1.0
    if isinstance(sev, str):
        return sev.strip() == "1"
    return False


class LeanLspPool:
    """Thread-safe pool of single-flight Lean 4 LSP server processes with RAM gating and idle recycle."""

    def __init__(
        self,
        pool_size: int = 0,
        *,
        min_free_gb: float = 16.0,
        fc_dir: Path,
        lean_cmd: Sequence[str] | None = None,
        idle_ttl_sec: float = 600.0,
        free_ram_gb_fn: Callable[[], float] | None = None,
        process_factory: Callable[[list[str], Path, dict[str, str]], Any] | None = None,
    ) -> None:
        self.pool_size = max(0, min(MAX_LSP_POOL_SIZE, int(pool_size)))
        min_gb = float(min_free_gb)
        if not math.isfinite(min_gb) or min_gb < 0.0:
            raise ValueError(f"min_free_gb must be finite and >= 0, got {min_free_gb!r}")
        self.min_free_gb = min_gb
        self.fc_dir = Path(fc_dir)
        ttl = float(idle_ttl_sec)
        if not math.isfinite(ttl) or ttl < 0.0:
            raise ValueError(f"idle_ttl_sec must be finite and >= 0, got {idle_ttl_sec!r}")
        self.idle_ttl_sec = ttl

        if lean_cmd is None:
            self._lean_cmd = ["lake", "env", "lean", "--server"]
        else:
            if isinstance(lean_cmd, (str, bytes)) or not lean_cmd:
                raise ValueError("lean_cmd must be a non-empty sequence of strings.")
            self._lean_cmd = [str(part) for part in lean_cmd]

        self._free_ram_gb_fn = free_ram_gb_fn or (lambda: float(probe_host().avail_ram_gb))
        self._process_factory = process_factory
        self._pool_lock = threading.Lock()
        self._closed = False
        self._rr_cursor = 0
        self._slots: list[_LspSlot] = [_LspSlot(index=i) for i in range(self.pool_size)]
        self._spawned_pids: dict[int, str] = {}

    def status(self) -> dict[str, Any]:
        with self._pool_lock:
            live = sum(1 for slot in self._slots if slot.proc is not None and slot.proc.poll() is None)
        return {
            "pool_size": self.pool_size,
            "live_slots": live,
            "min_free_gb": self.min_free_gb,
            "closed": self._closed,
        }

    def _terminate_slot_proc(self, slot: _LspSlot, *, skip_os_kill: bool = False) -> bool:
        proc = slot.proc
        pid = slot.pid
        start_id = slot.start_id
        managed_os_pid = slot.managed_os_pid
        reader = slot.reader_thread
        stop_event = slot.stop_event

        slot.proc = None
        slot.pid = None
        slot.start_id = ""
        slot.managed_os_pid = False
        slot.inbox = None
        slot.stop_event = None
        slot.reader_thread = None
        slot.initialized = False
        slot.doc_versions.clear()
        slot.diagnostics_cache.clear()
        slot.last_used_at = 0.0

        if stop_event is not None:
            stop_event.set()

        if proc is None:
            return False

        if managed_os_pid and isinstance(pid, int):
            with self._pool_lock:
                recorded_start = self._spawned_pids.pop(pid, None)
            if not skip_os_kill and recorded_start is not None and not is_protected_pid(pid):
                terminate_process_tree(pid, expected_start_id=start_id or recorded_start, grace_sec=1.0)
        else:
            terminate_fn = getattr(proc, "terminate", None)
            kill_fn = getattr(proc, "kill", None)
            poll_fn = getattr(proc, "poll", None)
            try:
                if poll_fn is None or poll_fn() is None:
                    if callable(terminate_fn):
                        terminate_fn()
                    elif callable(kill_fn):
                        kill_fn()
            except OSError:
                pass

        if reader is not None and reader.is_alive():
            reader.join(timeout=0.5)

        for stream_name in ("stdin", "stdout", "stderr"):
            if stream_name == "stdout" and reader is not None and reader.is_alive():
                continue
            stream = getattr(proc, stream_name, None)
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

        wait_fn = getattr(proc, "wait", None)
        if callable(wait_fn):
            try:
                wait_fn(timeout=2.0)
            except Exception:
                pass
        return True

    def _spawn_slot(self, slot: _LspSlot) -> None:
        env = build_clean_subprocess_env(os.environ)
        with self._pool_lock:
            if self._closed:
                raise ArmadaError(503, "lsp_shut_down", "LSP pool has been shut down.")
            free_gb = float(self._free_ram_gb_fn())
            if not math.isfinite(free_gb) or free_gb < self.min_free_gb:
                raise ArmadaError(
                    503,
                    ERR_LSP_INSUFFICIENT_RAM,
                    f"Available RAM ({free_gb:.1f} GiB) is below LSP minimum ({self.min_free_gb:.1f} GiB).",
                )
            if self._process_factory is not None:
                proc = self._process_factory(list(self._lean_cmd), self.fc_dir, env)
                managed_os_pid = False
                pid = getattr(proc, "pid", None)
                start_id = ""
            else:
                proc = subprocess.Popen(
                    list(self._lean_cmd),
                    cwd=str(self.fc_dir),
                    env=env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    **hidden_subprocess_kwargs(),
                )
                managed_os_pid = True
                pid = proc.pid if isinstance(proc.pid, int) else None
                start_id = process_start_id(pid) if isinstance(pid, int) else ""
                if isinstance(pid, int) and not is_protected_pid(pid):
                    self._spawned_pids[pid] = start_id

            if self._closed:
                if managed_os_pid and isinstance(pid, int) and not is_protected_pid(pid):
                    self._spawned_pids.pop(pid, None)
                    terminate_process_tree(pid, expected_start_id=start_id, grace_sec=1.0)
                else:
                    term_fn = getattr(proc, "terminate", None)
                    if callable(term_fn):
                        try:
                            term_fn()
                        except OSError:
                            pass
                raise ArmadaError(503, "lsp_shut_down", "LSP pool has been shut down.")

        inbox: queue.Queue[dict[str, Any] | Exception | None] = queue.Queue(maxsize=MAX_LSP_INBOX_SIZE)
        stop_event = threading.Event()
        reader = threading.Thread(target=_reader_loop, args=(proc.stdout, inbox, stop_event), daemon=True)
        reader.start()

        slot.proc = proc
        slot.pid = pid if isinstance(pid, int) else None
        slot.start_id = start_id
        slot.managed_os_pid = managed_os_pid
        slot.inbox = inbox
        slot.stop_event = stop_event
        slot.reader_thread = reader
        slot.initialized = False
        slot.next_id = 1
        slot.doc_versions.clear()
        slot.diagnostics_cache.clear()
        slot.last_used_at = time.monotonic()

    def _send(self, slot: _LspSlot, payload: dict[str, Any]) -> None:
        if slot.proc is None or slot.proc.stdin is None:
            raise ArmadaError(503, "lsp_process_unavailable", "LSP server stdin is closed.")
        data = encode_lsp_message(payload)
        try:
            slot.proc.stdin.write(data)
            slot.proc.stdin.flush()
        except OSError as exc:
            raise ArmadaError(503, "lsp_io_error", f"Failed writing to LSP server: {exc}") from exc

    def _recv_until(
        self,
        slot: _LspSlot,
        deadline: float,
        predicate: Callable[[dict[str, Any]], bool],
    ) -> dict[str, Any]:
        if slot.inbox is None:
            raise ArmadaError(503, "lsp_process_unavailable", "LSP server inbox is unavailable.")
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise TimeoutError("LSP request timed out.")
            try:
                item = slot.inbox.get(timeout=remaining)
            except queue.Empty as exc:
                raise TimeoutError("LSP request timed out.") from exc
            if item is None:
                raise EOFError("LSP server exited unexpectedly.")
            if isinstance(item, Exception):
                raise item
            if item.get("method") == "textDocument/publishDiagnostics":
                params = item.get("params")
                if isinstance(params, dict):
                    uri = str(params.get("uri") or "")
                    diags = params.get("diagnostics")
                    if uri and isinstance(diags, list):
                        slot.diagnostics_cache[uri] = list(diags)
                        slot.diagnostics_cache.move_to_end(uri)
                        while len(slot.diagnostics_cache) > MAX_LSP_DIAGNOSTICS_CACHE:
                            slot.diagnostics_cache.popitem(last=False)
            if predicate(item):
                return item

    def _ensure_ready(self, slot: _LspSlot, deadline: float) -> None:
        now = time.monotonic()
        if slot.proc is not None:
            expired = (
                self.idle_ttl_sec > 0.0
                and slot.last_used_at > 0.0
                and (now - slot.last_used_at) > self.idle_ttl_sec
            )
            dead = slot.proc.poll() is not None
            if expired or dead:
                self._terminate_slot_proc(slot)

        if slot.proc is None:
            self._spawn_slot(slot)

        if not slot.initialized:
            req_id = slot.next_id
            slot.next_id += 1
            try:
                root_uri = self.fc_dir.resolve().as_uri()
            except (OSError, ValueError):
                root_uri = self.fc_dir.as_uri()
            self._send(
                slot,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "initialize",
                    "params": {
                        "processId": os.getpid(),
                        "rootUri": root_uri,
                        "capabilities": {},
                    },
                },
            )
            resp = self._recv_until(slot, deadline, lambda m: m.get("id") == req_id)
            if resp.get("error"):
                raise ArmadaError(502, "lsp_initialize_failed", str(resp["error"]))
            self._send(
                slot,
                {
                    "jsonrpc": "2.0",
                    "method": "initialized",
                    "params": {},
                },
            )
            slot.initialized = True

    def _acquire_slot(self, deadline: float) -> _LspSlot:
        with self._pool_lock:
            n = len(self._slots)
            order = [(self._rr_cursor + offset) % n for offset in range(n)]
            self._rr_cursor = (self._rr_cursor + 1) % n

        # Prefer an already-live idle slot without blocking.
        for idx in order:
            slot = self._slots[idx]
            if slot.proc is not None and slot.lock.acquire(blocking=False):
                return slot
        for idx in order:
            slot = self._slots[idx]
            if slot.lock.acquire(blocking=False):
                return slot

        # All slots are busy; wait on the round-robin slot until deadline.
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise ArmadaError(503, "lsp_pool_busy", "All LSP slots are busy.")
        wait_slot = self._slots[order[0]]
        if not wait_slot.lock.acquire(timeout=remaining):
            raise ArmadaError(503, "lsp_pool_busy", "Timed out waiting for an available LSP slot.")
        return wait_slot

    def _validate_confined_path(self, cand: Path, *, raw_label: str) -> str:
        if "\x00" in raw_label:
            raise ArmadaError(400, "invalid_lsp_path", "LSP path contains NUL byte.")
        if is_unc_or_network_path(raw_label) or is_unc_or_network_path(cand):
            raise ArmadaError(400, "invalid_lsp_path", f"Refusing UNC/network LSP path: {raw_label!r}")
        if is_link_or_junction(self.fc_dir):
            raise ArmadaError(400, "invalid_lsp_path", "LSP workspace root must not be a symlink or junction.")
        fc_abs = Path(os.path.abspath(os.fspath(self.fc_dir)))
        fc_resolved = self.fc_dir.resolve()
        if not cand.is_absolute():
            walk_raw = self.fc_dir
            for part in cand.parts:
                if part in ("", "."):
                    continue
                if part == "..":
                    raise ArmadaError(
                        400,
                        "invalid_lsp_path",
                        f"Parent traversal not allowed in LSP path: {raw_label!r}",
                    )
                walk_raw = walk_raw / part
                if is_link_or_junction(walk_raw):
                    raise ArmadaError(
                        400,
                        "invalid_lsp_path",
                        f"Refusing symlink/junction in LSP path: {raw_label!r}",
                    )
            full_cand = self.fc_dir / cand
        else:
            if is_link_or_junction(cand):
                raise ArmadaError(400, "invalid_lsp_path", f"Refusing symlink/junction LSP path: {raw_label!r}")
            full_cand = cand
        if is_unc_or_network_path(full_cand):
            raise ArmadaError(400, "invalid_lsp_path", f"Refusing UNC/network LSP path: {raw_label!r}")
        cand_abs = Path(os.path.abspath(os.fspath(full_cand)))
        if cand_abs.is_relative_to(fc_abs):
            cur = fc_abs
            for part in cand_abs.relative_to(fc_abs).parts:
                cur = cur / part
                if is_link_or_junction(cur):
                    raise ArmadaError(
                        400,
                        "invalid_lsp_path",
                        f"Refusing symlink/junction in LSP path: {raw_label!r}",
                    )
        try:
            resolved = full_cand.resolve()
        except (OSError, RuntimeError) as exc:
            raise ArmadaError(400, "invalid_lsp_path", f"Failed resolving LSP path {raw_label!r}: {exc}") from exc
        if not resolved.is_relative_to(fc_resolved):
            raise ArmadaError(400, "invalid_lsp_path", f"LSP path escapes workspace root: {raw_label!r}")
        cur_res = fc_resolved
        for part in resolved.relative_to(fc_resolved).parts:
            cur_res = cur_res / part
            if is_link_or_junction(cur_res):
                raise ArmadaError(
                    400,
                    "invalid_lsp_path",
                    f"Refusing symlink/junction in LSP path: {raw_label!r}",
                )
        return resolved.as_uri()

    def _resolve_uri(self, params: dict[str, Any]) -> str:
        raw_uri: str | None = None
        if isinstance(params.get("uri"), str) and params["uri"].strip():
            raw_uri = params["uri"].strip()
        else:
            td = params.get("textDocument")
            if isinstance(td, dict) and isinstance(td.get("uri"), str) and td["uri"].strip():
                raw_uri = td["uri"].strip()
        if raw_uri is not None:
            if "\x00" in raw_uri:
                raise ArmadaError(400, "invalid_lsp_uri", "LSP URI contains NUL byte.")
            parsed = urlparse(raw_uri)
            if parsed.scheme.lower() != "file":
                raise ArmadaError(400, "invalid_lsp_uri", f"Only file:// URIs are accepted, got {raw_uri!r}.")
            if parsed.netloc and parsed.netloc.lower() != "localhost":
                raise ArmadaError(400, "invalid_lsp_uri", f"Network file:// URI rejected: {raw_uri!r}.")
            unquoted_path = unquote(parsed.path)
            if is_unc_or_network_path(unquoted_path):
                raise ArmadaError(400, "invalid_lsp_uri", f"UNC/network file:// URI rejected: {raw_uri!r}.")
            local_path = url2pathname(unquoted_path)
            if not local_path or is_unc_or_network_path(local_path):
                raise ArmadaError(400, "invalid_lsp_uri", f"Invalid file:// URI path: {raw_uri!r}.")
            return self._validate_confined_path(Path(local_path), raw_label=raw_uri)
        raw_path = params.get("path") or params.get("file_path")
        if isinstance(raw_path, str) and raw_path.strip():
            p_str = raw_path.strip()
            return self._validate_confined_path(Path(p_str), raw_label=p_str)
        return self._validate_confined_path(Path("Scratch.lean"), raw_label="Scratch.lean")

    def _sync_document(self, slot: _LspSlot, uri: str, text: str) -> bool:
        prev = slot.doc_versions.get(uri)
        if prev is None:
            slot.doc_versions[uri] = 1
            self._send(
                slot,
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/didOpen",
                    "params": {
                        "textDocument": {
                            "uri": uri,
                            "languageId": "lean4",
                            "version": 1,
                            "text": text,
                        }
                    },
                },
            )
            return True
        new_ver = prev + 1
        slot.doc_versions[uri] = new_ver
        self._send(
            slot,
            {
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": {"uri": uri, "version": new_ver},
                    "contentChanges": [{"text": text}],
                },
            },
        )
        return True

    def query(self, method: str, params: dict[str, Any] | None = None, *, timeout_sec: float = 30.0) -> dict[str, Any]:
        """Run a single-flight LSP query (`hover`, `diagnostics`, or `check`)."""
        norm_method = str(method or "").strip().lower()
        if norm_method not in _SUPPORTED_METHODS:
            raise ArmadaError(
                400,
                "unsupported_lsp_method",
                f"Unsupported LSP method {method!r}; expected one of {sorted(_SUPPORTED_METHODS)}.",
            )
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise ArmadaError(400, "invalid_lsp_params", "LSP params must be a dict.")
        if self._closed:
            raise ArmadaError(503, "lsp_shut_down", "LSP pool has been shut down.")
        if self.pool_size == 0:
            raise ArmadaError(403, "lsp_disabled", "LSP pool is disabled (pool_size=0).")

        timeout_val = float(timeout_sec)
        if not math.isfinite(timeout_val) or timeout_val <= 0.0:
            raise ArmadaError(400, "invalid_timeout", f"Invalid timeout_sec {timeout_sec!r}.")

        free_gb = float(self._free_ram_gb_fn())
        if not math.isfinite(free_gb) or free_gb < self.min_free_gb:
            raise ArmadaError(
                503,
                ERR_LSP_INSUFFICIENT_RAM,
                f"Available RAM ({free_gb:.1f} GiB) is below LSP minimum ({self.min_free_gb:.1f} GiB).",
            )

        uri = self._resolve_uri(params)
        hover_position: dict[str, int] | None = None
        if norm_method == "hover":
            raw_pos = params.get("position")
            if raw_pos is not None:
                if not isinstance(raw_pos, dict):
                    raise ArmadaError(400, "invalid_lsp_params", "LSP position must be a dict.")
                hover_position = {
                    "line": _parse_nonneg_int(raw_pos.get("line", 0), "line"),
                    "character": _parse_nonneg_int(raw_pos.get("character", 0), "character"),
                }
            else:
                hover_position = {
                    "line": _parse_nonneg_int(params.get("line", 0), "line"),
                    "character": _parse_nonneg_int(params.get("character", 0), "character"),
                }

        deadline = time.monotonic() + timeout_val
        slot = self._acquire_slot(deadline)
        try:
            if self._closed:
                raise ArmadaError(503, "lsp_shut_down", "LSP pool has been shut down.")
            self._ensure_ready(slot, deadline)
            sent_doc_update = False
            if isinstance(params.get("text"), str):
                sent_doc_update = self._sync_document(slot, uri, params["text"])

            if norm_method == "hover":
                req_id = slot.next_id
                slot.next_id += 1
                self._send(
                    slot,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "textDocument/hover",
                        "params": {
                            "textDocument": {"uri": uri},
                            "position": hover_position,
                        },
                    },
                )
                resp = self._recv_until(slot, deadline, lambda m: m.get("id") == req_id)
                err = resp.get("error")
                slot.last_used_at = time.monotonic()
                return {
                    "ok": err is None,
                    "method": "hover",
                    "slot": slot.index,
                    "uri": uri,
                    "result": resp.get("result"),
                    "error": err,
                }

            # `diagnostics` or `check`
            if sent_doc_update or uri not in slot.diagnostics_cache:
                notif = self._recv_until(
                    slot,
                    deadline,
                    lambda m: (
                        m.get("method") == "textDocument/publishDiagnostics"
                        and isinstance(m.get("params"), dict)
                        and m["params"].get("uri") == uri
                    ),
                )
                diags = list(notif["params"].get("diagnostics") or [])
            else:
                slot.diagnostics_cache.move_to_end(uri)
                diags = list(slot.diagnostics_cache.get(uri, []))

            slot.last_used_at = time.monotonic()
            error_count = sum(1 for d in diags if _is_error_diagnostic(d))
            if norm_method == "diagnostics":
                return {
                    "ok": True,
                    "method": "diagnostics",
                    "slot": slot.index,
                    "uri": uri,
                    "diagnostics": diags,
                    "error_count": error_count,
                }
            return {
                "ok": error_count == 0,
                "method": "check",
                "slot": slot.index,
                "uri": uri,
                "diagnostics": diags,
                "error_count": error_count,
            }
        except TimeoutError as exc:
            self._terminate_slot_proc(slot)
            raise ArmadaError(504, "lsp_timeout", str(exc)) from exc
        except EOFError as exc:
            self._terminate_slot_proc(slot)
            raise ArmadaError(503, "lsp_exited", str(exc)) from exc
        except ValueError as exc:
            self._terminate_slot_proc(slot)
            raise ArmadaError(502, "lsp_framing_error", str(exc)) from exc
        except ArmadaError:
            self._terminate_slot_proc(slot)
            raise
        finally:
            slot.lock.release()

    def recycle_idle(self) -> int:
        """Terminate spawned LSP servers whose idle time exceeded `idle_ttl_sec`."""
        if self.idle_ttl_sec <= 0.0:
            return 0
        recycled = 0
        now = time.monotonic()
        for slot in self._slots:
            if not slot.lock.acquire(blocking=False):
                continue
            try:
                if (
                    slot.proc is not None
                    and slot.last_used_at > 0.0
                    and (now - slot.last_used_at) > self.idle_ttl_sec
                ):
                    if self._terminate_slot_proc(slot):
                        recycled += 1
            finally:
                slot.lock.release()
        return recycled

    def shutdown(self) -> int:
        """Shut down all LSP processes spawned by this pool and leave unrelated PIDs untouched."""
        with self._pool_lock:
            self._closed = True
            pid_snapshot = list(self._spawned_pids.items())
            self._spawned_pids.clear()
        killed_pids: set[int] = set()
        for pid, start_id in pid_snapshot:
            if not is_protected_pid(pid):
                killed_pids.add(pid)
                terminate_process_tree(pid, expected_start_id=start_id, grace_sec=1.0)
        stopped = 0
        for slot in self._slots:
            if not slot.lock.acquire(timeout=2.0):
                continue
            try:
                pid_was = slot.pid
                if self._terminate_slot_proc(slot, skip_os_kill=(pid_was in killed_pids)):
                    stopped += 1
            finally:
                slot.lock.release()
        if len(killed_pids) > stopped:
            stopped = len(killed_pids)
        return stopped
