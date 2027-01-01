"""Threaded stdlib HTTP+JSON coordinator server exposing all 25 `/v1/armada/*` routes.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import hmac
import json
import math
import re
import secrets
import socket
import socketserver
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from ..config import (
    REDACTED_SENTINEL,
    redact_mapping,
    reject_json_constant,
    sanitize_error_for_client,
    validate_problem_id,
)
from .armada_bus import ArmadaBus
from .auth import ArmadaAuthManager
from .contracts import (
    ADMIN_TOKEN_HEADER,
    ARMADA_PROTOCOL_VERSION,
    COMPUTE_NODE_ADVISORY_EVENTS,
    COMPUTE_NODE_SYNC_KINDS,
    ERR_EVENT_ID_CONFLICT,
    ERR_EVENT_PENDING,
    ERR_NODE_REVOKED,
    HARNESS_SCOPE_PREFIX,
    NODE_TOKEN_HEADER,
    VALID_CHECK_MODES,
    ArmadaError,
    CrossHarnessForbiddenError,
    NotFoundError,
    ScheduleRequest,
    ScopeDeniedError,
    UnauthorizedError,
    normalize_capabilities,
    parse_utc_iso,
    utc_now_iso,
    validate_http_url,
    validate_node_id,
    validate_protocol_version,
    validate_sha256,
)
from .findings import FindingsLedger
from .packets import PacketAssembler
from .provider_pool import ProviderPoolManager
from .scheduler import ArmadaScheduler
from .store import ArmadaStore
from .watchdog_engine import WatchdogEngine
from .waves import WaveMergeWatcher

_ENROLL_MAX_BODY_BYTES: int = 16 * 1024  # 16 KiB
_SMALL_CONTROL_MAX_BODY_BYTES: int = 64 * 1024  # 64 KiB
_HEARTBEAT_MAX_BODY_BYTES: int = 1024 * 1024  # 1 MiB
_DEFAULT_MAX_BODY_BYTES: int = 16 * 1024 * 1024  # 16 MiB
_RELEASE_MAX_BODY_BYTES: int = 48 * 1024 * 1024  # 48 MiB for optional 32 MiB rescue bundles
_LARGE_RELEASE_THRESHOLD_BYTES: int = 1024 * 1024  # 1 MiB semaphore gate
_BODY_READ_DEADLINE_SEC: float = 30.0
_BODY_READ_CHUNK_BYTES: int = 65536
_MAX_JSON_DEPTH: int = 64
_MAX_WARM_ROOTS: int = 512
_MAX_CONCURRENT_REQUESTS: int = 32
_REAPER_INTERVAL_SEC: float = 30.0
_PENDING_HANDOFF_TTL_SEC: float = 300.0
_SQLITE_INT64_MIN: int = -(1 << 63)
_SQLITE_INT64_MAX: int = (1 << 63) - 1
_NON_ADMIN_BUS_KINDS: frozenset[str] = frozenset({"advisory", "skip", "pattern"})
_RESERVED_BUS_EVENT_PREFIXES: tuple[str, ...] = (
    "wave:",
    "finding:",
    "quota:",
    "quota-",
    "rescue:",
    "node:",
    "node_revoked:",
    "handoff:",
    "spool-handoff-",
)
_RESERVED_HANDOFF_PREFIXES: tuple[str, ...] = (
    "wave:",
    "finding:",
    "quota:",
    "quota-",
    "rescue:",
    "node:",
    "node_revoked:",
    "handoff:",
)
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z")
_SIGNED_INT_RE = re.compile(r"^-?[0-9]+\Z")
_NODE_ACTION_RE = re.compile(r"^/v1/armada/nodes/([^/]+)/(revoke|drain)\Z")
_FINDING_INVALIDATE_RE = re.compile(r"^/v1/armada/findings/([^/]+)/invalidate\Z")

HandoffHandler = Callable[[dict[str, Any]], Any]
SubmitHandler = Callable[[dict[str, Any], list[dict[str, Any]]], Any]


def _sanitize_node_dict(node: dict[str, Any]) -> dict[str, Any]:
    out = dict(node)
    out.pop("token_hash", None)
    return out


def _parse_bool(raw: Any, *, default: bool = False, field: str = "") -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    raise ValueError(f"{field!r} must be a boolean.")


def _parse_finite_float(
    raw: Any,
    *,
    default: float | None = 0.0,
    field: str = "",
    lo: float = 0.0,
    hi: float = 1e9,
) -> float:
    if raw is None:
        if default is not None:
            return default
        raise ValueError(f"{field!r} is required and must be a finite number.")
    if isinstance(raw, bool):
        raise ValueError(f"{field!r} must be a finite number, not bool.")
    try:
        val = float(raw)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{field!r} must be a finite number.") from exc
    if not math.isfinite(val):
        raise ValueError(f"{field!r} must be finite.")
    if val < lo or val > hi:
        raise ValueError(f"{field!r} must be between {lo} and {hi}.")
    return val


def _parse_int(
    raw: Any,
    *,
    default: int | None = None,
    field: str,
    lo: int = _SQLITE_INT64_MIN,
    hi: int = _SQLITE_INT64_MAX,
) -> int:
    if raw is None:
        if default is not None:
            return default
        raise ValueError(f"{field!r} is required and must be an integer.")
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"{field!r} must be an integer.")
    if raw < lo or raw > hi:
        raise ValueError(f"{field!r} must be between {lo} and {hi}.")
    return raw


def _parse_query_int(
    qs: dict[str, list[str]],
    key: str,
    *,
    default: int,
    lo: int = _SQLITE_INT64_MIN,
    hi: int = _SQLITE_INT64_MAX,
) -> int:
    vals = qs.get(key)
    if not vals or not vals[0].strip():
        return default
    raw = vals[0].strip()
    if not _SIGNED_INT_RE.fullmatch(raw) or len(raw) > 22:
        raise ValueError(f"Query parameter {key!r} must be an integer.")
    val = int(raw)
    if val < lo or val > hi:
        raise ValueError(f"Query parameter {key!r} must be between {lo} and {hi}.")
    return val


def _check_json_depth(obj: Any, max_depth: int = _MAX_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ArmadaError(400, "invalid_json", f"JSON nesting exceeds maximum depth of {max_depth}.")
        if isinstance(cur, dict):
            for v in cur.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(cur, list):
            for v in cur:
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))


def _is_compute_only_caller(caller: dict[str, Any]) -> bool:
    if caller.get("auth_type") == "admin":
        return False
    scopes = {str(s).strip().lower() for s in caller.get("scopes") or ()}
    if scopes & {"admin", "coordinator", "solver_host", "hybrid"}:
        return False
    return "compute_node" in scopes


def _parse_query_str(qs: dict[str, list[str]], key: str) -> str:
    vals = qs.get(key)
    return vals[0] if vals else ""


def _scrub_secret_text(raw: Any, secrets_to_scrub: tuple[str, ...], *, max_len: int = 400) -> str:
    text = "" if raw is None else str(raw)
    for sec in sorted({s for s in secrets_to_scrub if s and len(s) >= 4}, key=len, reverse=True):
        text = text.replace(sec, REDACTED_SENTINEL)
    return sanitize_error_for_client(text, max_len=max_len)


def _scrub_secret_obj(obj: Any, secrets_to_scrub: tuple[str, ...]) -> Any:
    if isinstance(obj, str):
        return _scrub_secret_text(obj, secrets_to_scrub)
    if isinstance(obj, dict):
        return {str(k): _scrub_secret_obj(v, secrets_to_scrub) for k, v in obj.items() if k != "token_hash"}
    if isinstance(obj, list):
        return [_scrub_secret_obj(v, secrets_to_scrub) for v in obj]
    if isinstance(obj, tuple):
        return [_scrub_secret_obj(v, secrets_to_scrub) for v in obj]
    return obj


class _ArmadaRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30.0
    server: "ArmadaCoordinatorServer"

    def log_message(self, format: str, *args: Any) -> None:
        return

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

    def _request_secrets(self, extra: tuple[str, ...] = ()) -> tuple[str, ...]:
        items = [self.server.admin_token]
        node_tok = (self.headers.get(NODE_TOKEN_HEADER) or "").strip()
        if node_tok:
            items.append(node_tok)
        adm_tok = (self.headers.get(ADMIN_TOKEN_HEADER) or "").strip()
        if adm_tok:
            items.append(adm_tok)
        for sec in extra:
            if sec:
                items.append(sec)
        return tuple(items)

    def _send_error(
        self,
        exc: Exception,
        *,
        close_connection: bool = False,
        extra_secrets: tuple[str, ...] = (),
    ) -> None:
        secs = self._request_secrets(extra_secrets)
        if isinstance(exc, ArmadaError):
            payload = exc.to_dict()
            payload["message"] = _scrub_secret_text(payload.get("message", ""), secs)
            if "detail" in payload:
                payload["detail"] = _scrub_secret_obj(payload["detail"], secs)
            self._send_json(exc.status_code, payload, close_connection=close_connection)
            return
        if isinstance(exc, ValueError):
            err = ArmadaError(400, "bad_request", _scrub_secret_text(exc, secs))
            self._send_json(400, err.to_dict(), close_connection=close_connection)
            return
        err = ArmadaError(500, "internal_error", "Internal coordinator error.")
        self._send_json(500, err.to_dict(), close_connection=close_connection)

    def _authorize(self, allowed_scopes: tuple[str, ...]) -> dict[str, Any]:
        raw_admin = self.headers.get(ADMIN_TOKEN_HEADER)
        if raw_admin is not None and raw_admin.strip() != "":
            provided_admin = raw_admin.strip()
            if hmac.compare_digest(
                provided_admin.encode("utf-8"),
                self.server.admin_token.encode("utf-8"),
            ):
                return {
                    "auth_type": "admin",
                    "node_id": "admin",
                    "role": "admin",
                    "scopes": ["admin"],
                }
            raise UnauthorizedError(f"Invalid {ADMIN_TOKEN_HEADER} header.")

        node_token = (self.headers.get(NODE_TOKEN_HEADER) or "").strip()
        if not node_token:
            raise UnauthorizedError(f"Missing {ADMIN_TOKEN_HEADER} or {NODE_TOKEN_HEADER} header.")

        node = self.server.auth.authenticate(node_token, required_scopes=())
        node_scopes = {str(s).strip().lower() for s in node.get("scopes", [])}
        allowed_set = {s.strip().lower() for s in allowed_scopes}
        if "admin" not in node_scopes and not (node_scopes & allowed_set):
            raise ScopeDeniedError(
                f"Node {node['node_id']!r} lacks required scope (any of: {', '.join(sorted(allowed_set))}).",
                detail={
                    "node_id": node["node_id"],
                    "required_any_scopes": sorted(allowed_set),
                },
            )
        return {
            "auth_type": "node",
            "node_id": str(node["node_id"]),
            "role": str(node.get("role") or ""),
            "scopes": sorted(node_scopes),
            "capabilities": [str(c) for c in node.get("capabilities") or ()],
        }

    @contextmanager
    def _request_slot(self) -> Iterator[None]:
        if not self.server._request_sem.acquire(timeout=0.5):
            raise ArmadaError(
                503,
                "server_busy",
                "Coordinator concurrent request cap reached; retry later.",
            )
        try:
            yield
        finally:
            self.server._request_sem.release()

    @contextmanager
    def _large_release_slot(self) -> Iterator[None]:
        cl_values = self.headers.get_all("Content-Length")
        acquired = False
        if (
            not self.headers.get_all("Transfer-Encoding")
            and cl_values
            and len(cl_values) == 1
        ):
            cl_str = cl_values[0].strip()
            if _ASCII_DIGITS_RE.fullmatch(cl_str) and len(cl_str) <= 32:
                length = int(cl_str)
                if _LARGE_RELEASE_THRESHOLD_BYTES < length <= _RELEASE_MAX_BODY_BYTES:
                    acquired = self.server._large_release_sem.acquire(timeout=0.5)
                    if not acquired:
                        raise ArmadaError(
                            503,
                            "server_busy",
                            "Too many concurrent large claim releases; retry later.",
                        )
        try:
            yield
        finally:
            if acquired:
                self.server._large_release_sem.release()

    def _read_json_body(self, *, max_bytes: int = _DEFAULT_MAX_BODY_BYTES) -> dict[str, Any]:
        if self.headers.get_all("Transfer-Encoding"):
            raise ArmadaError(
                400,
                "unsupported_transfer_encoding",
                "Transfer-Encoding is not supported; send explicit Content-Length.",
            )
        cl_values = self.headers.get_all("Content-Length")
        if not cl_values:
            raise ArmadaError(411, "length_required", "Content-Length header is required.")
        if len(cl_values) != 1:
            raise ArmadaError(400, "invalid_content_length", "Multiple Content-Length headers are not permitted.")
        cl_str = cl_values[0].strip()
        if not _ASCII_DIGITS_RE.fullmatch(cl_str):
            raise ArmadaError(400, "invalid_content_length", "Invalid Content-Length header.")
        if len(cl_str) > 32:
            raise ArmadaError(413, "payload_too_large", f"Request body exceeds {max_bytes}-byte limit.")
        length = int(cl_str)
        if length > max_bytes:
            raise ArmadaError(413, "payload_too_large", f"Request body exceeds {max_bytes}-byte limit.")
        if length == 0:
            raw = b"{}"
        else:
            deadline = time.monotonic() + _BODY_READ_DEADLINE_SEC
            chunks: list[bytes] = []
            remaining = length
            while remaining > 0:
                if time.monotonic() >= deadline:
                    raise ArmadaError(408, "request_timeout", "Timed out reading request body.")
                try:
                    part = self.rfile.read(min(remaining, _BODY_READ_CHUNK_BYTES))
                except (TimeoutError, socket.timeout) as exc:
                    raise ArmadaError(408, "request_timeout", "Timed out reading request body.") from exc
                if not part:
                    raise ArmadaError(400, "truncated_body", "Truncated HTTP request body.")
                chunks.append(part)
                remaining -= len(part)
            raw = b"".join(chunks) if len(chunks) > 1 else chunks[0]
        try:
            data = json.loads(raw, parse_constant=reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            msg = _scrub_secret_text(exc, self._request_secrets())
            raise ArmadaError(400, "invalid_json", f"Invalid JSON body: {msg}") from exc
        if not isinstance(data, dict):
            raise ArmadaError(400, "invalid_json", "JSON request body must be an object.")
        _check_json_depth(data)
        return data

    def _resolve_caller_node_id(self, caller: dict[str, Any], raw_node_id: Any, *, field: str = "node_id") -> str:
        raw_str = "" if raw_node_id is None else str(raw_node_id).strip()
        if caller["auth_type"] == "node":
            caller_nid = str(caller["node_id"])
            if not raw_str:
                return caller_nid
            req_nid = validate_node_id(raw_str)
            if req_nid != caller_nid:
                raise ScopeDeniedError(
                    f"Node {caller_nid!r} cannot act on behalf of {req_nid!r} via {field!r}.",
                    detail={"caller_node_id": caller_nid, "target_node_id": req_nid},
                )
            return caller_nid
        if not raw_str:
            raise ValueError(f"{field!r} is required.")
        return validate_node_id(raw_str)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query, keep_blank_values=True)
        try:
            with self._request_slot():
                if path == "/v1/armada/topology":
                    self._authorize(("admin", "solver_host", "hybrid"))
                    include_revoked = _parse_query_str(qs, "include_revoked").strip().lower() in ("1", "true", "yes")
                    self._send_json(HTTPStatus.OK, self.server.handle_topology(include_revoked=include_revoked))
                    return
                if path == "/v1/armada/findings":
                    self._authorize(("admin", "solver_host", "hybrid"))
                    root_id = _parse_query_str(qs, "root_id")
                    state = _parse_query_str(qs, "state")
                    limit = _parse_query_int(qs, "limit", default=200, lo=1, hi=1000)
                    rows = self.server.findings.list_findings(root_id=root_id, state=state, limit=limit)
                    self._send_json(HTTPStatus.OK, {"ok": True, "findings": rows})
                    return
                if path == "/v1/armada/waves":
                    self._authorize(("admin", "solver_host", "hybrid"))
                    root_id = _parse_query_str(qs, "root_id")
                    stage = _parse_query_str(qs, "stage")
                    limit = _parse_query_int(qs, "limit", default=200, lo=1, hi=1000)
                    rows = self.server.waves.list_waves(root_id=root_id, stage=stage, limit=limit)
                    self._send_json(HTTPStatus.OK, {"ok": True, "waves": rows})
                    return
                if path == "/v1/armada/sync":
                    caller = self._authorize(("solver_host", "compute_node", "hybrid", "admin"))
                    since_seq = _parse_query_int(qs, "since_seq", default=0, lo=0)
                    limit = _parse_query_int(qs, "limit", default=200, lo=1, hi=1000)
                    if _is_compute_only_caller(caller):
                        def _compute_filter(ev: dict[str, Any]) -> bool:
                            if ev.get("kind") in COMPUTE_NODE_SYNC_KINDS:
                                return True
                            if ev.get("kind") == "advisory":
                                pl = ev.get("payload")
                                if isinstance(pl, dict) and pl.get("event") in COMPUTE_NODE_ADVISORY_EVENTS:
                                    return True
                            return False
                        res = self.server.bus.sync_since(
                            since_seq=since_seq,
                            limit=limit,
                            event_filter=_compute_filter,
                        )
                    else:
                        res = self.server.bus.sync_since(since_seq=since_seq, limit=limit)
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                    return
                raise NotFoundError(f"Unknown route: GET {path}")
        except Exception as exc:
            close_on_err = isinstance(exc, (UnauthorizedError, ScopeDeniedError)) or (
                isinstance(exc, ArmadaError) and exc.status_code == 503
            )
            self._send_error(exc, close_connection=close_on_err)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        close_on_err = False
        extra_secrets: tuple[str, ...] = ()
        try:
            with self._request_slot():
                if path == "/v1/armada/enroll":
                    body = self._read_json_body(max_bytes=_ENROLL_MAX_BODY_BYTES)
                    join_code = body.get("code", "")
                    if isinstance(join_code, str) and join_code.strip():
                        extra_secrets = (join_code.strip(),)
                    caps = body.get("capabilities", ())
                    if not isinstance(caps, (list, tuple)):
                        raise ValueError("'capabilities' must be a list.")
                    res = self.server.auth.enroll_node(
                        join_code,
                        body.get("node_id", ""),
                        url=str(body.get("url") or ""),
                        capabilities=caps,
                        ram_total_gb=_parse_finite_float(
                            body.get("ram_total_gb"), default=0.0, field="ram_total_gb", lo=0.0, hi=1e9
                        ),
                        cpu_cores=_parse_int(body.get("cpu_cores"), default=0, field="cpu_cores", lo=0),
                        toolchain_sha256=str(body.get("toolchain_sha256") or ""),
                        protocol_version=body.get("protocol_version"),
                        allow_insecure_http=self.server.allow_insecure_node_urls,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                    return

                if path == "/v1/armada/join-codes":
                    caller = self._authorize(("admin",))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES)
                    scopes = body.get("scopes", ())
                    if not isinstance(scopes, (list, tuple)):
                        raise ValueError("'scopes' must be a list.")
                    res = self.server.auth.create_join_code(
                        body.get("node_id", ""),
                        str(body.get("role") or ""),
                        scopes,
                        ttl_sec=_parse_int(body.get("ttl_sec"), default=900, field="ttl_sec", lo=60, hi=86400),
                        created_by=str(body.get("created_by") or caller["node_id"]),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                    return

                node_match = _NODE_ACTION_RE.fullmatch(path)
                if node_match is not None:
                    self._authorize(("admin",))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES)
                    node_id = unquote(node_match.group(1))
                    action = node_match.group(2)
                    if action == "revoke":
                        res = self.server.auth.revoke_node(node_id, reason=str(body.get("reason") or ""))
                    else:
                        draining = _parse_bool(body.get("draining"), default=True, field="draining")
                        res = self.server.auth.set_node_draining(node_id, draining=draining)
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/v1/armada/heartbeat":
                    caller = self._authorize(("solver_host", "compute_node", "hybrid"))
                    body = self._read_json_body(max_bytes=_HEARTBEAT_MAX_BODY_BYTES)
                    nid = self._resolve_caller_node_id(caller, body.get("node_id"))
                    res = self.server.handle_heartbeat(nid, body)
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/v1/armada/schedule":
                    caller = self._authorize(("solver_host", "hybrid"))
                    body = self._read_json_body()
                    nid = self._resolve_caller_node_id(caller, body.get("node_id"))
                    candidates = body.get("candidates", [])
                    if not isinstance(candidates, list):
                        raise ValueError("'candidates' must be a list.")
                    quota_groups = body.get("quota_groups")
                    if quota_groups is not None and not isinstance(quota_groups, list):
                        raise ValueError("'quota_groups' must be a list or null.")
                    req = ScheduleRequest(
                        node_id=nid,
                        worker_id=str(body.get("worker_id") or ""),
                        harness=str(body.get("harness") or ""),
                        account_group=str(body.get("account_group") or ""),
                        pool_tier=str(body.get("pool_tier") or "any"),
                        limit=_parse_int(body.get("limit"), default=10, field="limit", lo=0, hi=1000),
                    )
                    resp = self.server.scheduler.schedule_targets(req, candidates, quota_groups=quota_groups)
                    prefix_sha = resp.packet_prefix_sha256
                    raw_psha = body.get("prefix_sha256")
                    if isinstance(raw_psha, str) and raw_psha.strip():
                        prefix_sha = validate_sha256(raw_psha)
                    elif "static_rules_text" in body or "patterns_text" in body:
                        pkt = self.server.packets.assemble_packet(
                            problem_id="",
                            worker_id=req.worker_id,
                            harness=req.harness,
                            static_rules_text=str(body.get("static_rules_text") or ""),
                            patterns_text=str(body.get("patterns_text") or ""),
                            dynamic_context=str(body.get("dynamic_context") or ""),
                        )
                        prefix_sha = pkt.prefix_sha256
                    out_payload: dict[str, Any] = {
                        "ok": True,
                        "targets": resp.targets,
                        "shifted_tiers": resp.shifted_tiers,
                        "packet_prefix_sha256": prefix_sha,
                    }
                    if resp.reason:
                        out_payload["reason"] = resp.reason
                    self._send_json(HTTPStatus.OK, out_payload)
                    return

                if path == "/v1/armada/claims/acquire":
                    caller = self._authorize(("solver_host", "hybrid"))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES)
                    nid = self._resolve_caller_node_id(caller, body.get("node_id"))
                    req_harness = str(body.get("harness") or "").strip().lower()
                    is_admin = caller["auth_type"] == "admin" or "admin" in caller["scopes"]
                    if not is_admin:
                        allowed_harnesses = {
                            s[len(HARNESS_SCOPE_PREFIX):]
                            for s in caller.get("scopes") or ()
                            if s.startswith(HARNESS_SCOPE_PREFIX)
                        }
                        if allowed_harnesses and req_harness not in allowed_harnesses:
                            raise CrossHarnessForbiddenError(
                                f"Node {nid!r} is not authorized to acquire claims for harness {req_harness!r}."
                            )
                    start_id = _parse_int(body.get("start_id"), field="start_id", lo=1)
                    res = self.server.scheduler.acquire_claim(
                        str(body.get("problem_id") or ""),
                        node_id=nid,
                        worker_id=str(body.get("worker_id") or ""),
                        harness=req_harness,
                        account_group=str(body.get("account_group") or ""),
                        pool_name=str(body.get("pool_name") or ""),
                        start_id=start_id,
                        root_id=str(body.get("root_id") or ""),
                        depth=_parse_int(body.get("depth"), default=0, field="depth", lo=0),
                        lease_sec=_parse_int(body.get("lease_sec"), default=120, field="lease_sec", lo=10, hi=86400),
                        request_desk_lease=_parse_bool(
                            body.get("request_desk_lease"), default=True, field="request_desk_lease"
                        ),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                    return

                if path == "/v1/armada/claims/heartbeat":
                    caller = self._authorize(("solver_host", "hybrid"))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES)
                    is_admin = caller["auth_type"] == "admin" or "admin" in caller["scopes"]
                    caller_nid = "" if is_admin else str(caller["node_id"])
                    exp_nid = str(body.get("node_id") or "").strip() if is_admin else ""
                    since_raw = body.get("since_seq")
                    since_seq = _parse_int(since_raw, default=None, field="since_seq", lo=0) if since_raw is not None else None
                    res = self.server.scheduler.heartbeat_claim(
                        str(body.get("problem_id") or ""),
                        str(body.get("worker_id") or ""),
                        _parse_int(body.get("start_id"), field="start_id", lo=1),
                        lease_sec=_parse_int(body.get("lease_sec"), default=120, field="lease_sec", lo=10, hi=86400),
                        caller_node_id=caller_nid,
                        expected_node_id=exp_nid,
                        since_seq=since_seq,
                        is_admin=is_admin,
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/v1/armada/claims/release":
                    caller = self._authorize(("solver_host", "hybrid"))
                    is_admin = caller["auth_type"] == "admin" or "admin" in caller["scopes"]
                    caller_nid = "" if is_admin else str(caller["node_id"])
                    with self._large_release_slot():
                        body = self._read_json_body(max_bytes=_RELEASE_MAX_BODY_BYTES)
                        exp_nid = str(body.get("node_id") or "").strip() if is_admin else ""
                        rescue_bundle = body.get("rescue_bundle")
                        if rescue_bundle is not None:
                            if not isinstance(rescue_bundle, dict):
                                raise ValueError("'rescue_bundle' must be a dict or null.")
                            if self.server.rescue_dir is None:
                                raise ArmadaError(
                                    503,
                                    "rescue_dir_unconfigured",
                                    "Coordinator rescue_dir is not configured.",
                                )
                        res = self.server.scheduler.release_claim(
                            str(body.get("problem_id") or ""),
                            str(body.get("worker_id") or ""),
                            _parse_int(body.get("start_id"), field="start_id", lo=1),
                            outcome=str(body.get("outcome") or "released"),
                            rescue_bundle=rescue_bundle,
                            rescue_dir=self.server.rescue_dir,
                            event_id=str(body.get("event_id") or ""),
                            caller_node_id=caller_nid,
                            expected_node_id=exp_nid,
                            is_admin=is_admin,
                        )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/v1/armada/dispatch/compute":
                    self._authorize(("solver_host", "hybrid"))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES)
                    op = str(body.get("op") or "").strip()
                    if not op:
                        raise ValueError("'op' is required.")
                    chosen = self.server.scheduler.select_compute_node(
                        op,
                        root_id=str(body.get("root_id") or ""),
                        toolchain_sha256=str(body.get("toolchain_sha256") or ""),
                        preferred_node_id=str(body.get("preferred_node_id") or ""),
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "node": chosen,
                            "op": op,
                            "warm_hit": bool(chosen.get("warm_hit")),
                            "required_capability": str(chosen.get("required_capability") or ""),
                        },
                    )
                    return

                if path == "/v1/armada/handoff":
                    caller = self._authorize(("solver_host", "hybrid"))
                    body = self._read_json_body()
                    is_admin = caller["auth_type"] == "admin" or "admin" in caller["scopes"]
                    nid = self._resolve_caller_node_id(caller, body.get("node_id"))
                    pid = validate_problem_id(str(body.get("problem_id") or ""))
                    digest = validate_sha256(body.get("sha256", ""))
                    pl = body.get("payload")
                    if pl is not None and not isinstance(pl, dict):
                        raise ValueError("'payload' must be a dict or null.")
                    clean_pl = redact_mapping(pl) if pl is not None else {}
                    raw_ev_id = str(body.get("event_id") or "").strip()
                    if raw_ev_id and not is_admin:
                        ev_low = raw_ev_id.lower()
                        if any(ev_low.startswith(prefix) for prefix in _RESERVED_HANDOFF_PREFIXES):
                            raise ScopeDeniedError(
                                f"Event id prefix in {raw_ev_id!r} is reserved for coordinator/admin."
                            )
                    ev_id = raw_ev_id or f"handoff:{pid}:{digest}:{secrets.token_hex(6)}"
                    ev_harness = str(clean_pl.get("harness") or "").strip().lower()
                    handoff_body = {
                        "event_id": ev_id,
                        "problem_id": pid,
                        "sha256": digest,
                        "node_id": nid,
                        "payload": clean_pl,
                    }
                    ev_payload = {
                        "event": "handoff",
                        "node_id": nid,
                        "sha256": digest,
                        "payload": clean_pl,
                    }
                    ev_payload_json = json.dumps(ev_payload, separators=(",", ":"), sort_keys=True, allow_nan=False)
                    now_iso = utc_now_iso()
                    deduped = False
                    stored_result: Any = None
                    bus_seq = 0
                    with self.server.store.transaction(immediate=True) as conn:
                        existing_rcpt = conn.execute(
                            "SELECT * FROM handoff_receipts WHERE event_id = ?",
                            (ev_id,),
                        ).fetchone()
                        if existing_rcpt is not None:
                            if (
                                str(existing_rcpt["problem_id"]) != pid
                                or str(existing_rcpt["sha256"]) != digest
                                or str(existing_rcpt["node_id"]) != nid
                            ):
                                raise ArmadaError(
                                    409,
                                    ERR_EVENT_ID_CONFLICT,
                                    f"event_id {ev_id!r} is already bound to a different handoff.",
                                )
                            rcpt_status = str(existing_rcpt["status"])
                            if rcpt_status == "pending":
                                upd_dt = parse_utc_iso(str(existing_rcpt["updated_at"] or ""))
                                stale_pending = (
                                    upd_dt is not None
                                    and (datetime.now(timezone.utc) - upd_dt).total_seconds() >= _PENDING_HANDOFF_TTL_SEC
                                )
                                if stale_pending:
                                    conn.execute(
                                        "UPDATE handoff_receipts SET updated_at = ?, harness = ?, payload_json = ? "
                                        "WHERE event_id = ? AND status = 'pending'",
                                        (now_iso, ev_harness, ev_payload_json, ev_id),
                                    )
                                else:
                                    raise ArmadaError(
                                        503,
                                        ERR_EVENT_PENDING,
                                        f"Handoff {ev_id!r} is still in progress; retry shortly.",
                                    )
                            else:
                                deduped = True
                                bus_seq = int(existing_rcpt["bus_seq"] or 0)
                                if existing_rcpt["result_json"]:
                                    try:
                                        stored_result = json.loads(existing_rcpt["result_json"])
                                    except (ValueError, TypeError):
                                        stored_result = None
                        else:
                            if not is_admin:
                                bus_collision = conn.execute(
                                    "SELECT seq FROM bus_events WHERE event_id = ?",
                                    (ev_id,),
                                ).fetchone()
                                if bus_collision is not None:
                                    raise ArmadaError(
                                        409,
                                        ERR_EVENT_ID_CONFLICT,
                                        f"event_id {ev_id!r} collides with an existing bus event.",
                                    )
                            conn.execute(
                                """
                                INSERT INTO handoff_receipts (
                                    event_id, problem_id, sha256, node_id, harness, payload_json,
                                    status, result_json, bus_seq, created_at, updated_at
                                ) VALUES (?, ?, ?, ?, ?, ?, 'pending', '', 0, ?, ?)
                                """,
                                (ev_id, pid, digest, nid, ev_harness, ev_payload_json, now_iso, now_iso),
                            )

                    if deduped:
                        with self.server.store.transaction(immediate=False) as conn:
                            row = conn.execute(
                                "SELECT seq, event_id, kind, harness, problem_id, payload_json, created_at "
                                "FROM bus_events WHERE event_id = ?",
                                (ev_id,),
                            ).fetchone()
                        if row is not None:
                            try:
                                stored_pl = json.loads(row["payload_json"]) if row["payload_json"] else {}
                            except (ValueError, TypeError):
                                stored_pl = {}
                            ev = {
                                "seq": int(row["seq"]),
                                "event_id": str(row["event_id"]),
                                "kind": str(row["kind"]),
                                "harness": str(row["harness"]),
                                "problem_id": str(row["problem_id"]),
                                "payload": stored_pl if isinstance(stored_pl, dict) else {},
                                "created_at": str(row["created_at"]),
                            }
                        else:
                            ev = {
                                "seq": bus_seq,
                                "event_id": ev_id,
                                "kind": "advisory",
                                "harness": ev_harness,
                                "problem_id": pid,
                                "payload": ev_payload,
                                "created_at": now_iso,
                            }
                        self._send_json(
                            HTTPStatus.OK,
                            {
                                "ok": True,
                                "problem_id": pid,
                                "sha256": digest,
                                "node_id": nid,
                                "event": ev,
                                "deduplicated": True,
                                "result": stored_result,
                            },
                        )
                        return

                    handler_res: Any = None
                    try:
                        if self.server.handoff_handler is not None:
                            handler_res = self.server.handoff_handler(handoff_body)
                    except Exception:
                        with self.server.store.transaction(immediate=True) as conn:
                            conn.execute(
                                "DELETE FROM handoff_receipts WHERE event_id = ? AND status = 'pending'",
                                (ev_id,),
                            )
                        raise

                    done_iso = utc_now_iso()
                    try:
                        safe_res = redact_mapping(handler_res) if isinstance(handler_res, (dict, list)) else handler_res
                        result_json = (
                            json.dumps(safe_res, separators=(",", ":"), allow_nan=False)
                            if safe_res is not None
                            else ""
                        )
                    except (TypeError, ValueError, RecursionError):
                        safe_res = {"ok": True, "unserializable_result": True}
                        result_json = json.dumps(safe_res, separators=(",", ":"))
                    try:
                        with self.server.store.transaction(immediate=True) as conn:
                            seq = self.server.store.insert_bus_event(
                                conn,
                                event_id=ev_id,
                                kind="advisory",
                                harness=ev_harness,
                                problem_id=pid,
                                payload=ev_payload,
                            )
                            conn.execute(
                                "UPDATE handoff_receipts SET status = 'completed', result_json = ?, bus_seq = ?, updated_at = ? "
                                "WHERE event_id = ?",
                                (result_json, seq, done_iso, ev_id),
                            )
                            row = conn.execute(
                                "SELECT seq, event_id, kind, harness, problem_id, payload_json, created_at "
                                "FROM bus_events WHERE seq = ?",
                                (seq,),
                            ).fetchone()
                    except Exception:
                        try:
                            with self.server.store.transaction(immediate=True) as conn:
                                conn.execute(
                                    "DELETE FROM handoff_receipts WHERE event_id = ? AND status = 'pending'",
                                    (ev_id,),
                                )
                        except Exception:
                            pass
                        raise
                    assert row is not None
                    try:
                        stored_pl = json.loads(row["payload_json"]) if row["payload_json"] else {}
                    except (ValueError, TypeError):
                        stored_pl = {}
                    ev = {
                        "seq": int(row["seq"]),
                        "event_id": str(row["event_id"]),
                        "kind": str(row["kind"]),
                        "harness": str(row["harness"]),
                        "problem_id": str(row["problem_id"]),
                        "payload": stored_pl if isinstance(stored_pl, dict) else {},
                        "created_at": str(row["created_at"]),
                    }
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "problem_id": pid,
                            "sha256": digest,
                            "node_id": nid,
                            "event": ev,
                            "deduplicated": False,
                            "result": safe_res,
                        },
                    )
                    return

                if path == "/v1/armada/acceptance/record":
                    caller = self._authorize(("compute_node", "coordinator", "hybrid", "admin"))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES * 4)
                    verifier_nid = self._resolve_caller_node_id(
                        caller,
                        body.get("verifier_node_id"),
                        field="verifier_node_id",
                    )
                    diagnostics = body.get("diagnostics", ())
                    if not isinstance(diagnostics, (list, tuple)):
                        raise ValueError("'diagnostics' must be a list.")
                    verdict_norm = str(body.get("verdict") or "").strip().lower()
                    axioms_clean = _parse_bool(body.get("axioms_clean"), default=False, field="axioms_clean")
                    elapsed_sec = _parse_finite_float(
                        body.get("elapsed_sec"), default=0.0, field="elapsed_sec", lo=0.0, hi=1e9
                    )
                    check_mode = str(body.get("check_mode") or "full").strip().lower()
                    if check_mode not in VALID_CHECK_MODES:
                        raise ValueError(
                            f"Invalid check_mode {check_mode!r}; expected one of {VALID_CHECK_MODES}."
                        )
                    can_update_receipt = caller["auth_type"] == "admin" or bool(
                        {"coordinator", "admin"} & set(caller.get("scopes") or ())
                    )
                    if verdict_norm == "verified" and not can_update_receipt:
                        caller_caps = set(caller.get("capabilities") or ())
                        if "verify_full" not in caller_caps:
                            raise ScopeDeniedError(
                                f"Node {caller['node_id']!r} lacks 'verify_full' capability to record verified verdicts."
                            )
                    receipt: dict[str, Any] | None = None
                    submitted_at = ""
                    if can_update_receipt:
                        raw_receipt = body.get("submit_receipt")
                        if raw_receipt is not None and not isinstance(raw_receipt, dict):
                            raise ValueError("'submit_receipt' must be a dict or null.")
                        receipt = raw_receipt
                        submitted_at = str(body.get("submitted_at") or "")
                    rec = self.server.store.record_acceptance(
                        str(body.get("problem_id") or ""),
                        str(body.get("sha256") or ""),
                        verdict=verdict_norm,
                        axioms_clean=axioms_clean,
                        verifier_node_id=verifier_nid,
                        check_mode=check_mode,
                        elapsed_sec=elapsed_sec,
                        diagnostics=diagnostics,
                        submitted_at=submitted_at,
                        submit_receipt=receipt,
                        allow_receipt_update=can_update_receipt,
                        allow_override_rejected=can_update_receipt,
                        override_reason=str(body.get("override_reason") or ""),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "record": rec})
                    return

                if path == "/v1/armada/submit-atomic":
                    self._authorize(("coordinator", "admin"))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES * 4)
                    pairs = _extract_submit_pairs(body)
                    records = self.server.scheduler.assert_verified_artifacts(pairs)
                    submit_res: Any = None
                    if self.server.submit_handler is not None:
                        submit_res = self.server.submit_handler(body, records)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "verified_count": len(records),
                            "records": records,
                            "result": submit_res,
                        },
                    )
                    return

                if path == "/v1/armada/findings":
                    caller = self._authorize(("solver_host", "hybrid", "admin"))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES * 4)
                    author_nid = self._resolve_caller_node_id(
                        caller,
                        body.get("author_node_id"),
                        field="author_node_id",
                    )
                    depends_on = body.get("depends_on", ())
                    if not isinstance(depends_on, (list, tuple)):
                        raise ValueError("'depends_on' must be a list.")
                    rec = self.server.findings.add_finding(
                        str(body.get("root_id") or ""),
                        str(body.get("problem_id") or ""),
                        str(body.get("kind") or ""),
                        str(body.get("summary") or ""),
                        evidence_sha256=str(body.get("evidence_sha256") or ""),
                        author_node_id=author_nid,
                        author_harness=str(body.get("author_harness") or ""),
                        depends_on=depends_on,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "finding": rec})
                    return

                inv_match = _FINDING_INVALIDATE_RE.fullmatch(path)
                if inv_match is not None:
                    caller = self._authorize(("solver_host", "hybrid", "coordinator", "admin"))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES)
                    is_priv = caller["auth_type"] == "admin" or bool(
                        {"admin", "coordinator"} & set(caller.get("scopes") or ())
                    )
                    finding_id = unquote(inv_match.group(1))
                    res = self.server.findings.invalidate_finding(
                        finding_id,
                        reason=str(body.get("reason") or ""),
                        invalidated_by_node_id=str(caller["node_id"]),
                        caller_node_id=str(caller["node_id"]),
                        is_privileged=is_priv,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                    return

                if path == "/v1/armada/waves/sync":
                    self._authorize(("coordinator", "admin"))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES)
                    merged = body.get("merged_problem_ids")
                    if not isinstance(merged, (list, tuple)):
                        raise ValueError("'merged_problem_ids' must be a list.")
                    updated_ids = self.server.waves.sync_with_upstream_commits(
                        {str(p) for p in merged},
                        upstream_sha=str(body.get("upstream_sha") or ""),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "merged_wave_ids": updated_ids})
                    return

                if path == "/v1/armada/bus/publish":
                    caller = self._authorize(("solver_host", "hybrid", "admin"))
                    body = self._read_json_body()
                    is_admin = caller["auth_type"] == "admin" or "admin" in caller["scopes"]
                    kind = str(body.get("kind") or "").strip().lower()
                    event_id = str(body.get("event_id") or "").strip()
                    if not is_admin:
                        if kind not in _NON_ADMIN_BUS_KINDS:
                            raise ScopeDeniedError(
                                f"Non-admin callers may only publish bus kinds {sorted(_NON_ADMIN_BUS_KINDS)}, got {kind!r}."
                            )
                        ev_low = event_id.lower()
                        if any(ev_low.startswith(prefix) for prefix in _RESERVED_BUS_EVENT_PREFIXES):
                            raise ScopeDeniedError(
                                f"Event id prefix in {event_id!r} is reserved for coordinator/admin."
                            )
                    pl = body.get("payload")
                    if pl is not None and not isinstance(pl, dict):
                        raise ValueError("'payload' must be a dict or null.")
                    ev = self.server.bus.publish(
                        kind,
                        event_id=event_id,
                        harness=str(body.get("harness") or ""),
                        problem_id=str(body.get("problem_id") or ""),
                        payload=pl,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "event": ev})
                    return

                if path == "/v1/armada/quota/report":
                    caller = self._authorize(("solver_host", "hybrid", "admin"))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES)
                    is_admin = caller["auth_type"] == "admin" or "admin" in caller["scopes"]
                    if caller["auth_type"] == "node":
                        rep_nid = self._resolve_caller_node_id(
                            caller, body.get("reported_by_node_id"), field="reported_by_node_id"
                        )
                    else:
                        rep_nid = str(body.get("reported_by_node_id") or "").strip()
                    acct = str(body.get("account_group") or "").strip().lower()
                    req_harness = str(body.get("harness") or "").strip().lower()
                    effective_harness = req_harness or (acct.split(":", 1)[0] if ":" in acct else "")
                    if not is_admin:
                        allowed_harnesses = {
                            s[len(HARNESS_SCOPE_PREFIX):]
                            for s in caller.get("scopes") or ()
                            if s.startswith(HARNESS_SCOPE_PREFIX)
                        }
                        if allowed_harnesses and effective_harness not in allowed_harnesses:
                            raise CrossHarnessForbiddenError(
                                f"Node {caller['node_id']!r} is not authorized to report quota for harness {effective_harness!r}."
                            )
                    cooldown_sec = _parse_finite_float(
                        body.get("cooldown_sec"),
                        default=None,
                        field="cooldown_sec",
                        lo=1.0,
                        hi=7.0 * 86400.0,
                    )
                    rec = self.server.provider_pool.report_quota_cooldown(
                        acct,
                        effective_harness,
                        cooldown_sec,
                        reason=str(body.get("reason") or ""),
                        reported_by_node_id=rep_nid,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "quota_group": rec})
                    return

                if path == "/v1/armada/quota/clear":
                    self._authorize(("coordinator", "admin"))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES)
                    rec = self.server.provider_pool.clear_quota_cooldown(str(body.get("account_group") or ""))
                    self._send_json(HTTPStatus.OK, {"ok": True, "quota_group": rec})
                    return

                if path == "/v1/armada/watchdog/decision":
                    caller = self._authorize(("solver_host", "hybrid", "admin"))
                    body = self._read_json_body(max_bytes=_SMALL_CONTROL_MAX_BODY_BYTES * 4)
                    caller_harness = str(body.get("caller_harness") or "").strip().lower()
                    target_node_id = str(body.get("target_node_id") or "")
                    is_admin = caller["auth_type"] == "admin" or "admin" in caller["scopes"]
                    if not is_admin:
                        caller_scopes = {str(s).strip().lower() for s in caller.get("scopes", ())}
                        has_scope = bool(caller_harness) and f"{HARNESS_SCOPE_PREFIX}{caller_harness}" in caller_scopes
                        if not has_scope:
                            norm_target = validate_node_id(target_node_id)
                            if norm_target != str(caller["node_id"]):
                                raise CrossHarnessForbiddenError(
                                    f"Node {caller['node_id']!r} cannot mutate watchdog state on node {norm_target!r} "
                                    f"without scope '{HARNESS_SCOPE_PREFIX}{caller_harness}'."
                                )
                            has_claim = self.server._node_has_active_harness_claim(
                                str(caller["node_id"]), caller_harness
                            )
                            if not has_claim:
                                raise CrossHarnessForbiddenError(
                                    f"Node {caller['node_id']!r} is not authorized to act as harness {caller_harness!r}."
                                )
                    rec = self.server.watchdog.record_decision(
                        caller_harness,
                        target_node_id=target_node_id,
                        target_worker_id=str(body.get("target_worker_id") or ""),
                        target_harness=str(body.get("target_harness") or ""),
                        action=str(body.get("action") or ""),
                        stall_score=_parse_finite_float(
                            body.get("stall_score"), default=0.0, field="stall_score", lo=-1e9, hi=1e9
                        ),
                        decision=body.get("decision"),
                        backoff_sec=_parse_finite_float(
                            body.get("backoff_sec"), default=0.0, field="backoff_sec", lo=0.0, hi=86400.0
                        ),
                        clear_backoff=_parse_bool(body.get("clear_backoff"), default=False, field="clear_backoff"),
                        expected_updated_at=str(body.get("expected_updated_at") or ""),
                        allow_harness_reset=is_admin and _parse_bool(
                            body.get("allow_harness_reset"), default=False, field="allow_harness_reset"
                        ),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "watchdog_state": rec})
                    return

                if path == "/v1/armada/packets/assemble":
                    self._authorize(("solver_host", "hybrid", "admin"))
                    body = self._read_json_body()
                    res = self.server.packets.assemble_packet(
                        problem_id=str(body.get("problem_id") or ""),
                        worker_id=str(body.get("worker_id") or ""),
                        harness=str(body.get("harness") or ""),
                        static_rules_text=str(body.get("static_rules_text") or ""),
                        patterns_text=str(body.get("patterns_text") or ""),
                        dynamic_context=str(body.get("dynamic_context") or ""),
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "prefix_text": res.prefix_text,
                            "prefix_sha256": res.prefix_sha256,
                            "suffix_text": res.suffix_text,
                        },
                    )
                    return

                raise NotFoundError(f"Unknown route: POST {path}")
        except Exception as exc:
            framing_error = isinstance(exc, ArmadaError) and exc.error_code in (
                "unsupported_transfer_encoding",
                "invalid_content_length",
                "truncated_body",
            )
            close_on_err = (
                framing_error
                or isinstance(exc, (UnauthorizedError, ScopeDeniedError))
                or (isinstance(exc, ArmadaError) and exc.status_code in (408, 411, 413, 503))
            )
            self._send_error(exc, close_connection=close_on_err, extra_secrets=extra_secrets)


def _extract_submit_pairs(body: dict[str, Any]) -> list[tuple[str, str]]:
    raw_files = body.get("files")
    if raw_files is None:
        pid = str(body.get("problem_id") or "").strip()
        sha = str(body.get("sha256") or "").strip()
        if pid or sha:
            return [(pid, sha)]
        raise ValueError("'files' must be a non-empty list of [problem_id, sha256] entries.")
    if not isinstance(raw_files, list) or not raw_files:
        raise ValueError("'files' must be a non-empty list of [problem_id, sha256] entries.")
    pairs: list[tuple[str, str]] = []
    for item in raw_files:
        if isinstance(item, (list, tuple)) and len(item) == 2:
            pairs.append((str(item[0] or ""), str(item[1] or "")))
        elif isinstance(item, dict):
            pairs.append((str(item.get("problem_id") or ""), str(item.get("sha256") or "")))
        else:
            raise ValueError("Each entry in 'files' must be [problem_id, sha256] or {problem_id, sha256}.")
    return pairs


class ArmadaCoordinatorServer(ThreadingHTTPServer):
    """Stdlib threaded HTTP server for the Armada v0.5.0 multi-node coordinator."""

    daemon_threads = True
    allow_reuse_address = sys.platform != "win32"

    def __init__(
        self,
        store: ArmadaStore,
        *,
        host: str = "127.0.0.1",
        port: int = 8795,
        admin_token: str = "",
        rescue_dir: Path | None = None,
        handoff_handler: HandoffHandler | None = None,
        submit_handler: SubmitHandler | None = None,
        max_concurrent_requests: int = _MAX_CONCURRENT_REQUESTS,
        reaper_interval_sec: float = _REAPER_INTERVAL_SEC,
        allow_insecure_node_urls: bool = False,
    ) -> None:
        host_norm = str(host or "127.0.0.1").strip()
        raw_token = str(admin_token or "").strip()
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_token):
            raise ValueError("admin_token must not contain control characters.")
        self._admin_token = raw_token if raw_token else secrets.token_urlsafe(32)
        self.address_family = socket.AF_INET6 if ":" in host_norm else socket.AF_INET

        self.store = store
        self.rescue_dir = Path(rescue_dir).resolve() if rescue_dir is not None else None
        self.handoff_handler = handoff_handler
        self.submit_handler = submit_handler
        self.allow_insecure_node_urls = bool(allow_insecure_node_urls)
        self._reaper_interval_sec = max(0.0, float(reaper_interval_sec))

        self.auth = ArmadaAuthManager(store)
        self.scheduler = ArmadaScheduler(store)
        self.findings = FindingsLedger(store)
        self.waves = WaveMergeWatcher(store)
        self.packets = PacketAssembler()
        self.provider_pool = ProviderPoolManager(store)
        self.watchdog = WatchdogEngine(store)
        self.bus = ArmadaBus(store)

        self._thread_lock = threading.Lock()
        self._request_sem = threading.BoundedSemaphore(max(1, int(max_concurrent_requests)))
        self._large_release_sem = threading.BoundedSemaphore(2)
        self._stop_event = threading.Event()
        self._server_thread: threading.Thread | None = None
        self._reaper_thread: threading.Thread | None = None
        self._shutting_down = False
        super().__init__((host_norm, int(port)), _ArmadaRequestHandler)

    def _node_has_active_harness_claim(self, node_id: str, harness: str) -> bool:
        if not node_id or not harness:
            return False
        now_dt = datetime.now(timezone.utc)
        with self.store.transaction(immediate=False) as conn:
            rows = conn.execute(
                "SELECT lease_expires_at FROM claims "
                "WHERE node_id = ? AND harness = ? AND status = 'active'",
                (node_id, harness),
            ).fetchall()
        for row in rows:
            exp_dt = parse_utc_iso(str(row["lease_expires_at"]))
            if exp_dt is not None and exp_dt > now_dt:
                return True
        return False

    def server_bind(self) -> None:
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)

    @property
    def admin_token(self) -> str:
        return self._admin_token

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

    def _reaper_loop(self) -> None:
        while not self._stop_event.wait(self._reaper_interval_sec):
            try:
                self.scheduler.reap_expired_claims()
            except Exception:
                pass
            try:
                self.store.reap_stale_pending_handoffs(ttl_sec=_PENDING_HANDOFF_TTL_SEC)
            except Exception:
                pass

    def start(self) -> None:
        """Start serving requests and periodic claim reaping on background daemon threads."""
        with self._thread_lock:
            if self._server_thread is not None and self._server_thread.is_alive():
                return
            self._shutting_down = False
            self._stop_event.clear()
            thread = threading.Thread(
                target=self.serve_forever,
                name="armada-coordinator-http",
                daemon=True,
            )
            self._server_thread = thread
            thread.start()
            if self._reaper_interval_sec > 0.0:
                reaper = threading.Thread(
                    target=self._reaper_loop,
                    name="armada-coordinator-reaper",
                    daemon=True,
                )
                self._reaper_thread = reaper
                reaper.start()

    def shutdown(self) -> None:
        """Stop the HTTP server and reaper cleanly and release its bound socket."""
        with self._thread_lock:
            if self._shutting_down:
                return
            self._shutting_down = True
            self._stop_event.set()
            thread = self._server_thread
            reaper = self._reaper_thread
            self._server_thread = None
            self._reaper_thread = None
        if thread is not None and thread.is_alive():
            super().shutdown()
            thread.join(timeout=5.0)
        if reaper is not None and reaper.is_alive():
            reaper.join(timeout=2.0)
        self.server_close()

    def handle_heartbeat(self, node_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """Refresh node liveness, capacity metrics, and warm roots without leaking `token_hash`."""
        if "protocol_version" in body:
            validate_protocol_version(body.get("protocol_version"))
        existing = self.store.get_node(node_id)
        if existing is None:
            raise NotFoundError(f"Unknown node {node_id!r}.")
        ex_state = str(existing["state"])
        if ex_state == "revoked":
            raise ArmadaError(409, ERR_NODE_REVOKED, f"Node {node_id!r} is revoked.")

        raw_state = body.get("state")
        if ex_state == "draining":
            next_state = "draining"
        elif isinstance(raw_state, str) and raw_state.strip().lower() in ("online", "offline"):
            next_state = raw_state.strip().lower()
        else:
            next_state = "online"

        raw_caps = body.get("capabilities")
        if raw_caps is None:
            caps = list(existing.get("capabilities") or [])
        elif isinstance(raw_caps, (list, tuple)):
            # Never allow heartbeats to grant capabilities beyond those bound at enrollment/admin update.
            existing_caps = {
                str(c).strip().lower().replace("-", "_")
                for c in (existing.get("capabilities") or [])
            }
            reported_caps = normalize_capabilities(raw_caps)
            caps = [c for c in reported_caps if c in existing_caps]
        else:
            raise ValueError("'capabilities' must be a list.")

        raw_url = body.get("url")
        if raw_url is not None and str(raw_url).strip():
            clean_url = validate_http_url(
                str(raw_url).strip(),
                allow_insecure_http=self.allow_insecure_node_urls,
                label="node url",
            )
        else:
            clean_url = str(existing.get("url") or "")

        warm_roots_clean: list[str] | None = None
        if "warm_roots" in body and body.get("warm_roots") is not None:
            raw_warm = body.get("warm_roots")
            if not isinstance(raw_warm, list):
                raise ValueError("'warm_roots' must be a list.")
            if len(raw_warm) > _MAX_WARM_ROOTS:
                raise ValueError(f"'warm_roots' exceeds maximum length of {_MAX_WARM_ROOTS}.")
            seen_roots: set[str] = set()
            deduped_roots: list[str] = []
            for raw_root in raw_warm:
                if not isinstance(raw_root, str):
                    raise ValueError("'warm_roots' entries must be strings.")
                rid = raw_root.strip()
                if not rid:
                    continue
                if len(rid) > 200 or any(ord(ch) < 32 or ord(ch) == 127 for ch in rid):
                    raise ValueError(f"Invalid warm_roots entry {raw_root!r}.")
                if rid not in seen_roots:
                    seen_roots.add(rid)
                    deduped_roots.append(rid)
            warm_roots_clean = deduped_roots

        tc_sha = str(body.get("toolchain_sha256") or "").strip() or str(existing.get("toolchain_sha256") or "")
        updated = self.store.upsert_node(
            node_id,
            role=str(existing["role"]),
            token_hash="",
            scopes=list(existing.get("scopes") or []),
            url=clean_url,
            capabilities=caps,
            ram_total_gb=_parse_finite_float(
                body.get("ram_total_gb"),
                default=float(existing.get("ram_total_gb", 0.0)),
                field="ram_total_gb",
                lo=0.0,
                hi=1e9,
            ),
            ram_free_gb=_parse_finite_float(
                body.get("ram_free_gb"),
                default=float(existing.get("ram_free_gb", 0.0)),
                field="ram_free_gb",
                lo=0.0,
                hi=1e9,
            ),
            cpu_cores=_parse_int(
                body.get("cpu_cores"), default=int(existing.get("cpu_cores", 0)), field="cpu_cores", lo=0
            ),
            slots_total=_parse_int(
                body.get("slots_total"), default=int(existing.get("slots_total", 0)), field="slots_total", lo=0
            ),
            slots_active=_parse_int(
                body.get("slots_active"), default=int(existing.get("slots_active", 0)), field="slots_active", lo=0
            ),
            latency_ms=_parse_finite_float(
                body.get("latency_ms"),
                default=float(existing.get("latency_ms", 0.0)),
                field="latency_ms",
                lo=0.0,
                hi=1e9,
            ),
            toolchain_sha256=tc_sha,
            state=next_state,
        )

        if warm_roots_clean is not None:
            self.store.sync_node_warm_roots(
                node_id,
                warm_roots_clean,
                toolchain_sha256=tc_sha,
            )

        with self.store.transaction(immediate=False) as conn:
            row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM bus_events").fetchone()
            sync_seq = int(row["max_seq"]) if row is not None else 0

        return {
            "ok": True,
            "node": _sanitize_node_dict(updated),
            "sync_seq": sync_seq,
            "protocol_version": ARMADA_PROTOCOL_VERSION,
        }

    def handle_topology(self, *, include_revoked: bool = False) -> dict[str, Any]:
        """Return the canonical scrubbed topology snapshot."""
        return self.store.snapshot_summary(include_revoked=include_revoked)
