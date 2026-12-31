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
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from ..config import REDACTED_SENTINEL, reject_json_constant, sanitize_error_for_client
from .armada_bus import ArmadaBus
from .auth import ArmadaAuthManager
from .contracts import (
    ADMIN_TOKEN_HEADER,
    NODE_TOKEN_HEADER,
    SERVER_DESK_LEASE_CAP,
    ArmadaError,
    CrossHarnessForbiddenError,
    NotFoundError,
    ScheduleRequest,
    ScopeDeniedError,
    UnauthorizedError,
    parse_utc_iso,
    utc_now_iso,
    validate_node_id,
    validate_sha256,
)
from .findings import FindingsLedger
from .packets import PacketAssembler
from .provider_pool import ProviderPoolManager
from .scheduler import ArmadaScheduler
from .store import ArmadaStore
from .watchdog_engine import WatchdogEngine
from .waves import WaveMergeWatcher

_DEFAULT_MAX_BODY_BYTES: int = 16 * 1024 * 1024  # 16 MiB
_RELEASE_MAX_BODY_BYTES: int = 48 * 1024 * 1024  # 48 MiB for optional 32 MiB rescue bundles
_LARGE_RELEASE_THRESHOLD_BYTES: int = 1024 * 1024  # 1 MiB semaphore gate
_NON_ADMIN_BUS_KINDS: frozenset[str] = frozenset({"advisory", "skip", "pattern"})
_RESERVED_BUS_EVENT_PREFIXES: tuple[str, ...] = (
    "wave:",
    "finding:",
    "quota:",
    "rescue:",
    "node:",
    "handoff:",
)
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z")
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


def _parse_int(raw: Any, *, default: int | None = None, field: str) -> int:
    if raw is None:
        if default is not None:
            return default
        raise ValueError(f"{field!r} is required and must be an integer.")
    if isinstance(raw, bool):
        raise ValueError(f"{field!r} must be an integer, not bool.")
    try:
        return int(raw)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{field!r} must be an integer.") from exc


def _parse_query_int(qs: dict[str, list[str]], key: str, *, default: int) -> int:
    vals = qs.get(key)
    if not vals or not vals[0].strip():
        return default
    try:
        return int(vals[0].strip())
    except ValueError as exc:
        raise ValueError(f"Query parameter {key!r} must be an integer.") from exc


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

    def _request_secrets(self) -> tuple[str, ...]:
        items = [self.server.admin_token]
        node_tok = (self.headers.get(NODE_TOKEN_HEADER) or "").strip()
        if node_tok:
            items.append(node_tok)
        adm_tok = (self.headers.get(ADMIN_TOKEN_HEADER) or "").strip()
        if adm_tok:
            items.append(adm_tok)
        return tuple(items)

    def _send_error(self, exc: Exception, *, close_connection: bool = False) -> None:
        secs = self._request_secrets()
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
        }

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
            try:
                raw = self.rfile.read(length)
            except (TimeoutError, socket.timeout) as exc:
                raise ArmadaError(408, "request_timeout", "Timed out reading request body.") from exc
            if len(raw) != length:
                raise ArmadaError(400, "truncated_body", "Truncated HTTP request body.")
        try:
            data = json.loads(raw.decode("utf-8"), parse_constant=reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            msg = _scrub_secret_text(exc, self._request_secrets())
            raise ArmadaError(400, "invalid_json", f"Invalid JSON body: {msg}") from exc
        if not isinstance(data, dict):
            raise ArmadaError(400, "invalid_json", "JSON request body must be an object.")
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
            if path == "/v1/armada/topology":
                self._authorize(("admin", "solver_host", "hybrid"))
                include_revoked = _parse_query_str(qs, "include_revoked").strip().lower() in ("1", "true", "yes")
                self._send_json(HTTPStatus.OK, self.server.handle_topology(include_revoked=include_revoked))
                return
            if path == "/v1/armada/findings":
                self._authorize(("admin", "solver_host", "hybrid"))
                root_id = _parse_query_str(qs, "root_id")
                state = _parse_query_str(qs, "state")
                limit = _parse_query_int(qs, "limit", default=200)
                rows = self.server.findings.list_findings(root_id=root_id, state=state, limit=limit)
                self._send_json(HTTPStatus.OK, {"ok": True, "findings": rows})
                return
            if path == "/v1/armada/waves":
                self._authorize(("admin", "solver_host", "hybrid"))
                root_id = _parse_query_str(qs, "root_id")
                stage = _parse_query_str(qs, "stage")
                rows = self.server.waves.list_waves(root_id=root_id, stage=stage)
                self._send_json(HTTPStatus.OK, {"ok": True, "waves": rows})
                return
            if path == "/v1/armada/sync":
                self._authorize(("solver_host", "compute_node", "hybrid", "admin"))
                since_seq = _parse_query_int(qs, "since_seq", default=0)
                limit = _parse_query_int(qs, "limit", default=200)
                res = self.server.bus.sync_since(since_seq=since_seq, limit=limit)
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return
            raise NotFoundError(f"Unknown route: GET {path}")
        except Exception as exc:
            self._send_error(exc, close_connection=isinstance(exc, (UnauthorizedError, ScopeDeniedError)))

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        close_on_err = False
        try:
            if path == "/v1/armada/enroll":
                body = self._read_json_body()
                caps = body.get("capabilities", ())
                if not isinstance(caps, (list, tuple)):
                    raise ValueError("'capabilities' must be a list.")
                res = self.server.auth.enroll_node(
                    body.get("code", ""),
                    body.get("node_id", ""),
                    url=str(body.get("url") or ""),
                    capabilities=caps,
                    ram_total_gb=_parse_finite_float(
                        body.get("ram_total_gb"), default=0.0, field="ram_total_gb", lo=0.0, hi=1e9
                    ),
                    cpu_cores=_parse_int(body.get("cpu_cores"), default=0, field="cpu_cores"),
                    toolchain_sha256=str(body.get("toolchain_sha256") or ""),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return

            if path == "/v1/armada/join-codes":
                caller = self._authorize(("admin",))
                body = self._read_json_body()
                scopes = body.get("scopes", ())
                if not isinstance(scopes, (list, tuple)):
                    raise ValueError("'scopes' must be a list.")
                res = self.server.auth.create_join_code(
                    body.get("node_id", ""),
                    str(body.get("role") or ""),
                    scopes,
                    ttl_sec=_parse_int(body.get("ttl_sec"), default=900, field="ttl_sec"),
                    created_by=str(body.get("created_by") or caller["node_id"]),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return

            node_match = _NODE_ACTION_RE.fullmatch(path)
            if node_match is not None:
                self._authorize(("admin",))
                body = self._read_json_body()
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
                body = self._read_json_body()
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
                    limit=_parse_int(body.get("limit"), default=10, field="limit"),
                )
                resp = self.server.scheduler.schedule_targets(req, candidates, quota_groups=quota_groups)
                prefix_sha = resp.packet_prefix_sha256
                if "static_rules_text" in body or "patterns_text" in body:
                    pkt = self.server.packets.assemble_packet(
                        problem_id="",
                        worker_id=req.worker_id,
                        harness=req.harness,
                        static_rules_text=str(body.get("static_rules_text") or ""),
                        patterns_text=str(body.get("patterns_text") or ""),
                        dynamic_context=str(body.get("dynamic_context") or ""),
                    )
                    prefix_sha = pkt.prefix_sha256
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "targets": resp.targets,
                        "shifted_tiers": resp.shifted_tiers,
                        "packet_prefix_sha256": prefix_sha,
                    },
                )
                return

            if path == "/v1/armada/claims/acquire":
                caller = self._authorize(("solver_host", "hybrid"))
                body = self._read_json_body()
                nid = self._resolve_caller_node_id(caller, body.get("node_id"))
                start_id = _parse_int(body.get("start_id"), field="start_id")
                res = self.server.scheduler.acquire_claim(
                    str(body.get("problem_id") or ""),
                    node_id=nid,
                    worker_id=str(body.get("worker_id") or ""),
                    harness=str(body.get("harness") or ""),
                    account_group=str(body.get("account_group") or ""),
                    pool_name=str(body.get("pool_name") or ""),
                    start_id=start_id,
                    root_id=str(body.get("root_id") or ""),
                    depth=_parse_int(body.get("depth"), default=0, field="depth"),
                    lease_sec=_parse_int(body.get("lease_sec"), default=120, field="lease_sec"),
                    request_desk_lease=_parse_bool(
                        body.get("request_desk_lease"), default=True, field="request_desk_lease"
                    ),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return

            if path == "/v1/armada/claims/heartbeat":
                caller = self._authorize(("solver_host", "hybrid"))
                body = self._read_json_body()
                is_admin = caller["auth_type"] == "admin" or "admin" in caller["scopes"]
                caller_nid = "" if is_admin else str(caller["node_id"])
                res = self.server.scheduler.heartbeat_claim(
                    str(body.get("problem_id") or ""),
                    str(body.get("worker_id") or ""),
                    _parse_int(body.get("start_id"), field="start_id"),
                    lease_sec=_parse_int(body.get("lease_sec"), default=120, field="lease_sec"),
                    caller_node_id=caller_nid,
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
                        _parse_int(body.get("start_id"), field="start_id"),
                        outcome=str(body.get("outcome") or "released"),
                        rescue_bundle=rescue_bundle,
                        rescue_dir=self.server.rescue_dir,
                        caller_node_id=caller_nid,
                        is_admin=is_admin,
                    )
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/v1/armada/dispatch/compute":
                self._authorize(("solver_host", "hybrid"))
                body = self._read_json_body()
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
                nid = self._resolve_caller_node_id(caller, body.get("node_id"))
                pid = str(body.get("problem_id") or "").strip()
                if not pid:
                    raise ValueError("'problem_id' must be non-empty.")
                digest = validate_sha256(body.get("sha256", ""))
                pl = body.get("payload")
                if pl is not None and not isinstance(pl, dict):
                    raise ValueError("'payload' must be a dict or null.")
                ev_id = str(body.get("event_id") or "").strip() or f"handoff:{pid}:{digest}:{secrets.token_hex(6)}"
                handoff_body = {
                    "event_id": ev_id,
                    "problem_id": pid,
                    "sha256": digest,
                    "node_id": nid,
                    "payload": dict(pl) if pl is not None else {},
                }
                ev_harness = str((pl or {}).get("harness") or "").strip().lower() if isinstance(pl, dict) else ""
                ev_payload = {
                    "event": "handoff",
                    "node_id": nid,
                    "sha256": digest,
                    "payload": handoff_body["payload"],
                }
                ev_payload_json = json.dumps(ev_payload, separators=(",", ":"), sort_keys=True, allow_nan=False)
                now_iso = utc_now_iso()
                with self.server.store.transaction(immediate=True) as conn:
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO bus_events "
                        "(event_id, kind, harness, problem_id, payload_json, created_at) "
                        "VALUES (?, 'advisory', ?, ?, ?, ?)",
                        (ev_id, ev_harness, pid, ev_payload_json, now_iso),
                    )
                    is_new = cur.rowcount == 1
                    row = conn.execute(
                        "SELECT seq, event_id, kind, harness, problem_id, payload_json, created_at "
                        "FROM bus_events WHERE event_id = ?",
                        (ev_id,),
                    ).fetchone()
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
                handler_res: Any = None
                if is_new and self.server.handoff_handler is not None:
                    try:
                        handler_res = self.server.handoff_handler(handoff_body)
                    except Exception:
                        with self.server.store.transaction(immediate=True) as conn:
                            conn.execute("DELETE FROM bus_events WHERE event_id = ?", (ev_id,))
                        raise
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "problem_id": pid,
                        "sha256": digest,
                        "node_id": nid,
                        "event": ev,
                        "deduplicated": not is_new,
                        "result": handler_res,
                    },
                )
                return

            if path == "/v1/armada/acceptance/record":
                caller = self._authorize(("compute_node", "coordinator", "hybrid", "admin"))
                body = self._read_json_body()
                verifier_nid = self._resolve_caller_node_id(
                    caller,
                    body.get("verifier_node_id"),
                    field="verifier_node_id",
                )
                diagnostics = body.get("diagnostics", ())
                if not isinstance(diagnostics, (list, tuple)):
                    raise ValueError("'diagnostics' must be a list.")
                can_update_receipt = caller["auth_type"] == "admin" or bool(
                    {"coordinator", "admin"} & set(caller.get("scopes") or ())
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
                    verdict=str(body.get("verdict") or ""),
                    axioms_clean=_parse_bool(body.get("axioms_clean"), default=False, field="axioms_clean"),
                    verifier_node_id=verifier_nid,
                    check_mode=str(body.get("check_mode") or "full"),
                    elapsed_sec=_parse_finite_float(
                        body.get("elapsed_sec"), default=0.0, field="elapsed_sec", lo=0.0, hi=1e9
                    ),
                    diagnostics=diagnostics,
                    submitted_at=submitted_at,
                    submit_receipt=receipt,
                    allow_receipt_update=can_update_receipt,
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "record": rec})
                return

            if path == "/v1/armada/submit-atomic":
                self._authorize(("coordinator", "admin"))
                body = self._read_json_body()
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
                body = self._read_json_body()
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
                self._authorize(("solver_host", "hybrid", "admin"))
                body = self._read_json_body()
                finding_id = unquote(inv_match.group(1))
                res = self.server.findings.invalidate_finding(
                    finding_id,
                    reason=str(body.get("reason") or ""),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return

            if path == "/v1/armada/waves/sync":
                self._authorize(("coordinator", "admin"))
                body = self._read_json_body()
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
                body = self._read_json_body()
                raw_rep = body.get("reported_by_node_id")
                if caller["auth_type"] == "node":
                    rep_nid = self._resolve_caller_node_id(caller, raw_rep, field="reported_by_node_id")
                else:
                    rep_nid = str(raw_rep or "").strip()
                cooldown_sec = _parse_finite_float(
                    body.get("cooldown_sec"),
                    default=None,
                    field="cooldown_sec",
                    lo=1.0,
                    hi=7.0 * 86400.0,
                )
                rec = self.server.provider_pool.report_quota_cooldown(
                    str(body.get("account_group") or ""),
                    str(body.get("harness") or ""),
                    cooldown_sec,
                    reason=str(body.get("reason") or ""),
                    reported_by_node_id=rep_nid,
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "quota_group": rec})
                return

            if path == "/v1/armada/quota/clear":
                self._authorize(("solver_host", "hybrid", "admin"))
                body = self._read_json_body()
                rec = self.server.provider_pool.clear_quota_cooldown(str(body.get("account_group") or ""))
                self._send_json(HTTPStatus.OK, {"ok": True, "quota_group": rec})
                return

            if path == "/v1/armada/watchdog/decision":
                caller = self._authorize(("solver_host", "hybrid", "admin"))
                body = self._read_json_body()
                caller_harness = str(body.get("caller_harness") or "").strip().lower()
                is_admin = caller["auth_type"] == "admin" or "admin" in caller["scopes"]
                if not is_admin:
                    caller_scopes = {str(s).strip().lower() for s in caller.get("scopes", ())}
                    has_scope = bool(caller_harness) and f"harness:{caller_harness}" in caller_scopes
                    has_claim = self.server._node_has_active_harness_claim(
                        str(caller["node_id"]), caller_harness
                    )
                    if not has_scope and not has_claim:
                        raise CrossHarnessForbiddenError(
                            f"Node {caller['node_id']!r} is not authorized to act as harness {caller_harness!r}."
                        )
                rec = self.server.watchdog.record_decision(
                    caller_harness,
                    target_node_id=str(body.get("target_node_id") or ""),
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
            close_on_err = isinstance(exc, (UnauthorizedError, ScopeDeniedError)) or (
                isinstance(exc, ArmadaError) and exc.status_code in (408, 411, 413, 503)
            )
            self._send_error(exc, close_connection=close_on_err)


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

        self.auth = ArmadaAuthManager(store)
        self.scheduler = ArmadaScheduler(store)
        self.findings = FindingsLedger(store)
        self.waves = WaveMergeWatcher(store)
        self.packets = PacketAssembler()
        self.provider_pool = ProviderPoolManager(store)
        self.watchdog = WatchdogEngine(store)
        self.bus = ArmadaBus(store)

        self._thread_lock = threading.Lock()
        self._large_release_sem = threading.BoundedSemaphore(4)
        self._server_thread: threading.Thread | None = None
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

    def start(self) -> None:
        """Start serving requests on a background daemon thread."""
        with self._thread_lock:
            if self._server_thread is not None and self._server_thread.is_alive():
                return
            self._shutting_down = False
            thread = threading.Thread(
                target=self.serve_forever,
                name="armada-coordinator-http",
                daemon=True,
            )
            self._server_thread = thread
            thread.start()

    def shutdown(self) -> None:
        """Stop the HTTP server cleanly and release its bound socket."""
        with self._thread_lock:
            if self._shutting_down:
                return
            self._shutting_down = True
            thread = self._server_thread
            self._server_thread = None
        if thread is not None and thread.is_alive():
            super().shutdown()
            thread.join(timeout=5.0)
        self.server_close()

    def handle_heartbeat(self, node_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """Refresh node liveness and capacity metrics without leaking `token_hash`."""
        existing = self.store.get_node(node_id)
        if existing is None:
            raise NotFoundError(f"Unknown node {node_id!r}.")
        ex_state = str(existing["state"])
        if ex_state == "revoked":
            raise ArmadaError(409, "node_revoked", f"Node {node_id!r} is revoked.")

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
            caps = [str(c) for c in raw_caps]
        else:
            raise ValueError("'capabilities' must be a list.")

        tc_sha = str(body.get("toolchain_sha256") or "").strip() or str(existing.get("toolchain_sha256") or "")
        updated = self.store.upsert_node(
            node_id,
            role=str(existing["role"]),
            token_hash="",
            scopes=list(existing.get("scopes") or []),
            url=str(body.get("url") or existing.get("url") or ""),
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
            cpu_cores=_parse_int(body.get("cpu_cores"), default=int(existing.get("cpu_cores", 0)), field="cpu_cores"),
            slots_total=_parse_int(body.get("slots_total"), default=int(existing.get("slots_total", 0)), field="slots_total"),
            slots_active=_parse_int(body.get("slots_active"), default=int(existing.get("slots_active", 0)), field="slots_active"),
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

        warm_roots = body.get("warm_roots")
        if isinstance(warm_roots, list):
            for raw_root in warm_roots:
                rid = str(raw_root or "").strip()
                if rid:
                    self.store.record_olean_cache(
                        node_id,
                        f"root:{rid}",
                        toolchain_sha256=tc_sha,
                        root_id=rid,
                    )

        with self.store.transaction(immediate=False) as conn:
            row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM bus_events").fetchone()
            sync_seq = int(row["max_seq"]) if row is not None else 0

        return {
            "ok": True,
            "node": _sanitize_node_dict(updated),
            "sync_seq": sync_seq,
        }

    def handle_topology(self, *, include_revoked: bool = False) -> dict[str, Any]:
        """Return a scrubbed snapshot of cluster nodes, claims, desk leases, quotas, and waves."""
        nodes = [_sanitize_node_dict(n) for n in self.store.list_nodes(include_revoked=include_revoked)]
        quota_groups = self.provider_pool.list_quota_groups(expire_elapsed=True)
        waves = self.waves.list_waves()
        with self.store.transaction(immediate=False) as conn:
            claim_rows = conn.execute(
                "SELECT problem_id, node_id, worker_id, harness, account_group, pool_name, "
                "start_id, status, root_id, depth, lease_expires_at, acquired_at, heartbeat_at "
                "FROM claims WHERE status = 'active' ORDER BY problem_id"
            ).fetchall()
            dl_row = conn.execute("SELECT COUNT(*) AS cnt FROM desk_leases WHERE state = 'active'").fetchone()
            seq_row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM bus_events").fetchone()
        claims = [dict(r) for r in claim_rows]
        return {
            "ok": True,
            "nodes": nodes,
            "claims": claims,
            "desk_leases_active": int(dl_row["cnt"]) if dl_row is not None else 0,
            "desk_lease_cap": SERVER_DESK_LEASE_CAP,
            "quota_groups": quota_groups,
            "waves": waves,
            "latest_seq": int(seq_row["max_seq"]) if seq_row is not None else 0,
        }
