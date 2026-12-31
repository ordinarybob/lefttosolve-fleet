"""Node-side Armada coordinator RPC client with fail-closed failover and atomic spool.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import math
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..config import (
    REDACTED_SENTINEL,
    atomic_write_text,
    is_blocked_metadata_or_link_local_host,
    is_link_or_junction,
    reject_json_constant,
    sanitize_error_for_client,
    validate_problem_id,
)
from .contracts import (
    ERR_CLAIM_CONFLICT,
    ERR_CROSS_HARNESS_FORBIDDEN,
    ERR_LEASE_CAP_REACHED,
    ERR_STALE_START_ID,
    ERR_UNVERIFIED_ARTIFACT,
    NODE_TOKEN_HEADER,
    VALID_BUS_KINDS,
    ArmadaError,
    ClaimConflictError,
    CoordinatorUnavailableError,
    CrossHarnessForbiddenError,
    LeaseCapReachedError,
    NodeDrainingError,
    NotFoundError,
    ScopeDeniedError,
    StaleStartIdError,
    UnauthorizedError,
    UnverifiedArtifactError,
    utc_now_iso,
    validate_account_group,
    validate_node_id,
    validate_sha256,
)

TransportFn = Callable[[str, str, dict[str, Any] | None, dict[str, str]], tuple[int, dict[str, Any]]]

_MAX_ERROR_BODY_BYTES: int = 262144
_MAX_RESPONSE_BODY_BYTES: int = 16 * 1024 * 1024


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


def _validate_coordinator_url(url: str, *, allow_insecure_http: bool = False) -> str:
    if not isinstance(url, str):
        raise ValueError("coordinator_url must be a string.")
    raw = url.strip()
    if not raw:
        raise ValueError("coordinator_url must be non-empty.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError(
            f"Coordinator URL contains invalid control characters: {sanitize_error_for_client(raw)!r}"
        )
    parsed = urllib.parse.urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported coordinator URL scheme {scheme!r}: expected http or https.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError(f"Coordinator URL is missing hostname: {sanitize_error_for_client(raw)!r}")
    if is_blocked_metadata_or_link_local_host(host):
        raise ValueError(f"Refusing link-local or cloud metadata coordinator host: {host!r}")
    if scheme == "http" and not _is_loopback_host(host) and not allow_insecure_http:
        raise ValueError(
            f"Refusing plaintext HTTP coordinator URL for non-loopback host {host!r}. "
            "Use https://, an SSH tunnel to http://127.0.0.1:<port>, or explicitly set "
            "allow_insecure_http=True on a trusted private network."
        )
    return raw.rstrip("/")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable HTTP redirects so X-LTS-Node-Token is never forwarded or downgraded."""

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
            "Redirects are disabled for Armada coordinator requests",
            headers,
            fp,
        )


def _decode_json_dict(raw_bytes: bytes) -> dict[str, Any]:
    if not raw_bytes:
        return {}
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    parsed = json.loads(text, parse_constant=reject_json_constant)
    if isinstance(parsed, dict):
        return parsed
    return {"data": parsed}


def _validate_positive_or_zero_float(val: float, name: str, *, allow_zero: bool) -> float:
    if isinstance(val, bool):
        raise ValueError(f"{name} must be a finite number, not bool.")
    try:
        fv = float(val)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{name} must be a finite number.") from exc
    if not math.isfinite(fv):
        raise ValueError(f"{name} must be finite, got {val!r}.")
    if allow_zero and fv < 0.0:
        raise ValueError(f"{name} must be >= 0, got {val!r}.")
    if not allow_zero and fv <= 0.0:
        raise ValueError(f"{name} must be > 0, got {val!r}.")
    return fv


class ArmadaClient:
    """HTTP RPC client for the Armada Coordinator with fail-closed disconnect semantics."""

    def __init__(
        self,
        coordinator_url: str,
        *,
        node_id: str,
        token: str = "",
        spool_dir: Path | str | None = None,
        grace_disconnect_sec: float = 60.0,
        timeout_sec: float = 15.0,
        allow_insecure_http: bool = False,
        time_fn: Callable[[], float] = time.monotonic,
        transport: TransportFn | None = None,
    ) -> None:
        self.coordinator_url = _validate_coordinator_url(
            coordinator_url,
            allow_insecure_http=bool(allow_insecure_http),
        )
        self.node_id = validate_node_id(node_id)
        self._token = str(token or "")
        self.spool_dir = Path(spool_dir) if spool_dir is not None else None
        self.grace_disconnect_sec = _validate_positive_or_zero_float(
            grace_disconnect_sec, "grace_disconnect_sec", allow_zero=True
        )
        self.timeout_sec = _validate_positive_or_zero_float(
            timeout_sec, "timeout_sec", allow_zero=False
        )
        self.allow_insecure_http = bool(allow_insecure_http)
        self._time_fn = time_fn
        self._transport = transport
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

        self._lock = threading.RLock()
        self._failover_state = "CONNECTED"
        self._first_failure_at: float | None = None
        self._spool_seq = 0

    def __repr__(self) -> str:
        return (
            f"ArmadaClient(coordinator_url={sanitize_error_for_client(self.coordinator_url)!r}, "
            f"node_id={self.node_id!r}, has_token={bool(self._token)}, "
            f"failover_state={self._failover_state!r})"
        )

    def _scrub_error(self, msg: Any) -> str:
        text = "" if msg is None else str(msg)
        if self._token:
            text = text.replace(self._token, REDACTED_SENTINEL)
            quoted = urllib.parse.quote(self._token, safe="")
            if quoted and quoted != self._token:
                text = text.replace(quoted, REDACTED_SENTINEL)
        return sanitize_error_for_client(text, max_len=400)

    def _scrub_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self._scrub_error(obj)
        if isinstance(obj, dict):
            return {str(k): self._scrub_obj(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._scrub_obj(v) for v in obj]
        if isinstance(obj, tuple):
            return [self._scrub_obj(v) for v in obj]
        return obj

    def _refresh_state_locked(self, now: float | None = None) -> str:
        if self._failover_state == "DEGRADED_GRACE" and self._first_failure_at is not None:
            cur = float(self._time_fn()) if now is None else now
            if max(0.0, cur - self._first_failure_at) >= self.grace_disconnect_sec:
                self._failover_state = "OFFLINE_DRAINING"
        return self._failover_state

    @property
    def failover_state(self) -> str:
        with self._lock:
            return self._refresh_state_locked()

    def record_failure(self) -> str:
        """Record a coordinator connectivity failure and advance the failover state machine."""
        with self._lock:
            now = float(self._time_fn())
            if self._first_failure_at is None:
                self._first_failure_at = now
            elapsed = max(0.0, now - self._first_failure_at)
            if elapsed >= self.grace_disconnect_sec:
                self._failover_state = "OFFLINE_DRAINING"
            else:
                self._failover_state = "DEGRADED_GRACE"
            return self._failover_state

    def record_success(self) -> str:
        """Record healthy coordinator connectivity and return to `CONNECTED`."""
        with self._lock:
            self._first_failure_at = None
            self._failover_state = "CONNECTED"
            return self._failover_state

    def _build_headers(self, *, has_body: bool, include_auth: bool = True) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "X-LTS-Node-Id": self.node_id,
        }
        if has_body:
            headers["Content-Type"] = "application/json"
        if include_auth and self._token:
            headers[NODE_TOKEN_HEADER] = self._token
        return headers

    def _http_transport(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None,
        headers: dict[str, str],
    ) -> tuple[int, dict[str, Any]]:
        if not path.startswith("/") or "://" in path or "\\" in path:
            raise ValueError(f"Invalid Armada RPC path {self._scrub_error(path)!r}.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
            raise ValueError("Armada RPC path contains invalid control characters.")
        url = f"{self.coordinator_url}{path}"
        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        try:
            with self._opener.open(req, timeout=self.timeout_sec) as resp:
                status = int(resp.getcode() or 200)
                raw = resp.read(_MAX_RESPONSE_BODY_BYTES + 1)
                if len(raw) > _MAX_RESPONSE_BODY_BYTES:
                    raise CoordinatorUnavailableError(
                        self._scrub_error(f"Coordinator response exceeded {_MAX_RESPONSE_BODY_BYTES} bytes.")
                    )
                try:
                    return status, _decode_json_dict(raw)
                except ValueError as exc:
                    raise CoordinatorUnavailableError(
                        self._scrub_error(f"Coordinator returned invalid JSON: {exc}")
                    ) from exc
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            try:
                raw_err = exc.read(_MAX_ERROR_BODY_BYTES) if exc.fp is not None else b""
            except OSError:
                raw_err = b""
            if 300 <= status < 400:
                return status, {
                    "ok": False,
                    "error": "redirect_blocked",
                    "message": "Redirects are disabled for Armada coordinator requests.",
                }
            try:
                body = _decode_json_dict(raw_err)
            except ValueError:
                body = {
                    "ok": False,
                    "error": f"http_{status}",
                    "message": self._scrub_error(exc.reason or raw_err.decode("utf-8", errors="replace")),
                }
            return status, body
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            raise CoordinatorUnavailableError(
                self._scrub_error(f"Coordinator transport error: {exc}")
            ) from exc

    def _map_http_error(self, status: int, body: dict[str, Any]) -> ArmadaError:
        err_code = str(body.get("error") or f"http_{status}")
        raw_msg = body.get("message") or body.get("error") or f"Coordinator returned HTTP {status}"
        msg = self._scrub_error(raw_msg)
        raw_detail = body.get("detail")
        detail = self._scrub_obj(raw_detail) if isinstance(raw_detail, dict) else {}

        if status == 401:
            return UnauthorizedError(msg, detail=detail)
        if status == 403:
            if err_code == ERR_CROSS_HARNESS_FORBIDDEN:
                return CrossHarnessForbiddenError(msg, detail=detail)
            return ScopeDeniedError(msg, detail=detail)
        if status == 404:
            return NotFoundError(msg, detail=detail)
        if status == 409:
            if err_code == ERR_STALE_START_ID:
                return StaleStartIdError(msg, detail=detail)
            if err_code == ERR_CLAIM_CONFLICT:
                return ClaimConflictError(msg, detail=detail)
            if err_code == ERR_UNVERIFIED_ARTIFACT:
                return UnverifiedArtifactError(msg, detail=detail)
            if err_code == ERR_LEASE_CAP_REACHED:
                return LeaseCapReachedError(msg, detail=detail)
            return ArmadaError(409, err_code, msg, detail=detail)
        if status == 423:
            return NodeDrainingError(msg, detail=detail)
        if status in (502, 503, 504):
            return CoordinatorUnavailableError(msg, detail=detail)
        return ArmadaError(status, err_code, msg, detail=detail)

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        transition_on_success: bool = True,
        include_auth: bool = True,
    ) -> dict[str, Any]:
        headers = self._build_headers(has_body=payload is not None, include_auth=include_auth)
        if payload is not None:
            # Fail fast on NaN/Infinity even when using a custom in-memory transport.
            json.dumps(payload, separators=(",", ":"), allow_nan=False)

        fn = self._transport if self._transport is not None else self._http_transport
        try:
            status, body = fn(method.upper(), path, payload, headers)
        except CoordinatorUnavailableError as exc:
            state = self.record_failure()
            detail = self._scrub_obj(exc.detail)
            detail["failover_state"] = state
            raise CoordinatorUnavailableError(self._scrub_error(exc.message), detail=detail) from exc
        except ArmadaError as exc:
            raise ArmadaError(
                exc.status_code,
                exc.error_code,
                self._scrub_error(exc.message),
                detail=self._scrub_obj(exc.detail),
            ) from exc
        except (OSError, TimeoutError, http.client.HTTPException) as exc:
            state = self.record_failure()
            raise CoordinatorUnavailableError(
                self._scrub_error(f"Coordinator transport error: {exc}"),
                detail={"failover_state": state},
            ) from exc

        status_int = int(status)
        body_dict = body if isinstance(body, dict) else {"data": body}
        if 200 <= status_int < 300:
            if transition_on_success:
                with self._lock:
                    if self._failover_state != "RECONNECTING" and self.pending_spool_count() == 0:
                        self._first_failure_at = None
                        self._failover_state = "CONNECTED"
            return body_dict

        err = self._map_http_error(status_int, body_dict)
        if status_int in (502, 503, 504):
            state = self.record_failure()
            err.detail["failover_state"] = state
        raise err

    def _require_spool_dir(self) -> Path:
        if self.spool_dir is None:
            raise ValueError("spool_dir is not configured for ArmadaClient.")
        if is_link_or_junction(self.spool_dir):
            raise OSError(f"Refusing to use symlink/junction spool_dir: {self.spool_dir}")
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        if is_link_or_junction(self.spool_dir):
            raise OSError(f"Refusing to use symlink/junction spool_dir: {self.spool_dir}")
        return self.spool_dir

    def _write_spool_record(self, kind: str, problem_id: str, record: dict[str, Any]) -> Path:
        sdir = self._require_spool_dir()
        with self._lock:
            self._spool_seq += 1
            seq = self._spool_seq
        prefix = f"{time.time_ns():020d}_{seq:06d}_{kind}_"
        suffix = ".json"
        max_pid_bytes = max(16, 140 - len(prefix.encode("utf-8")) - len(suffix.encode("utf-8")))
        pid_bytes = problem_id.encode("utf-8")
        if len(pid_bytes) > max_pid_bytes:
            digest = hashlib.sha256(pid_bytes).hexdigest()[:12]
            keep = max(1, max_pid_bytes - 1 - len(digest))
            safe_pid = pid_bytes[:keep].decode("utf-8", errors="ignore").rstrip("._-") or "p"
            pid_part = f"{safe_pid}_{digest}"
        else:
            pid_part = problem_id
        fname = f"{prefix}{pid_part}{suffix}"
        path = sdir / fname
        if is_link_or_junction(path):
            raise OSError(f"Refusing to write spool entry through symlink/junction: {path}")
        text = json.dumps(record, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n"
        atomic_write_text(path, text)
        return path

    def _list_spool_files(self) -> list[Path]:
        if self.spool_dir is None or not self.spool_dir.exists():
            return []
        if is_link_or_junction(self.spool_dir):
            return []
        files: list[Path] = []
        for entry in self.spool_dir.iterdir():
            if entry.name.startswith(".") or not entry.name.endswith(".json"):
                continue
            if is_link_or_junction(entry):
                continue
            if entry.is_file():
                files.append(entry)
        files.sort(key=lambda p: p.name)
        return files

    def spool_handoff(self, problem_id: str, sha256: str, payload: dict[str, Any]) -> Path:
        """Persist a verified handoff locally in `spool_dir` via atomic write."""
        pid = validate_problem_id(problem_id)
        digest = validate_sha256(sha256)
        if not isinstance(payload, dict):
            raise ValueError("payload must be a dict.")
        rec = {
            "kind": "handoff",
            "event_id": f"spool-handoff-{uuid.uuid4().hex}",
            "problem_id": pid,
            "sha256": digest,
            "node_id": self.node_id,
            "payload": dict(payload),
            "created_at": utc_now_iso(),
        }
        return self._write_spool_record("handoff", pid, rec)

    def spool_release(
        self,
        problem_id: str,
        worker_id: str,
        start_id: int,
        outcome: str = "released",
        rescue_bundle: dict[str, Any] | None = None,
    ) -> Path:
        """Persist a claim release locally in `spool_dir` via atomic write."""
        pid = validate_problem_id(problem_id)
        wid = str(worker_id or "").strip()
        if not wid:
            raise ValueError("worker_id must be non-empty.")
        if isinstance(start_id, bool):
            raise ValueError("start_id must be an integer, not bool.")
        sid = int(start_id)
        if rescue_bundle is not None and not isinstance(rescue_bundle, dict):
            raise ValueError("rescue_bundle must be a dict or None.")
        rec = {
            "kind": "release",
            "event_id": f"spool-release-{uuid.uuid4().hex}",
            "problem_id": pid,
            "node_id": self.node_id,
            "worker_id": wid,
            "start_id": sid,
            "outcome": str(outcome or "released"),
            "rescue_bundle": dict(rescue_bundle) if rescue_bundle is not None else None,
            "created_at": utc_now_iso(),
        }
        return self._write_spool_record("release", pid, rec)

    def pending_spool_count(self) -> int:
        """Return the number of pending spooled handoff/release JSON files."""
        return len(self._list_spool_files())

    def acquire_claim(
        self,
        problem_id: str,
        *,
        worker_id: str = "",
        harness: str = "",
        account_group: str = "",
        pool_name: str = "",
        start_id: int = 1,
        root_id: str = "",
        depth: int = 0,
        lease_sec: int = 120,
    ) -> dict[str, Any]:
        """Acquire a cluster-wide claim, failing closed with HTTP 503 if offline/draining."""
        with self._lock:
            state = self._refresh_state_locked()
        if state == "OFFLINE_DRAINING":
            raise CoordinatorUnavailableError(
                "Coordinator unavailable (OFFLINE_DRAINING); refusing new claim acquisition (fail-closed).",
                detail={"failover_state": state, "node_id": self.node_id},
            )
        pid = validate_problem_id(problem_id)
        if isinstance(start_id, bool):
            raise ValueError("start_id must be an integer, not bool.")
        sid = int(start_id)
        if sid < 1:
            raise ValueError("start_id must be >= 1.")
        payload: dict[str, Any] = {
            "problem_id": pid,
            "node_id": self.node_id,
            "worker_id": str(worker_id or "").strip(),
            "harness": str(harness or "").strip().lower(),
            "account_group": validate_account_group(account_group, harness) if (account_group or harness) else "",
            "pool_name": str(pool_name or "").strip(),
            "start_id": sid,
            "root_id": str(root_id or "").strip(),
            "depth": int(depth),
            "lease_sec": int(lease_sec),
        }
        return self._request("POST", "/v1/armada/claims/acquire", payload)

    def heartbeat_claim(
        self,
        problem_id: str,
        worker_id: str,
        start_id: int,
        *,
        lease_sec: int = 120,
    ) -> dict[str, Any]:
        """Renew an active claim and desk lease on the coordinator."""
        pid = validate_problem_id(problem_id)
        wid = str(worker_id or "").strip()
        if not wid:
            raise ValueError("worker_id must be non-empty.")
        if isinstance(start_id, bool):
            raise ValueError("start_id must be an integer, not bool.")
        body = {
            "problem_id": pid,
            "worker_id": wid,
            "start_id": int(start_id),
            "lease_sec": int(lease_sec),
        }
        return self._request("POST", "/v1/armada/claims/heartbeat", body)

    def flush_spool(self, *, since_seq: int = 0) -> dict[str, Any]:
        """Replay spooled handoffs/releases idempotently, pull `sync_since()`, and reconnect."""
        with self._lock:
            self._failover_state = "RECONNECTING"

        flushed = 0
        deduped = 0
        errors: list[dict[str, Any]] = []
        unavailable = False

        for path in self._list_spool_files():
            try:
                raw_text = path.read_text(encoding="utf-8")
                rec = json.loads(raw_text, parse_constant=reject_json_constant)
                if not isinstance(rec, dict):
                    raise ValueError("Spool entry must be a JSON object.")
                kind = str(rec.get("kind") or "").strip().lower()
                if kind == "handoff":
                    payload = {
                        "event_id": str(rec.get("event_id") or ""),
                        "problem_id": str(rec.get("problem_id") or ""),
                        "sha256": str(rec.get("sha256") or ""),
                        "node_id": str(rec.get("node_id") or self.node_id),
                        "payload": rec.get("payload") if isinstance(rec.get("payload"), dict) else {},
                    }
                    self._request("POST", "/v1/armada/handoff", payload, transition_on_success=False)
                elif kind == "release":
                    raw_sid = rec.get("start_id", 0)
                    if isinstance(raw_sid, bool):
                        raise ValueError("start_id must be an integer, not bool.")
                    payload = {
                        "event_id": str(rec.get("event_id") or ""),
                        "problem_id": str(rec.get("problem_id") or ""),
                        "node_id": str(rec.get("node_id") or self.node_id),
                        "worker_id": str(rec.get("worker_id") or ""),
                        "start_id": int(raw_sid),
                        "outcome": str(rec.get("outcome") or "released"),
                        "rescue_bundle": rec.get("rescue_bundle")
                        if isinstance(rec.get("rescue_bundle"), dict)
                        else None,
                    }
                    self._request("POST", "/v1/armada/claims/release", payload, transition_on_success=False)
                else:
                    errors.append({"file": path.name, "error": f"Unknown spool kind {kind!r}."})
                    continue
                path.unlink(missing_ok=True)
                flushed += 1
            except StaleStartIdError:
                # Idempotent replay of an already-released/superseded claim start_id.
                path.unlink(missing_ok=True)
                deduped += 1
            except CoordinatorUnavailableError as exc:
                errors.append(
                    {
                        "file": path.name,
                        "status_code": exc.status_code,
                        "error": exc.error_code,
                        "message": self._scrub_error(exc.message),
                    }
                )
                unavailable = True
                break
            except ArmadaError as exc:
                if exc.status_code == 409 and exc.error_code == ERR_STALE_START_ID:
                    path.unlink(missing_ok=True)
                    deduped += 1
                    continue
                errors.append(
                    {
                        "file": path.name,
                        "status_code": exc.status_code,
                        "error": exc.error_code,
                        "message": self._scrub_error(exc.message),
                    }
                )
            except (OSError, ValueError, TypeError) as exc:
                errors.append({"file": path.name, "error": self._scrub_error(exc)})
                continue

        sync_data: dict[str, Any] | None = None
        if not unavailable:
            try:
                sync_data = self._request(
                    "GET",
                    self._sync_path(since_seq=since_seq, limit=200),
                    None,
                    transition_on_success=False,
                )
            except CoordinatorUnavailableError as exc:
                errors.append(
                    {
                        "file": "",
                        "status_code": exc.status_code,
                        "error": exc.error_code,
                        "message": self._scrub_error(exc.message),
                    }
                )
                unavailable = True
            except ArmadaError as exc:
                errors.append(
                    {
                        "file": "",
                        "status_code": exc.status_code,
                        "error": exc.error_code,
                        "message": self._scrub_error(exc.message),
                    }
                )

        remaining = self.pending_spool_count()
        with self._lock:
            if not unavailable and remaining == 0 and sync_data is not None:
                self._first_failure_at = None
                self._failover_state = "CONNECTED"
            state = self._failover_state

        return {
            "flushed": flushed,
            "deduped": deduped,
            "kept": remaining,
            "remaining": remaining,
            "errors": errors,
            "sync": sync_data,
            "failover_state": state,
        }

    def _sync_path(self, *, since_seq: int = 0, limit: int = 200) -> str:
        if isinstance(since_seq, bool) or isinstance(limit, bool):
            raise ValueError("since_seq and limit must be integers, not bool.")
        since = max(0, int(since_seq))
        lim = max(1, min(1000, int(limit)))
        qs = urllib.parse.urlencode({"since_seq": since, "limit": lim})
        return f"/v1/armada/sync?{qs}"

    def enroll(
        self,
        code: str,
        node_id: str | None = None,
        *,
        url: str = "",
        capabilities: list[str] | tuple[str, ...] = (),
        ram_total_gb: float = 0.0,
        cpu_cores: int = 0,
        toolchain_sha256: str = "",
    ) -> dict[str, Any]:
        """Exchange a one-time join code for a node token via `/v1/armada/enroll`."""
        nid = validate_node_id(node_id if node_id is not None else self.node_id)
        body = {
            "code": str(code or "").strip(),
            "node_id": nid,
            "url": str(url or "").strip(),
            "capabilities": [str(c) for c in capabilities],
            "ram_total_gb": float(ram_total_gb),
            "cpu_cores": int(cpu_cores),
            "toolchain_sha256": str(toolchain_sha256 or "").strip(),
        }
        res = self._request("POST", "/v1/armada/enroll", body, include_auth=False)
        with self._lock:
            if not self._token and isinstance(res.get("token"), str) and res["token"]:
                self._token = res["token"]
        return res

    def topology(self, *, include_revoked: bool = False) -> dict[str, Any]:
        """Fetch the scrubbed cluster topology snapshot from `/v1/armada/topology`."""
        path = "/v1/armada/topology?include_revoked=1" if include_revoked else "/v1/armada/topology"
        return self._request("GET", path, None)

    def schedule(
        self,
        candidates: list[dict[str, Any]],
        *,
        worker_id: str = "",
        harness: str = "",
        account_group: str = "",
        pool_tier: str = "any",
        limit: int = 10,
        quota_groups: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Request ranked target scheduling from `/v1/armada/schedule`."""
        if not isinstance(candidates, list):
            raise ValueError("candidates must be a list.")
        body: dict[str, Any] = {
            "node_id": self.node_id,
            "worker_id": str(worker_id or "").strip(),
            "harness": str(harness or "").strip().lower(),
            "account_group": validate_account_group(account_group, harness) if (account_group or harness) else "",
            "pool_tier": str(pool_tier or "any").strip(),
            "limit": int(limit),
            "candidates": list(candidates),
        }
        if quota_groups is not None:
            body["quota_groups"] = list(quota_groups)
        return self._request("POST", "/v1/armada/schedule", body)

    def add_finding(
        self,
        root_id: str,
        problem_id: str,
        kind: str,
        summary: str,
        *,
        evidence_sha256: str = "",
        author_harness: str = "",
        depends_on: list[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Record a structured finding via `/v1/armada/findings`."""
        body = {
            "root_id": str(root_id or "").strip(),
            "problem_id": str(problem_id or "").strip(),
            "kind": str(kind or "").strip().lower(),
            "summary": str(summary or "").strip(),
            "evidence_sha256": str(evidence_sha256 or "").strip(),
            "author_node_id": self.node_id,
            "author_harness": str(author_harness or "").strip().lower(),
            "depends_on": [str(d) for d in depends_on],
        }
        return self._request("POST", "/v1/armada/findings", body)

    def list_findings(
        self,
        *,
        root_id: str = "",
        state: str = "",
        limit: int = 200,
    ) -> dict[str, Any]:
        """Query structured findings from `/v1/armada/findings`."""
        if isinstance(limit, bool):
            raise ValueError("limit must be an integer, not bool.")
        params: dict[str, Any] = {"limit": max(1, min(1000, int(limit)))}
        if root_id:
            params["root_id"] = str(root_id)
        if state:
            params["state"] = str(state)
        qs = urllib.parse.urlencode(params)
        return self._request("GET", f"/v1/armada/findings?{qs}", None)

    def invalidate_finding(self, finding_id: str, reason: str = "") -> dict[str, Any]:
        """Invalidate a finding and cascade-reopen dependents via `/v1/armada/findings/<id>/invalidate`."""
        fid = str(finding_id or "").strip()
        if not fid:
            raise ValueError("finding_id must be non-empty.")
        encoded = urllib.parse.quote(fid, safe="")
        return self._request(
            "POST",
            f"/v1/armada/findings/{encoded}/invalidate",
            {"reason": str(reason or "").strip()},
        )

    def list_waves(self, *, root_id: str = "", stage: str = "") -> dict[str, Any]:
        """Query wave batches from `/v1/armada/waves`."""
        params: dict[str, str] = {}
        if root_id:
            params["root_id"] = str(root_id)
        if stage:
            params["stage"] = str(stage)
        path = f"/v1/armada/waves?{urllib.parse.urlencode(params)}" if params else "/v1/armada/waves"
        return self._request("GET", path, None)

    def assemble_packet(
        self,
        problem_id: str,
        worker_id: str,
        harness: str,
        static_rules_text: str,
        patterns_text: str,
        dynamic_context: str = "",
    ) -> dict[str, Any]:
        """Assemble a KV-cache-friendly prefix/suffix packet via `/v1/armada/packets/assemble`."""
        body = {
            "problem_id": str(problem_id or "").strip(),
            "worker_id": str(worker_id or "").strip(),
            "harness": str(harness or "").strip().lower(),
            "static_rules_text": str(static_rules_text or ""),
            "patterns_text": str(patterns_text or ""),
            "dynamic_context": str(dynamic_context or ""),
        }
        return self._request("POST", "/v1/armada/packets/assemble", body)

    def heartbeat(
        self,
        *,
        state: str = "online",
        capabilities: list[str] | tuple[str, ...] | None = None,
        ram_total_gb: float = 0.0,
        ram_free_gb: float = 0.0,
        cpu_cores: int = 0,
        slots_total: int = 0,
        slots_active: int = 0,
        latency_ms: float = 0.0,
        toolchain_sha256: str = "",
        url: str = "",
    ) -> dict[str, Any]:
        """Send node health and capacity heartbeat to the coordinator."""
        payload: dict[str, Any] = {
            "node_id": self.node_id,
            "state": str(state or "online").strip().lower(),
            "ram_total_gb": float(ram_total_gb),
            "ram_free_gb": float(ram_free_gb),
            "cpu_cores": int(cpu_cores),
            "slots_total": int(slots_total),
            "slots_active": int(slots_active),
            "latency_ms": float(latency_ms),
            "toolchain_sha256": str(toolchain_sha256 or "").strip(),
            "url": str(url or "").strip(),
        }
        if capabilities is not None:
            payload["capabilities"] = [str(c) for c in capabilities]
        return self._request("POST", "/v1/armada/heartbeat", payload)

    def handoff(
        self,
        problem_id: str,
        sha256: str,
        payload: dict[str, Any] | None = None,
        *,
        event_id: str = "",
    ) -> dict[str, Any]:
        """Submit a verified proof handoff to the coordinator."""
        pid = validate_problem_id(problem_id)
        digest = validate_sha256(sha256)
        if payload is not None and not isinstance(payload, dict):
            raise ValueError("payload must be a dict or None.")
        body = {
            "event_id": str(event_id or "").strip() or uuid.uuid4().hex,
            "problem_id": pid,
            "sha256": digest,
            "node_id": self.node_id,
            "payload": dict(payload) if payload is not None else {},
        }
        return self._request("POST", "/v1/armada/handoff", body)

    def release_claim(
        self,
        problem_id: str,
        worker_id: str,
        start_id: int,
        *,
        outcome: str = "released",
        rescue_bundle: dict[str, Any] | None = None,
        event_id: str = "",
    ) -> dict[str, Any]:
        """Release an active claim lease on the coordinator."""
        pid = validate_problem_id(problem_id)
        wid = str(worker_id or "").strip()
        if not wid:
            raise ValueError("worker_id must be non-empty.")
        if isinstance(start_id, bool):
            raise ValueError("start_id must be an integer, not bool.")
        if rescue_bundle is not None and not isinstance(rescue_bundle, dict):
            raise ValueError("rescue_bundle must be a dict or None.")
        body = {
            "event_id": str(event_id or "").strip() or uuid.uuid4().hex,
            "problem_id": pid,
            "node_id": self.node_id,
            "worker_id": wid,
            "start_id": int(start_id),
            "outcome": str(outcome or "released"),
            "rescue_bundle": dict(rescue_bundle) if rescue_bundle is not None else None,
        }
        return self._request("POST", "/v1/armada/claims/release", body)

    def sync_since(self, since_seq: int = 0, limit: int = 200) -> dict[str, Any]:
        """Pull bus events after `since_seq` and active quota groups from the coordinator."""
        return self._request("GET", self._sync_path(since_seq=since_seq, limit=limit), None)

    def publish_bus(
        self,
        kind: str,
        *,
        event_id: str = "",
        harness: str = "",
        problem_id: str = "",
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Publish a neutral cross-harness event to the coordinator's `bus_events` log."""
        k = str(kind or "").strip().lower()
        if k not in VALID_BUS_KINDS:
            raise ValueError(
                f"Invalid bus event kind {kind!r}; expected one of {VALID_BUS_KINDS}."
            )
        if payload is not None and not isinstance(payload, dict):
            raise ValueError("payload must be a dict or None.")
        body = {
            "kind": k,
            "event_id": str(event_id or "").strip() or uuid.uuid4().hex,
            "harness": str(harness or "").strip().lower(),
            "problem_id": str(problem_id or "").strip(),
            "payload": dict(payload) if payload is not None else {},
        }
        return self._request("POST", "/v1/armada/bus/publish", body)

    def report_quota(
        self,
        account_group: str,
        harness: str,
        cooldown_sec: float,
        reason: str = "",
        reported_by_node_id: str = "",
    ) -> dict[str, Any]:
        """Report a quota cooldown for an `account_group` to the coordinator."""
        cd_val = _validate_positive_or_zero_float(cooldown_sec, "cooldown_sec", allow_zero=True)
        h = str(harness or "").strip().lower()
        acct = validate_account_group(account_group, h)
        reporter = validate_node_id(reported_by_node_id) if str(reported_by_node_id or "").strip() else self.node_id
        body = {
            "account_group": acct,
            "harness": h,
            "cooldown_sec": cd_val,
            "reason": sanitize_error_for_client(reason, max_len=500),
            "reported_by_node_id": reporter,
        }
        return self._request("POST", "/v1/armada/quota/report", body)

    def clear_quota(self, account_group: str) -> dict[str, Any]:
        """Clear a quota cooldown for an `account_group` on the coordinator."""
        if not isinstance(account_group, str) or not account_group.strip():
            raise ValueError("account_group must be non-empty.")
        acct = validate_account_group(account_group)
        return self._request("POST", "/v1/armada/quota/clear", {"account_group": acct})

    def record_watchdog_decision(
        self,
        caller_harness: str,
        *,
        target_node_id: str,
        target_worker_id: str,
        target_harness: str,
        action: str,
        stall_score: float = 0.0,
        decision: dict[str, Any] | None = None,
        backoff_sec: float = 0,
    ) -> dict[str, Any]:
        """Submit a same-harness Overseer watchdog decision to the coordinator."""
        if decision is not None and not isinstance(decision, dict):
            raise ValueError("decision must be a dict or None.")
        body = {
            "caller_harness": str(caller_harness or "").strip().lower(),
            "target_node_id": validate_node_id(target_node_id),
            "target_worker_id": str(target_worker_id or "").strip(),
            "target_harness": str(target_harness or "").strip().lower(),
            "action": str(action or "").strip().lower(),
            "stall_score": float(stall_score),
            "decision": dict(decision) if decision is not None else {},
            "backoff_sec": _validate_positive_or_zero_float(backoff_sec, "backoff_sec", allow_zero=True),
        }
        return self._request("POST", "/v1/armada/watchdog/decision", body)
