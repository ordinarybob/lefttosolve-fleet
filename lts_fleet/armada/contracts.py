"""Shared executable contracts, error types, and validation helpers for Armada v0.5.0.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import re
import urllib.parse
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal, TypedDict

from ..config import (
    VALID_ARMADA_ROLES,
    is_blocked_metadata_or_link_local_host,
    is_loopback_host,
    sanitize_error_for_client,
)

ARMADA_PROTOCOL_VERSION: int = 1
NODE_TOKEN_HEADER: str = "X-LTS-Node-Token"
ADMIN_TOKEN_HEADER: str = "X-LTS-Token"
SERVER_DESK_LEASE_CAP: int = 10
HARNESS_SCOPE_PREFIX: str = "harness:"

VALID_HOST_ROLES: tuple[str, ...] = tuple(VALID_ARMADA_ROLES)
VALID_NODE_ROLES: tuple[str, ...] = (
    "coordinator",
    "solver_host",
    "compute_node",
    "hybrid",
    "virtual_plugin",
)
VALID_NODE_STATES: tuple[str, ...] = ("online", "draining", "offline", "revoked")
VALID_NODE_SCOPES: tuple[str, ...] = (
    "admin",
    "coordinator",
    "solver_host",
    "compute_node",
    "hybrid",
)
VALID_CHECK_MODES: tuple[str, ...] = ("full", "fast")
VALID_CAPABILITIES: tuple[str, ...] = (
    "compile",
    "verify",
    "stage",
    "check_fast",
    "verify_full",
    "audit_tier15",
    "exec_search",
    "lsp_query",
)
OP_TO_CAPABILITY: dict[str, str] = {
    "compile": "compile",
    "verify": "verify",
    "stage": "stage",
    "check-fast": "check_fast",
    "check_fast": "check_fast",
    "verify-full": "verify_full",
    "verify_full": "verify_full",
    "audit-tier15": "audit_tier15",
    "audit_tier15": "audit_tier15",
    "exec-search": "exec_search",
    "exec_search": "exec_search",
    "lsp-query": "lsp_query",
    "lsp_query": "lsp_query",
}
VALID_FINDING_KINDS: tuple[str, ...] = (
    "proof_win",
    "obstruction",
    "misstated",
    "dead_branch",
    "lint_trap",
)
VALID_FINDING_STATES: tuple[str, ...] = ("active", "invalidated", "reopened")
VALID_WAVE_STAGES: tuple[str, ...] = (
    "staging",
    "verifying",
    "submitted",
    "blocked",
    "merged",
    "failed",
)
VALID_BUS_KINDS: tuple[str, ...] = (
    "advisory",
    "skip",
    "rescue",
    "pattern",
    "quota",
    "finding",
    "wave",
)
COMPUTE_NODE_SYNC_KINDS: frozenset[str] = frozenset({"wave"})
COMPUTE_NODE_ADVISORY_EVENTS: frozenset[str] = frozenset({"node_revoked"})
VALID_FAILOVER_STATES: tuple[str, ...] = (
    "CONNECTED",
    "DEGRADED_GRACE",
    "OFFLINE_DRAINING",
    "RECONNECTING",
)

# Shared tier-shifting vocabulary used by both ProviderPoolManager and ArmadaScheduler.
CANONICAL_SHIFT_ORDER: tuple[str, ...] = (
    "P0_own_partial",
    "deep_and_rescue",
    "roots_and_leaves",
)
POOL_TIER_TO_CANDIDATE_TIERS: dict[str, tuple[str, ...]] = {
    "P0_own_partial": ("P0_own_partial", "P0a_known_closers"),
    "deep_and_rescue": ("P0a_known_closers", "P1_curated_catalog"),
    "roots_and_leaves": ("P2_fresh_sweep", "P3_untouched_gems"),
}

# Canonical error codes
ERR_UNAUTHORIZED: str = "unauthorized"
ERR_SCOPE_DENIED: str = "scope_denied"
ERR_CROSS_HARNESS_FORBIDDEN: str = "CROSS_HARNESS_FORBIDDEN"
ERR_NOT_FOUND: str = "not_found"
ERR_STALE_START_ID: str = "stale_start_id"
ERR_CLAIM_CONFLICT: str = "claim_conflict"
ERR_UNVERIFIED_ARTIFACT: str = "unverified_artifact"
ERR_IMMUTABLE_ACCEPTANCE: str = "immutable_acceptance_record"
ERR_NODE_DRAINING: str = "node_draining"
ERR_NODE_REVOKED: str = "node_revoked"
ERR_WAVE_CONFLICT: str = "wave_conflict"
ERR_EVENT_ID_CONFLICT: str = "event_id_conflict"
ERR_EVENT_PENDING: str = "event_pending"
ERR_RESCUE_SHA256_MISMATCH: str = "rescue_sha256_mismatch"
ERR_RESCUE_BUNDLE_EXISTS: str = "rescue_bundle_exists"
ERR_RESCUE_BUNDLE_TOO_LARGE: str = "rescue_bundle_too_large"
ERR_RESCUE_QUOTA_EXCEEDED: str = "rescue_quota_exceeded"
ERR_INVALID_RESCUE_BUNDLE: str = "invalid_rescue_bundle"
ERR_INVALID_RESCUE_PATH: str = "invalid_rescue_path"
ERR_WATCHDOG_CONFLICT: str = "watchdog_conflict"
ERR_SCHEMA_MISMATCH: str = "schema_mismatch"
ERR_PROTOCOL_VERSION_MISMATCH: str = "protocol_version_mismatch"
ERR_COORDINATOR_UNAVAILABLE: str = "coordinator_unavailable"
ERR_SANDBOX_UNAVAILABLE: str = "sandbox_unavailable"
ERR_LSP_INSUFFICIENT_RAM: str = "lsp_insufficient_ram"

_NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_SAFE_NODE_SUB_RE = re.compile(r"[^a-z0-9_-]+")
_HARNESS_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ACCOUNT_GROUP_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,63}$")
_ACCOUNT_GROUP_RE = ACCOUNT_GROUP_RE


class ArmadaError(RuntimeError):
    """Structured HTTP/domain error for Armada coordinator and node-agent RPCs."""

    status_code: int = 400
    error_code: str = "bad_request"

    def __init__(
        self,
        status_code: int | None = None,
        error_code: str | None = None,
        message: str = "",
        *,
        detail: dict[str, Any] | None = None,
    ) -> None:
        if status_code is not None:
            self.status_code = int(status_code)
        if error_code is not None:
            self.error_code = str(error_code)
        self.message = str(message or self.error_code)
        self.detail: dict[str, Any] = dict(detail) if detail else {}
        super().__init__(self.message)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False,
            "error": self.error_code,
            "message": self.message,
        }
        if self.detail:
            payload["detail"] = dict(self.detail)
        return payload


class UnauthorizedError(ArmadaError):
    def __init__(self, message: str = "Unauthorized", *, detail: dict[str, Any] | None = None) -> None:
        super().__init__(401, ERR_UNAUTHORIZED, message, detail=detail)


class ScopeDeniedError(ArmadaError):
    def __init__(self, message: str = "Insufficient token scope", *, detail: dict[str, Any] | None = None) -> None:
        super().__init__(403, ERR_SCOPE_DENIED, message, detail=detail)


class CrossHarnessForbiddenError(ArmadaError):
    def __init__(
        self,
        message: str = "Cross-harness Overseer action forbidden",
        *,
        detail: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(403, ERR_CROSS_HARNESS_FORBIDDEN, message, detail=detail)


class NotFoundError(ArmadaError):
    def __init__(self, message: str = "Resource not found", *, detail: dict[str, Any] | None = None) -> None:
        super().__init__(404, ERR_NOT_FOUND, message, detail=detail)


class StaleStartIdError(ArmadaError):
    def __init__(self, message: str = "Stale start_id", *, detail: dict[str, Any] | None = None) -> None:
        super().__init__(409, ERR_STALE_START_ID, message, detail=detail)


class ClaimConflictError(ArmadaError):
    def __init__(self, message: str = "Claim conflict", *, detail: dict[str, Any] | None = None) -> None:
        super().__init__(409, ERR_CLAIM_CONFLICT, message, detail=detail)


class UnverifiedArtifactError(ArmadaError):
    def __init__(
        self,
        message: str = "Artifact lacks verified clean AcceptanceStore record",
        *,
        detail: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(409, ERR_UNVERIFIED_ARTIFACT, message, detail=detail)


class NodeDrainingError(ArmadaError):
    def __init__(self, message: str = "Node is draining", *, detail: dict[str, Any] | None = None) -> None:
        super().__init__(423, ERR_NODE_DRAINING, message, detail=detail)


class CoordinatorUnavailableError(ArmadaError):
    def __init__(
        self,
        message: str = "Armada coordinator unavailable",
        *,
        detail: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(503, ERR_COORDINATOR_UNAVAILABLE, message, detail=detail)


class NodeRecord(TypedDict, total=False):
    node_id: str
    role: str
    scopes: list[str]
    url: str
    capabilities: list[str]
    ram_total_gb: float
    ram_free_gb: float
    cpu_cores: int
    slots_total: int
    slots_active: int
    latency_ms: float
    toolchain_sha256: str
    state: str
    last_heartbeat_at: str
    created_at: str


class ClaimRecord(TypedDict, total=False):
    problem_id: str
    node_id: str
    worker_id: str
    harness: str
    account_group: str
    pool_name: str
    start_id: int
    status: str
    root_id: str
    depth: int
    lease_expires_at: str
    acquired_at: str
    heartbeat_at: str


class DeskLeaseRecord(TypedDict, total=False):
    problem_id: str
    claim_problem_id: str
    server_lease_id: str
    owner_node_id: str
    acquired_at: str
    renewed_at: str
    expires_at: str
    state: str


class AcceptanceRecord(TypedDict, total=False):
    problem_id: str
    sha256: str
    verdict: str
    axioms_clean: int
    verifier_node_id: str
    check_mode: str
    elapsed_sec: float
    diagnostics: list[str]
    verified_at: str
    submitted_at: str
    submit_receipt: dict[str, Any] | None


class FindingRecord(TypedDict, total=False):
    finding_id: str
    root_id: str
    problem_id: str
    kind: str
    summary: str
    evidence_sha256: str
    author_node_id: str
    author_harness: str
    state: str
    created_at: str
    invalidated_at: str
    invalidate_reason: str
    invalidated_by_node_id: str


class WaveBatchRecord(TypedDict, total=False):
    wave_id: str
    root_id: str
    parent_wave_id: str
    stage: str
    members: list[dict[str, Any]]
    pr_or_batch_ref: str
    upstream_sha: str
    created_at: str
    updated_at: str


class QuotaGroupRecord(TypedDict, total=False):
    account_group: str
    harness: str
    state: str
    cooldown_until: str
    reason: str
    reported_by_node_id: str
    updated_at: str


class WatchdogRecord(TypedDict, total=False):
    node_id: str
    worker_id: str
    harness: str
    last_action: str
    last_decision: dict[str, Any]
    stall_score: float
    consecutive_nudges: int
    backoff_until: str
    updated_at: str


class BusEventRecord(TypedDict, total=False):
    seq: int
    event_id: str
    kind: str
    harness: str
    problem_id: str
    payload: dict[str, Any]
    created_at: str


class RescueBundleRecord(TypedDict, total=False):
    bundle_id: str
    problem_id: str
    root_id: str
    origin_node_id: str
    sha256: str
    bytes: int
    storage_relpath: str
    summary: str
    created_at: str
    claimed_by_node_id: str


class OleanCacheRecord(TypedDict, total=False):
    node_id: str
    cache_key: str
    toolchain_sha256: str
    root_id: str
    size_bytes: int
    last_hit_at: str
    warmed_at: str


@dataclass
class ScheduleRequest:
    node_id: str
    worker_id: str
    harness: str
    account_group: str = ""
    pool_tier: str = "any"
    limit: int = 10


@dataclass
class ScheduleResponse:
    targets: list[dict[str, Any]] = field(default_factory=list)
    shifted_tiers: list[str] = field(default_factory=list)
    packet_prefix_sha256: str = ""
    reason: str = ""


@dataclass
class ComputeDispatchRequest:
    op: Literal["stage", "check-fast", "verify-full", "audit-tier15", "exec-search", "lsp-query"]
    root_id: str = ""
    toolchain_sha256: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    preferred_node_id: str = ""


@dataclass
class ComputeDispatchResult:
    node_id: str
    op: str
    score: float
    warm_hit: bool
    result: dict[str, Any] = field(default_factory=dict)


@dataclass
class PacketAssemblyResult:
    prefix_text: str
    prefix_sha256: str
    suffix_text: str


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 `Z` format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(ts: str) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp string into an aware datetime, or None if invalid."""
    raw = str(ts or "").strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_node_id(raw: Any) -> str:
    """Validate and normalize an Armada node identifier."""
    if not isinstance(raw, str):
        raise ValueError("node_id must be a string")
    nid = raw.strip().lower()
    if not _NODE_ID_RE.fullmatch(nid):
        raise ValueError(f"Invalid node_id {raw!r}; expected ^[a-z0-9][a-z0-9_-]{{0,63}}$.")
    return nid


def validate_sha256(raw: Any) -> str:
    """Validate and normalize a 64-character lowercase SHA-256 hex digest."""
    if not isinstance(raw, str):
        raise ValueError("sha256 must be a string")
    digest = raw.strip().lower()
    if not _SHA256_RE.fullmatch(digest):
        raise ValueError(f"Invalid sha256 digest {raw!r}; expected 64 lowercase hex chars.")
    return digest


def validate_account_group(raw: Any, harness: str = "") -> str:
    """Validate an account_group identifier, defaulting empty values to `<harness>:default`."""
    if raw is None:
        text = ""
    elif isinstance(raw, str):
        text = raw.strip().lower()
    else:
        raise ValueError("account_group must be a string")
    if not text:
        h = str(harness or "antigravity").strip().lower() or "antigravity"
        text = f"{h}:default"
    if not _ACCOUNT_GROUP_RE.fullmatch(text):
        raise ValueError(
            f"Invalid account_group {raw!r}; expected ^[a-z0-9][a-z0-9_.:-]{{0,63}}$."
        )
    return text


def sanitize_node_id(raw: Any, *, default: str = "local") -> str:
    """Normalize an arbitrary node label into a safe `[a-z0-9][a-z0-9_-]{0,63}` identifier."""
    cleaned = _SAFE_NODE_SUB_RE.sub("-", str(raw or "").strip().lower()).strip("-_")
    if not cleaned:
        return default
    if not cleaned[0].isalnum():
        cleaned = f"n-{cleaned}"
    return cleaned[:64]


def validate_harness_name(raw: Any) -> str:
    """Validate and normalize a harness name for scopes and authorization checks."""
    if not isinstance(raw, str):
        raise ValueError("harness must be a string.")
    name = raw.strip().lower()
    if not _HARNESS_NAME_RE.fullmatch(name):
        raise ValueError(
            f"Invalid harness name {raw!r}; expected ^[a-z0-9][a-z0-9_-]{{0,63}}$."
        )
    return name


def normalize_scopes(scopes: Iterable[str]) -> list[str]:
    """Validate and deduplicate node scopes, allowing `harness:<name>` Overseer bindings."""
    result: list[str] = []
    seen: set[str] = set()
    for raw in scopes:
        scope = str(raw or "").strip().lower()
        if not scope:
            continue
        if scope.startswith(HARNESS_SCOPE_PREFIX):
            harness = validate_harness_name(scope[len(HARNESS_SCOPE_PREFIX):])
            scope = f"{HARNESS_SCOPE_PREFIX}{harness}"
        elif scope not in VALID_NODE_SCOPES:
            raise ValueError(
                f"Invalid scope {raw!r}; expected one of {VALID_NODE_SCOPES} or 'harness:<name>'."
            )
        if scope not in seen:
            seen.add(scope)
            result.append(scope)
    return result


def normalize_capabilities(capabilities: Iterable[str]) -> list[str]:
    """Validate and deduplicate node capability identifiers against `VALID_CAPABILITIES`."""
    result: list[str] = []
    seen: set[str] = set()
    for raw in capabilities:
        if not isinstance(raw, str):
            raise ValueError(f"Invalid capability {raw!r}: must be a string.")
        cap = raw.strip().lower().replace("-", "_")
        if not cap:
            continue
        if cap not in VALID_CAPABILITIES:
            raise ValueError(
                f"Invalid capability {raw!r}; expected one of {VALID_CAPABILITIES}."
            )
        if cap not in seen:
            seen.add(cap)
            result.append(cap)
    return result


def resolve_op_capability(op: Any) -> str:
    """Resolve an RPC op name to its canonical capability, rejecting unknown ops."""
    if not isinstance(op, str):
        raise ValueError("op must be a string.")
    key = op.strip().lower()
    cap = OP_TO_CAPABILITY.get(key)
    if cap is None:
        raise ValueError(
            f"Unknown compute op {op!r}; expected one of {sorted(OP_TO_CAPABILITY)}."
        )
    return cap


def validate_protocol_version(raw: Any, *, default: int = ARMADA_PROTOCOL_VERSION) -> int:
    """Validate an exchanged Armada protocol version integer."""
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ArmadaError(
            400,
            ERR_PROTOCOL_VERSION_MISMATCH,
            f"Invalid protocol_version {raw!r}; expected integer {ARMADA_PROTOCOL_VERSION}.",
        )
    if raw != ARMADA_PROTOCOL_VERSION:
        raise ArmadaError(
            400,
            ERR_PROTOCOL_VERSION_MISMATCH,
            f"Unsupported protocol_version {raw}; expected {ARMADA_PROTOCOL_VERSION}.",
        )
    return raw


def validate_http_url(
    url: str,
    *,
    allow_insecure_http: bool = False,
    reject_query_fragment: bool = True,
    reject_userinfo: bool = True,
    label: str = "URL",
) -> str:
    """Validate an Armada HTTP(S) URL against control chars, SSRF, userinfo, and plaintext HTTP."""
    if not isinstance(url, str):
        raise ValueError(f"{label} must be a string.")
    raw = url.strip()
    if not raw:
        raise ValueError(f"{label} must be non-empty.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError(
            f"{label} contains invalid control characters: {sanitize_error_for_client(raw)!r}"
        )
    parsed = urllib.parse.urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported {label} scheme {scheme!r}: expected http or https.")
    if reject_userinfo and (parsed.username is not None or parsed.password is not None):
        raise ValueError(f"{label} must not contain embedded userinfo credentials.")
    if reject_query_fragment and (parsed.query or parsed.fragment):
        raise ValueError(f"{label} must not contain query strings or fragments.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError(f"{label} is missing hostname: {sanitize_error_for_client(raw)!r}")
    if is_blocked_metadata_or_link_local_host(host):
        raise ValueError(f"Refusing link-local or cloud metadata {label} host: {host!r}")
    if scheme == "http" and not is_loopback_host(host) and not allow_insecure_http:
        raise ValueError(
            f"Refusing plaintext HTTP {label} for non-loopback host {host!r}. "
            "Use https://, an SSH tunnel to http://127.0.0.1:<port>, or explicitly set "
            "allow_insecure_http=True on a trusted private network."
        )
    return raw.rstrip("/")


def expand_pool_tiers(pool: dict[str, Any]) -> list[str]:
    """Expand a pool's configured tier spec into canonical pool tier names."""
    raw_tier = str((pool or {}).get("tier") or "any").strip()
    low = raw_tier.lower()
    if low == "any" or not raw_tier:
        return ["deep_and_rescue", "roots_and_leaves"]
    if low == "rescue_only":
        return ["deep_and_rescue"]
    return [raw_tier]


def candidate_tiers_for_pool_tier(pool_tier: str) -> tuple[str, ...]:
    """Map a pool tier name to the corresponding scheduler candidate priority tiers."""
    key = str(pool_tier or "").strip()
    if key in POOL_TIER_TO_CANDIDATE_TIERS:
        return POOL_TIER_TO_CANDIDATE_TIERS[key]
    return (key,) if key else ()


def is_armada_active(role: str, node_count: int) -> bool:
    """Return True when Armada coordination is active based on role or enrolled node count."""
    r = str(role or "standalone").strip().lower()
    return r != "standalone" or int(node_count) >= 2
