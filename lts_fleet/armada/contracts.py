"""Shared executable contracts, error types, and validation helpers for Armada v0.5.0.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal, TypedDict

ARMADA_PROTOCOL_VERSION: int = 1
NODE_TOKEN_HEADER: str = "X-LTS-Node-Token"
ADMIN_TOKEN_HEADER: str = "X-LTS-Token"
SERVER_DESK_LEASE_CAP: int = 10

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
    "merged",
    "blocked",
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
VALID_FAILOVER_STATES: tuple[str, ...] = (
    "CONNECTED",
    "DEGRADED_GRACE",
    "OFFLINE_DRAINING",
    "RECONNECTING",
)

# Canonical error codes
ERR_UNAUTHORIZED: str = "unauthorized"
ERR_SCOPE_DENIED: str = "scope_denied"
ERR_CROSS_HARNESS_FORBIDDEN: str = "CROSS_HARNESS_FORBIDDEN"
ERR_NOT_FOUND: str = "not_found"
ERR_STALE_START_ID: str = "stale_start_id"
ERR_CLAIM_CONFLICT: str = "claim_conflict"
ERR_UNVERIFIED_ARTIFACT: str = "unverified_artifact"
ERR_IMMUTABLE_ACCEPTANCE: str = "immutable_acceptance_record"
ERR_LEASE_CAP_REACHED: str = "lease_cap_reached"
ERR_NODE_DRAINING: str = "node_draining"
ERR_COORDINATOR_UNAVAILABLE: str = "coordinator_unavailable"
ERR_SANDBOX_UNAVAILABLE: str = "sandbox_unavailable"
ERR_LSP_INSUFFICIENT_RAM: str = "lsp_insufficient_ram"

_NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ACCOUNT_GROUP_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,63}$")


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


class LeaseCapReachedError(ArmadaError):
    def __init__(
        self,
        message: str = "Global server desk lease cap reached",
        *,
        detail: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(409, ERR_LEASE_CAP_REACHED, message, detail=detail)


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
