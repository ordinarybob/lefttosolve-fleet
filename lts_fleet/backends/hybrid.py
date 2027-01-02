"""Hybrid multi-node compile & verification router (`HybridBackend`) with warm affinity, capability tags, and persistent cooldowns."""
from __future__ import annotations

import json
import logging
import math
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, wait as futures_wait
from dataclasses import dataclass, field, is_dataclass, replace
from pathlib import Path
from typing import Any

from ..backend import (
    BackendHealth,
    CompileRequest,
    CompileResult,
    LocalBackend,
    QueueRefreshRequest,
    QueueRefreshResult,
    VerifyRequest,
    VerifyResult,
)
from ..config import (
    FleetConfig,
    atomic_write_text,
    file_lock,
    is_link_or_junction,
    is_real_int,
    reject_json_constant,
    sanitize_error_for_client,
)
from ..resources import compute_budget
from . import (
    _extract_root_key,
    _fallback_local_enabled,
    compute_remote_slots,
    has_functional_local_lake,
)
from .http_worker import HTTPCompileBackend
from .ssh_offload import SSHCompileBackend

_LOG = logging.getLogger(__name__)

_DEFAULT_COOLDOWN_SEC = 60.0
_MAX_COOLDOWN_SEC = 900.0
_MAX_WARM_ROOTS_PER_NODE = 64
_LATENCY_EWMA_ALPHA = 0.3
_STATE_VERSION = 1
_STATE_LOCK_TIMEOUT_SEC = 5.0
_CLOCK_SKEW_CLAMP_SLACK_SEC = 60.0

_PERMANENT_HTTP_FAIL_RE = re.compile(r"\bHTTP\s+(400|401|403|404|405|411|413|414|415|422)\b")
_TRANSIENT_HTTP_SATURATION_RE = re.compile(
    r"\bHTTP\s+429\b|\bHTTP\s+503\b.*(?:busy|saturated|concurrency limit|verify lane)|"
    r"\b(?:REMOTE_BUSY|WORKER_SATURATED)\b",
    re.I,
)
_MAINTENANCE_RE = re.compile(r"\bmaintenance(?:\s+mode)?\b", re.I)
_SLOT_WAIT_TIMEOUT_RE = re.compile(
    r"\bSLOT_WAIT_TIMEOUT\b|timed out waiting for .*slot|slot wait timeout",
    re.I,
)
_REMOTE_TIMEOUT_RE = re.compile(r"\bREMOTE_TIMEOUT\b", re.I)
_PROOF_OR_CALLER_RC2_RE = re.compile(
    r"\bVERDICT_MISMATCH\b|\bVERDICT_MISSING\b|\bREMOTE_REJECTED\b|"
    r"ERROR:\s*invalid request:|"
    r"target file not found|proof file not found|lean source file not found",
    re.I,
)
_NODE_BROKEN_RC2_RE = re.compile(
    r"(?:lakefile(?:\.(?:toml|lean))?|tools/oma\.sh|missing Lake manifest|"
    r"missing or empty lean-toolchain|lean-toolchain mismatch|"
    r"fcntl module is unavailable|posix\) targets only|"
    r"missing required 'remote_fc_dir'|"
    r"remote\s+(?:`?lake`?|`?bash`?)\s+(?:binary\s+)?not found)",
    re.I,
)


def _parse_finite_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        fv = float(val)
    except (TypeError, ValueError, OverflowError):
        return None
    return fv if math.isfinite(fv) else None


def _parse_positive_int(val: Any) -> int | None:
    if not is_real_int(val) or val <= 0:
        return None
    return int(val)


_NON_COMPILE_ONLY_TAGS: frozenset[str] = frozenset({"verify", "search", "audit", "lsp"})


def _node_allows_operation(entry: _NodeEntry, operation: str) -> bool:
    """Enforce capability tag isolation for compile and verify routing.

    Local nodes with `"default"` or omitted tags remain eligible for both `compile()` and
    `verify()`. Remote nodes (`http`, `ssh`) are eligible for `verify()` only when their
    `tags` explicitly include `"verify"`. Nodes tagged solely for non-compile roles
    (`"verify"`, `"search"`, `"audit"`, `"lsp"`) are excluded from `compile()` unless
    they also carry `"compile"` or `"default"`, while affinity tags like `"gpu"`/`"cpu"`
    remain eligible for compiles.
    """
    if operation == "verify":
        if entry.is_remote:
            return "verify" in entry.tags
        return ("verify" in entry.tags) or ("default" in entry.tags) or (not entry.tags)
    if operation == "compile":
        if ("compile" in entry.tags) or ("default" in entry.tags) or (not entry.tags):
            return True
        if entry.tags & _NON_COMPILE_ONLY_TAGS:
            return False
        return True
    return True


def _classify_failover(res: Any) -> str:
    """Classify a backend result as `""` (return), `"skip"` (try next without cooldown), or `"dead"`."""
    rc = int(getattr(res, "exit_code", 1))
    out = str(getattr(res, "output", "") or "")
    if rc == 0:
        return ""
    if _PERMANENT_HTTP_FAIL_RE.search(out):
        return ""
    if rc == 1:
        return ""
    if rc == 75:
        if _MAINTENANCE_RE.search(out):
            return "dead"
        if (
            _TRANSIENT_HTTP_SATURATION_RE.search(out)
            or _REMOTE_TIMEOUT_RE.search(out)
            or _SLOT_WAIT_TIMEOUT_RE.search(out)
        ):
            return "skip"
        return "dead"
    if rc == 127:
        return "dead"
    if rc == 2:
        if _PROOF_OR_CALLER_RC2_RE.search(out):
            return ""
        if _NODE_BROKEN_RC2_RE.search(out):
            return "dead"
        return ""
    if rc == 124:
        if _SLOT_WAIT_TIMEOUT_RE.search(out) or _REMOTE_TIMEOUT_RE.search(out):
            return "skip"
        return ""
    return ""


def _with_node_id(
    res: Any,
    node_id: str,
    *,
    backend_name: str | None = None,
    via_backend: str | None = None,
    fallback_from: str | None = None,
) -> Any:
    """Return a copy of `res` with `node_id` and routing provenance set without mutating shared objects."""
    if is_dataclass(res) and not isinstance(res, type):
        updates: dict[str, Any] = {"node_id": node_id}
        if backend_name is not None and hasattr(res, "backend_name"):
            updates["backend_name"] = backend_name
        if via_backend is not None and hasattr(res, "via_backend"):
            updates["via_backend"] = via_backend
        if fallback_from is not None and hasattr(res, "fallback_from"):
            updates["fallback_from"] = fallback_from
        return replace(res, **updates)
    try:
        res.node_id = node_id
        if backend_name is not None and hasattr(res, "backend_name"):
            res.backend_name = backend_name
        if via_backend is not None and hasattr(res, "via_backend"):
            res.via_backend = via_backend
        if fallback_from is not None and hasattr(res, "fallback_from"):
            res.fallback_from = fallback_from
    except Exception:
        pass
    return res


@dataclass
class _NodeEntry:
    node_id: str
    transport: str
    tags: frozenset[str]
    backend: Any
    is_remote: bool
    priority: float = 0.0
    max_slots: int = 1
    free_slots: int = 1
    in_flight: int = 0
    probe_baseline_in_flight: int = 0
    latency_ms: float = 10.0
    has_latency_sample: bool = False
    has_rtt_sample: bool = False
    healthy: bool = True
    consecutive_failures: int = 0
    cooldown_until_wall: float = 0.0
    probe_in_flight: bool = False
    last_health_at: float = 0.0
    last_message: str = ""
    warm_roots: OrderedDict[str, float] = field(default_factory=OrderedDict)

    def record_warm_root(self, root_key: str) -> None:
        if not root_key:
            return
        self.warm_roots[root_key] = time.monotonic()
        self.warm_roots.move_to_end(root_key)
        while len(self.warm_roots) > _MAX_WARM_ROOTS_PER_NODE:
            self.warm_roots.popitem(last=False)

    def effective_free_slots(self) -> int:
        delta = max(0, self.in_flight - self.probe_baseline_in_flight)
        return max(0, self.free_slots - delta)

    def release_dispatch(self) -> None:
        self.in_flight = max(0, self.in_flight - 1)
        if self.in_flight < self.probe_baseline_in_flight:
            freed = self.probe_baseline_in_flight - self.in_flight
            self.probe_baseline_in_flight = self.in_flight
            self.free_slots = min(max(self.max_slots, self.free_slots), self.free_slots + freed)

    def update_latency_ewma(self, sample_ms: float, *, is_rtt: bool) -> None:
        if not math.isfinite(sample_ms) or sample_ms <= 0.0:
            return
        if not is_rtt:
            # Keep compile execution duration separate from routing RTT latency so
            # proof complexity (or fast stubs) never distorts node latency ranking.
            return
        if self.has_rtt_sample:
            updated = (1.0 - _LATENCY_EWMA_ALPHA) * self.latency_ms + _LATENCY_EWMA_ALPHA * sample_ms
            self.latency_ms = max(0.1, round(updated, 1))
        else:
            self.latency_ms = max(0.1, round(sample_ms, 1))
            self.has_rtt_sample = True
            self.has_latency_sample = True


class HybridBackend:
    """Routes Lean compiles & verifications across local, SSH, and HTTP worker nodes."""

    name = "hybrid"

    @property
    def offline_check_only_verify(self) -> bool:
        return any(
            n.is_remote and ("verify" in n.tags or "default" in n.tags or not n.tags)
            for n in self._nodes
        )

    def __init__(self, cfg: FleetConfig, options: dict[str, Any] | None = None):
        self.cfg = cfg
        self.options = dict(options or {})
        self.fallback_local = _fallback_local_enabled(cfg, self.options)
        self.strict_affinity = bool(self.options.get("strict_affinity", False))
        raw_cd = self.options.get("dead_node_cooldown_sec", _DEFAULT_COOLDOWN_SEC)
        parsed_cd = _parse_finite_float(raw_cd)
        self.cooldown_sec = max(1.0, parsed_cd) if parsed_cd is not None else _DEFAULT_COOLDOWN_SEC
        self._lock = threading.Lock()
        self._state_io_lock = threading.Lock()
        self._state_file = Path(cfg.paths.hybrid_state_file)
        self._state_lock_file = self._state_file.with_name(self._state_file.name + ".lock")
        self._state_stat_key: tuple[int, int, int] | None = None
        self._pool_errors: list[str] = []
        self._nodes: list[_NodeEntry] = self._build_pool()
        self._load_persisted_state()

    def _compute_cooldown_sec(self, consecutive_failures: int) -> float:
        exp = max(0, min(int(consecutive_failures) - 1, 6))
        cap = max(self.cooldown_sec, _MAX_COOLDOWN_SEC)
        return min(cap, self.cooldown_sec * (2**exp))

    def _child_options(self) -> dict[str, Any]:
        child_opts = dict(self.options)
        # HybridBackend owns multi-node failover & fallback.
        child_opts["fallback_local"] = False
        # Never let untrusted config options bypass workspace plugin trust gating.
        if "allow_plugins" in child_opts and not self.cfg.is_trusted_for_plugins():
            child_opts.pop("allow_plugins", None)
        return child_opts

    def _fallback_options(self) -> dict[str, Any]:
        opts = dict(self.options)
        opts["fallback_local"] = False
        if "allow_plugins" in opts and not self.cfg.is_trusted_for_plugins():
            opts.pop("allow_plugins", None)
        return opts

    def _build_pool(self) -> list[_NodeEntry]:
        bcfg = self.cfg.data.get("backend") if isinstance(self.cfg.data, dict) else {}
        raw_nodes = bcfg.get("nodes") if isinstance(bcfg, dict) else None
        if raw_nodes is None:
            raw_nodes = [{"id": "local", "transport": "local", "tags": ["default"]}]
        elif not isinstance(raw_nodes, list):
            msg = sanitize_error_for_client(
                f"Malformed backend.nodes (expected list, got {type(raw_nodes).__name__})."
            )
            _LOG.warning("%s", msg)
            self._pool_errors.append(msg)
            if self.fallback_local:
                raw_nodes = [{"id": "local", "transport": "local", "tags": ["default"]}]
            else:
                return []
        elif not raw_nodes:
            if self.fallback_local:
                raw_nodes = [{"id": "local", "transport": "local", "tags": ["default"]}]
            else:
                return []

        res_cfg = self.cfg.data.get("resources") if isinstance(self.cfg.data, dict) else None
        aggressiveness = getattr(self.cfg, "aggressiveness", "balanced")
        local_budget = compute_budget(
            aggressiveness,
            overrides=res_cfg if isinstance(res_cfg, dict) else None,
        )

        entries: list[_NodeEntry] = []
        seen_ids: set[str] = set()
        for idx, raw in enumerate(raw_nodes):
            if not isinstance(raw, dict):
                msg = f"Skipping malformed backend node at index {idx}: expected dict, got {type(raw).__name__}"
                _LOG.warning("%s", msg)
                self._pool_errors.append(msg)
                continue

            raw_transport = raw.get("transport")
            if raw_transport is None or (isinstance(raw_transport, str) and not raw_transport.strip()):
                transport = "local"
            elif isinstance(raw_transport, str):
                transport = raw_transport.strip().lower()
            else:
                msg = f"Skipping backend node at index {idx}: invalid transport type {type(raw_transport).__name__}"
                _LOG.warning("%s", msg)
                self._pool_errors.append(msg)
                continue

            raw_id = raw.get("id")
            if isinstance(raw_id, str) and raw_id.strip():
                node_id = raw_id.strip()
            else:
                node_id = f"{transport}-{idx + 1}"
            if node_id in seen_ids:
                node_id = f"{node_id}-{idx + 1}"
            seen_ids.add(node_id)

            raw_tags = raw.get("tags")
            if raw_tags is None:
                tags: frozenset[str] = frozenset()
            elif isinstance(raw_tags, list):
                tags = frozenset(
                    t.strip()
                    for t in raw_tags
                    if isinstance(t, str) and t.strip()
                )
            else:
                _LOG.warning(
                    "Node %r has non-list tags (%s); treating tags as empty.",
                    node_id,
                    type(raw_tags).__name__,
                )
                tags = frozenset()

            raw_prio = raw.get("priority")
            parsed_prio = _parse_finite_float(raw_prio) if raw_prio is not None else 0.0
            if raw_prio is not None and parsed_prio is None:
                _LOG.warning("Node %r has invalid priority %r; defaulting to 0.0.", node_id, raw_prio)
            priority = parsed_prio if parsed_prio is not None else 0.0

            raw_ov = raw.get("max_slots")
            slot_ov = _parse_positive_int(raw_ov)
            if raw_ov is not None and slot_ov is None:
                _LOG.warning("Node %r has invalid max_slots %r; ignoring override.", node_id, raw_ov)

            child_opts = self._child_options()

            try:
                if transport == "local":
                    backend: Any = LocalBackend(self.cfg, options=child_opts)
                    is_remote = False
                    init_slots = slot_ov if slot_ov is not None else max(1, int(local_budget.max_concurrent_compiles))
                    init_latency = 1.0
                elif transport in ("ssh", "http"):
                    raw_ram = raw.get("ram_gb")
                    if raw_ram is None:
                        ram_gb = 32.0
                    else:
                        parsed_ram = _parse_finite_float(raw_ram)
                        if parsed_ram is None or parsed_ram <= 0.0:
                            _LOG.warning(
                                "Node %r has invalid ram_gb %r; defaulting to 32.0 GiB for initial slot sizing.",
                                node_id,
                                raw_ram,
                            )
                            ram_gb = 32.0
                        else:
                            ram_gb = parsed_ram

                    raw_node_aggr = raw.get("aggressiveness") or self.options.get("aggressiveness") or "max"
                    cand_node_aggr = raw_node_aggr.strip().lower() if isinstance(raw_node_aggr, str) else ""
                    remote_aggressiveness = (
                        cand_node_aggr if cand_node_aggr in ("quiet", "balanced", "max") else "max"
                    )
                    raw_cpus = raw.get("cores", raw.get("logical_cpus"))
                    logical_cpus = _parse_positive_int(raw_cpus)
                    init_slots = compute_remote_slots(
                        ram_gb,
                        max_slots_override=slot_ov,
                        logical_cpus=logical_cpus,
                        aggressiveness=remote_aggressiveness,
                    )
                    # Force child fallback_local=False so HybridBackend owns multi-node failover.
                    node_cfg_copy = dict(raw)
                    node_cfg_copy["fallback_local"] = False
                    if transport == "ssh":
                        backend = SSHCompileBackend(self.cfg, options=child_opts, node_cfg=node_cfg_copy)
                        init_latency = 20.0
                    else:
                        backend = HTTPCompileBackend(self.cfg, options=child_opts, node_cfg=node_cfg_copy)
                        init_latency = 15.0
                    is_remote = True
                else:
                    msg = sanitize_error_for_client(
                        f"Skipping backend node {node_id!r}: unsupported transport {transport!r} "
                        "(expected 'local', 'ssh', or 'http')."
                    )
                    _LOG.error("%s", msg)
                    self._pool_errors.append(msg)
                    continue
            except Exception as exc:
                msg = sanitize_error_for_client(f"Skipping malformed {transport!r} backend node {node_id!r}: {exc}")
                _LOG.warning("%s", msg)
                self._pool_errors.append(msg)
                continue

            entries.append(
                _NodeEntry(
                    node_id=node_id,
                    transport=transport,
                    tags=tags,
                    backend=backend,
                    is_remote=is_remote,
                    priority=priority,
                    max_slots=init_slots,
                    free_slots=init_slots,
                    latency_ms=init_latency,
                    healthy=True,
                )
            )
        return entries

    def _read_state_stat_key(self) -> tuple[int, int, int] | None:
        try:
            st = self._state_file.stat()
            return (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def _apply_state_nodes(self, nodes_map: dict[str, Any]) -> None:
        now_wall = time.time()
        max_future = max(self.cooldown_sec, _MAX_COOLDOWN_SEC) + _CLOCK_SKEW_CLAMP_SLACK_SEC
        with self._lock:
            for entry in self._nodes:
                rec = nodes_map.get(entry.node_id)
                if not isinstance(rec, dict):
                    continue
                raw_lat = rec.get("latency_ms")
                parsed_lat = _parse_finite_float(raw_lat)
                if parsed_lat is not None and parsed_lat > 0.0:
                    entry.latency_ms = round(parsed_lat, 1)
                    if isinstance(rec.get("has_latency_sample"), bool):
                        entry.has_latency_sample = rec["has_latency_sample"]
                    else:
                        entry.has_latency_sample = True
                    if isinstance(rec.get("has_rtt_sample"), bool):
                        entry.has_rtt_sample = rec["has_rtt_sample"]

                raw_fails = rec.get("consecutive_failures")
                if is_real_int(raw_fails) and raw_fails >= 0:
                    entry.consecutive_failures = int(raw_fails)

                raw_cd_until = rec.get("cooldown_until_wall")
                parsed_cd_until = _parse_finite_float(raw_cd_until)
                if parsed_cd_until is not None and parsed_cd_until > 0.0:
                    if parsed_cd_until - now_wall > max_future:
                        parsed_cd_until = now_wall + max(self.cooldown_sec, _MAX_COOLDOWN_SEC)
                    entry.cooldown_until_wall = parsed_cd_until
                    if parsed_cd_until > now_wall:
                        entry.healthy = False
                    else:
                        entry.healthy = True
                elif isinstance(rec.get("healthy"), bool) and rec["healthy"]:
                    entry.cooldown_until_wall = 0.0
                    entry.healthy = True

                raw_msg = rec.get("last_message")
                if isinstance(raw_msg, str):
                    entry.last_message = sanitize_error_for_client(raw_msg, max_len=240)

    def _read_state_dict_unlocked(self) -> dict[str, Any]:
        if is_link_or_junction(self._state_file) or is_link_or_junction(self._state_file.parent):
            _LOG.warning("Refusing to read hybrid routing state through symlink/junction: %s", self._state_file)
            return {"version": _STATE_VERSION, "nodes": {}}
        if not self._state_file.is_file():
            return {"version": _STATE_VERSION, "nodes": {}}
        try:
            raw = self._state_file.read_text(encoding="utf-8-sig")
            parsed = json.loads(raw, parse_constant=reject_json_constant)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
            _LOG.warning("Ignoring corrupt hybrid routing state %s: %s", self._state_file, exc)
            return {"version": _STATE_VERSION, "nodes": {}}
        if not isinstance(parsed, dict):
            _LOG.warning("Ignoring non-object hybrid routing state %s", self._state_file)
            return {"version": _STATE_VERSION, "nodes": {}}
        nodes = parsed.get("nodes")
        if not isinstance(nodes, dict):
            _LOG.warning("Ignoring hybrid routing state %s with invalid 'nodes' mapping", self._state_file)
            return {"version": _STATE_VERSION, "nodes": {}}
        return {"version": _STATE_VERSION, "nodes": dict(nodes)}

    def _load_persisted_state(self) -> None:
        if is_link_or_junction(self._state_file) or is_link_or_junction(self._state_file.parent):
            _LOG.warning("Skipping hybrid routing state load through symlink/junction: %s", self._state_file)
            return
        with self._state_io_lock:
            if not self._state_file.is_file():
                self._state_stat_key = None
                return
            try:
                with file_lock(self._state_lock_file, timeout_sec=_STATE_LOCK_TIMEOUT_SEC) as locked:
                    if not locked:
                        _LOG.warning("Timed out acquiring hybrid state lock %s for read.", self._state_lock_file)
                        return
                    data = self._read_state_dict_unlocked()
                    stat_key = self._read_state_stat_key()
            except (OSError, ValueError, TimeoutError) as exc:
                _LOG.warning("Could not load hybrid routing state %s: %s", self._state_file, exc)
                return
            self._apply_state_nodes(data["nodes"])
            self._state_stat_key = stat_key

    def _maybe_reload_state(self) -> None:
        with self._state_io_lock:
            cur_key = self._read_state_stat_key()
            if cur_key is None or cur_key == self._state_stat_key:
                return
        self._load_persisted_state()

    def _persist_node_state(self, node_id: str, snapshot: dict[str, Any]) -> None:
        if is_link_or_junction(self._state_file) or is_link_or_junction(self._state_file.parent):
            _LOG.warning("Refusing to write hybrid routing state through symlink/junction: %s", self._state_file)
            return
        with self._state_io_lock:
            with self._lock:
                valid_node_ids = {entry.node_id for entry in self._nodes}
            try:
                with file_lock(self._state_lock_file, timeout_sec=_STATE_LOCK_TIMEOUT_SEC) as locked:
                    if not locked:
                        _LOG.warning("Timed out acquiring hybrid state lock %s for write.", self._state_lock_file)
                        return
                    data = self._read_state_dict_unlocked()
                    if self._pool_errors:
                        # Preserve other nodes' persisted state when part of the pool failed to load.
                        nodes = {
                            nid: rec
                            for nid, rec in data["nodes"].items()
                            if isinstance(rec, dict)
                        }
                    else:
                        nodes = {
                            nid: rec
                            for nid, rec in data["nodes"].items()
                            if nid in valid_node_ids and isinstance(rec, dict)
                        }
                    nodes[node_id] = snapshot
                    data["version"] = _STATE_VERSION
                    data["nodes"] = nodes
                    atomic_write_text(
                        self._state_file,
                        json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n",
                    )
                    self._state_stat_key = self._read_state_stat_key()
            except (OSError, ValueError, TimeoutError) as exc:
                _LOG.warning("Could not persist hybrid routing state %s: %s", self._state_file, exc)

    def _snapshot_node_state_locked(self, entry: _NodeEntry) -> dict[str, Any]:
        return {
            "healthy": bool(entry.healthy),
            "consecutive_failures": int(entry.consecutive_failures),
            "cooldown_until_wall": round(float(entry.cooldown_until_wall), 3),
            "latency_ms": round(float(entry.latency_ms), 1),
            "has_latency_sample": bool(entry.has_latency_sample),
            "has_rtt_sample": bool(entry.has_rtt_sample),
            "last_message": str(entry.last_message or "")[:240],
            "updated_at": round(time.time(), 3),
        }

    def _worker_affinity(self, worker: str) -> str:
        if not worker:
            return "any"
        pool = self.cfg.worker_pool(worker)
        if not isinstance(pool, dict):
            return "any"
        aff = str(pool.get("node_affinity") or "any").strip()
        return aff or "any"

    def _matches_affinity(self, entry: _NodeEntry, affinity: str) -> bool:
        if not affinity or affinity == "any":
            return False
        return (
            affinity in entry.tags
            or affinity == entry.node_id
            or affinity == entry.transport
        )

    def _select_candidates(
        self,
        affinity: str,
        root_key: str,
        *,
        operation: str = "compile",
    ) -> list[_NodeEntry]:
        """Rank capability-eligible nodes:
        1. Matching worker `node_affinity` (if != "any")
        2. Healthy remote node with warm root affinity & free slots
        3. Healthy node with free slots, preferring remote nodes over local, then priority/latency/headroom
        4. Remaining non-cooldown healthy nodes (overflow when all slots are busy)
        """
        self._maybe_reload_state()
        now_wall = time.time()
        max_future = max(self.cooldown_sec, _MAX_COOLDOWN_SEC) + _CLOCK_SKEW_CLAMP_SLACK_SEC
        with self._lock:
            active: list[_NodeEntry] = []
            for entry in self._nodes:
                if not _node_allows_operation(entry, operation):
                    continue
                if entry.cooldown_until_wall > now_wall:
                    if entry.cooldown_until_wall - now_wall > max_future:
                        entry.cooldown_until_wall = now_wall + max(self.cooldown_sec, _MAX_COOLDOWN_SEC)
                    continue
                if entry.cooldown_until_wall > 0.0 and entry.cooldown_until_wall <= now_wall:
                    if entry.probe_in_flight:
                        continue
                    active.append(entry)
                    continue
                if entry.healthy:
                    active.append(entry)

            ordered: list[_NodeEntry] = []
            seen: set[str] = set()

            def _add(nodes: list[_NodeEntry]) -> None:
                for n in nodes:
                    if n.node_id not in seen:
                        seen.add(n.node_id)
                        ordered.append(n)

            has_explicit_affinity = bool(affinity and affinity != "any")
            if has_explicit_affinity:
                matched_free = sorted(
                    [n for n in active if self._matches_affinity(n, affinity) and n.effective_free_slots() > 0],
                    key=lambda n: (
                        root_key not in n.warm_roots,
                        n.priority,
                        n.latency_ms,
                        -n.effective_free_slots(),
                        not n.is_remote,
                    ),
                )
                matched_busy = sorted(
                    [n for n in active if self._matches_affinity(n, affinity) and n.effective_free_slots() <= 0],
                    key=lambda n: (root_key not in n.warm_roots, n.priority, n.latency_ms, not n.is_remote),
                )
                _add(matched_free)
                _add(matched_busy)
                if self.strict_affinity:
                    return ordered

            # Tier 2: healthy remote node with warm root affinity & free slots
            warm_remote = sorted(
                [
                    n
                    for n in active
                    if n.is_remote and n.effective_free_slots() > 0 and root_key in n.warm_roots
                ],
                key=lambda n: (n.priority, n.latency_ms, -n.effective_free_slots(), -n.warm_roots[root_key]),
            )
            _add(warm_remote)

            # Tier 3: healthy nodes with free slots; prefer remote nodes over local
            free_nodes = sorted(
                [n for n in active if n.effective_free_slots() > 0],
                key=lambda n: (not n.is_remote, n.priority, n.latency_ms, -n.effective_free_slots()),
            )
            _add(free_nodes)

            # Overflow: remaining healthy non-cooldown nodes (all slots busy)
            remaining = sorted(
                active,
                key=lambda n: (not n.is_remote, n.priority, n.latency_ms),
            )
            _add(remaining)
            return ordered

    def _begin_dispatch(self, entry: _NodeEntry) -> tuple[bool, bool]:
        """Atomically reserve an in-flight slot and single-flight half-open probe flag if cooling elapsed."""
        now_wall = time.time()
        with self._lock:
            if entry.cooldown_until_wall > now_wall:
                return False, False
            claimed_probe = False
            if entry.cooldown_until_wall > 0.0:
                if entry.probe_in_flight:
                    return False, False
                entry.probe_in_flight = True
                claimed_probe = True
            elif not entry.healthy:
                return False, False
            entry.in_flight += 1
            return True, claimed_probe

    def _end_dispatch(self, entry: _NodeEntry, claimed_probe: bool) -> None:
        with self._lock:
            entry.release_dispatch()
            if claimed_probe:
                entry.probe_in_flight = False

    def _mark_success(
        self,
        entry: _NodeEntry,
        root_key: str,
        elapsed_ms: float,
        *,
        record_warm: bool = True,
    ) -> None:
        with self._lock:
            was_degraded = (not entry.healthy) or entry.consecutive_failures > 0 or entry.cooldown_until_wall > 0.0
            entry.healthy = True
            entry.consecutive_failures = 0
            entry.cooldown_until_wall = 0.0
            if record_warm:
                entry.record_warm_root(root_key)
                entry.update_latency_ewma(elapsed_ms, is_rtt=False)
            # Only write state when health/cooldown actually changed.
            snap = self._snapshot_node_state_locked(entry) if was_degraded else None
        if snap is not None:
            self._persist_node_state(entry.node_id, snap)

    def _mark_dead(self, entry: _NodeEntry, reason: str) -> None:
        clean_reason = sanitize_error_for_client(reason, max_len=240)
        with self._lock:
            entry.consecutive_failures += 1
            entry.healthy = False
            entry.cooldown_until_wall = time.time() + self._compute_cooldown_sec(entry.consecutive_failures)
            entry.last_message = clean_reason
            snap = self._snapshot_node_state_locked(entry)
        self._persist_node_state(entry.node_id, snap)

    def _execute(
        self,
        *,
        operation: str,
        req: CompileRequest | VerifyRequest,
        affinity: str,
        root_key: str,
    ) -> CompileResult | VerifyResult:
        t0 = time.monotonic()
        candidates = self._select_candidates(affinity, root_key, operation=operation)
        tried_local = False
        last_err = ""
        last_skip_res: CompileResult | VerifyResult | None = None

        for entry in candidates:
            if not entry.is_remote:
                if not has_functional_local_lake(req.fc_dir):
                    continue
                tried_local = True
            ok_start, claimed_probe = self._begin_dispatch(entry)
            if not ok_start:
                continue
            call_t0 = time.monotonic()
            try:
                res = entry.backend.compile(req) if operation == "compile" else entry.backend.verify(req)
            except Exception as exc:
                safe_exc = sanitize_error_for_client(exc, max_len=200)
                self._mark_dead(entry, f"exception: {safe_exc}")
                last_err = f"{entry.node_id}: {safe_exc}"
                continue
            finally:
                self._end_dispatch(entry, claimed_probe)

            action = _classify_failover(res)
            if action == "dead":
                out_msg = sanitize_error_for_client(getattr(res, "output", "") or "", max_len=200)
                self._mark_dead(entry, out_msg or f"exit {getattr(res, 'exit_code', '')}")
                last_err = out_msg or f"{entry.node_id}: exit {getattr(res, 'exit_code', '')}"
                continue
            if action == "skip":
                last_skip_res = _with_node_id(res, entry.node_id, via_backend=self.name)
                last_err = sanitize_error_for_client(getattr(res, "output", "") or "", max_len=240)
                continue

            rc = int(getattr(res, "exit_code", 1))
            out_msg = str(getattr(res, "output", "") or "")
            if rc == 0:
                self._mark_success(entry, root_key, (time.monotonic() - call_t0) * 1000.0, record_warm=True)
            elif not _PERMANENT_HTTP_FAIL_RE.search(out_msg):
                # Node executed normally (proof failure / non-4xx error); clear half-open state without warming.
                self._mark_success(entry, root_key, 0.0, record_warm=False)
            return _with_node_id(res, entry.node_id, via_backend=self.name)

        with self._lock:
            has_local_node = any(not n.is_remote for n in self._nodes)
        allow_strict_block = self.strict_affinity and bool(affinity and affinity != "any")
        if (
            self.fallback_local
            and not tried_local
            and not has_local_node
            and not allow_strict_block
            and has_functional_local_lake(req.fc_dir)
        ):
            local_be = LocalBackend(self.cfg, options=self._fallback_options())
            res = local_be.compile(req) if operation == "compile" else local_be.verify(req)
            return _with_node_id(res, "local", via_backend=self.name, fallback_from=self.name)

        if last_skip_res is not None:
            return last_skip_res

        detail = sanitize_error_for_client(last_err.strip(), max_len=240)
        if not detail and self._pool_errors:
            detail = sanitize_error_for_client("; ".join(self._pool_errors), max_len=240)
        msg = f"REMOTE_UNAVAILABLE (hybrid): no healthy nodes available. {detail}".strip()
        elapsed = round(time.monotonic() - t0, 2)
        if operation == "compile":
            return CompileResult(
                exit_code=75,
                elapsed_sec=elapsed,
                wait_sec=0.0,
                output=msg,
                diagnostics=[],
                backend_name=self.name,
                node_id="none",
                via_backend=self.name,
            )
        return VerifyResult(
            exit_code=75,
            elapsed_sec=elapsed,
            wait_sec=0.0,
            output=msg,
            backend_name=self.name,
            node_id="none",
            via_backend=self.name,
        )

    def compile(self, req: CompileRequest) -> CompileResult:
        affinity = self._worker_affinity(req.worker)
        root_key = _extract_root_key(req.file_path)
        return self._execute(operation="compile", req=req, affinity=affinity, root_key=root_key)  # type: ignore[return-value]

    def verify(self, req: VerifyRequest) -> VerifyResult:
        affinity = str(self.options.get("verify_node_affinity") or "any").strip() or "any"
        root_key = _extract_root_key(req.problem_id)
        return self._execute(operation="verify", req=req, affinity=affinity, root_key=root_key)  # type: ignore[return-value]

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        return LocalBackend(self.cfg, options=self._fallback_options()).refresh_queues(req)

    def _probe_node(
        self,
        entry: _NodeEntry,
        *,
        timeout_sec: float | None = None,
        mutate_state: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            pre_in_flight = entry.in_flight
        now_mono = time.monotonic()
        try:
            if timeout_sec is not None:
                try:
                    h: BackendHealth = entry.backend.health_check(timeout_sec=timeout_sec)
                except TypeError:
                    h = entry.backend.health_check()
            else:
                h = entry.backend.health_check()
            node_info = dict(h.nodes[0]) if h.nodes else {}
            ok = bool(h.ok)
            lat = round(float(h.latency_ms), 1)
            max_slots = int(node_info.get("max_slots", h.total_slots))
            free_slots = int(node_info.get("free_slots", h.free_slots))
            msg = sanitize_error_for_client(node_info.get("message") or h.message, max_len=240)
        except Exception as exc:
            ok = False
            lat = 0.0
            max_slots = 0
            free_slots = 0
            msg = sanitize_error_for_client(f"health probe error: {exc}", max_len=240)
            node_info = {}

        saturated = bool(node_info.get("saturated") or node_info.get("busy"))
        maint = bool(node_info.get("maintenance"))
        now_wall = time.time()
        snap: dict[str, Any] | None = None
        with self._lock:
            entry.last_health_at = now_mono
            entry.max_slots = max(0, max_slots)
            entry.last_message = msg[:240]
            if ok:
                if lat > 0.0:
                    entry.update_latency_ewma(lat, is_rtt=True)
                entry.free_slots = max(0, free_slots)
                entry.probe_baseline_in_flight = min(pre_in_flight, entry.in_flight)
                was_degraded = (not entry.healthy) or entry.consecutive_failures > 0 or entry.cooldown_until_wall > 0.0
                entry.healthy = True
                entry.consecutive_failures = 0
                entry.cooldown_until_wall = 0.0
                if mutate_state and was_degraded:
                    snap = self._snapshot_node_state_locked(entry)
            elif saturated and not maint:
                # Active saturation is not a node failure; never increment cooldowns.
                entry.free_slots = 0
                entry.probe_baseline_in_flight = min(pre_in_flight, entry.in_flight)
            else:
                entry.free_slots = 0
                entry.probe_baseline_in_flight = 0
                if mutate_state:
                    entry.healthy = False
                    entry.consecutive_failures += 1
                    entry.cooldown_until_wall = now_wall + self._compute_cooldown_sec(entry.consecutive_failures)
                    snap = self._snapshot_node_state_locked(entry)
            cd_rem = round(max(0.0, entry.cooldown_until_wall - now_wall), 1)
            warm_cnt = len(entry.warm_roots)
            reported_lat = entry.latency_ms if lat <= 0.0 else lat

        if snap is not None:
            self._persist_node_state(entry.node_id, snap)

        merged = dict(node_info)
        merged.update(
            {
                "id": entry.node_id,
                "transport": entry.transport,
                "tags": sorted(entry.tags),
                "ok": ok,
                "max_slots": max_slots,
                "free_slots": free_slots if ok else 0,
                "latency_ms": reported_lat,
                "message": msg,
                "cooldown_remaining_sec": cd_rem,
                "warm_roots_count": warm_cnt,
            }
        )
        return merged

    def health_check(
        self,
        *,
        timeout_sec: float | None = None,
        mutate_state: bool = False,
    ) -> BackendHealth:
        t0 = time.monotonic()
        eff_timeout: float | None = None
        if timeout_sec is not None and not isinstance(timeout_sec, bool):
            parsed_t = _parse_finite_float(timeout_sec)
            if parsed_t is not None and parsed_t > 0.0:
                eff_timeout = max(0.1, parsed_t)

        nodes_snapshot = list(self._nodes)
        if not nodes_snapshot:
            extra = (
                f": {sanitize_error_for_client('; '.join(self._pool_errors), max_len=240)}"
                if self._pool_errors
                else ""
            )
            return BackendHealth(
                ok=False,
                backend_name=self.name,
                message=f"hybrid backend has no configured nodes{extra}",
                latency_ms=0.0,
                total_slots=0,
                free_slots=0,
                nodes=[],
            )

        max_workers = min(16, max(1, len(nodes_snapshot)))
        pool = ThreadPoolExecutor(max_workers=max_workers)
        try:
            fut_map = {
                pool.submit(
                    self._probe_node,
                    entry,
                    timeout_sec=eff_timeout,
                    mutate_state=mutate_state,
                ): entry
                for entry in nodes_snapshot
            }
            if eff_timeout is not None:
                done, not_done = futures_wait(fut_map.keys(), timeout=eff_timeout)
            else:
                done, not_done = futures_wait(fut_map.keys())
            results: list[dict[str, Any]] = []
            for fut, entry in fut_map.items():
                if fut in done:
                    try:
                        results.append(fut.result())
                    except Exception as exc:
                        results.append(
                            {
                                "id": entry.node_id,
                                "transport": entry.transport,
                                "tags": sorted(entry.tags),
                                "ok": False,
                                "max_slots": 0,
                                "free_slots": 0,
                                "latency_ms": 0.0,
                                "message": sanitize_error_for_client(f"health probe error: {exc}", max_len=240),
                            }
                        )
                else:
                    results.append(
                        {
                            "id": entry.node_id,
                            "transport": entry.transport,
                            "tags": sorted(entry.tags),
                            "ok": False,
                            "max_slots": 0,
                            "free_slots": 0,
                            "latency_ms": round((time.monotonic() - t0) * 1000.0, 1),
                            "message": f"health probe timed out after {eff_timeout:.1f}s",
                            "timed_out": True,
                        }
                    )
        finally:
            pool.shutdown(wait=(eff_timeout is None), cancel_futures=True)

        healthy_nodes = [r for r in results if r.get("ok")]
        total_slots = sum(int(r.get("max_slots") or 0) for r in healthy_nodes)
        free_slots = sum(int(r.get("free_slots") or 0) for r in healthy_nodes)
        overall_ok = len(healthy_nodes) >= 1
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)

        if overall_ok:
            state = "ready" if len(healthy_nodes) == len(results) else "degraded"
            msg = (
                f"hybrid {state}: {len(healthy_nodes)}/{len(results)} node(s) healthy "
                f"({free_slots}/{total_slots} slots free)"
            )
        else:
            msg = f"hybrid unavailable: 0/{len(results)} node(s) healthy"

        return BackendHealth(
            ok=overall_ok,
            backend_name=self.name,
            message=msg,
            latency_ms=elapsed_ms,
            total_slots=total_slots,
            free_slots=free_slots,
            nodes=results,
        )

    def status(self) -> dict[str, Any]:
        return self.health_check().to_dict()
