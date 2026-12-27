"""Hybrid multi-node compile & verification router (`HybridBackend`) with warm affinity & cooldowns."""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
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
from ..config import FleetConfig
from . import (
    _extract_root_key,
    _fallback_local_enabled,
    compute_remote_slots,
    has_functional_local_lake,
)
from .http_worker import HTTPCompileBackend
from .ssh_offload import SSHCompileBackend

_DEFAULT_COOLDOWN_SEC = 60.0
_MAX_WARM_ROOTS_PER_NODE = 64


@dataclass
class _NodeEntry:
    node_id: str
    transport: str
    tags: frozenset[str]
    backend: Any
    is_remote: bool
    max_slots: int = 1
    free_slots: int = 1
    in_flight: int = 0
    latency_ms: float = 10.0
    healthy: bool = True
    consecutive_failures: int = 0
    cooldown_until: float = 0.0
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
        return max(0, self.free_slots - self.in_flight)


class HybridBackend:
    """Routes Lean compiles & verifications across local, SSH, and HTTP worker nodes."""

    name = "hybrid"

    def __init__(self, cfg: FleetConfig, options: dict[str, Any] | None = None):
        self.cfg = cfg
        self.options = dict(options or {})
        self.fallback_local = _fallback_local_enabled(cfg, self.options)
        raw_cd = self.options.get("dead_node_cooldown_sec", _DEFAULT_COOLDOWN_SEC)
        try:
            self.cooldown_sec = max(1.0, float(raw_cd))
        except (TypeError, ValueError):
            self.cooldown_sec = _DEFAULT_COOLDOWN_SEC
        self._lock = threading.Lock()
        self._nodes: list[_NodeEntry] = self._build_pool()

    def _build_pool(self) -> list[_NodeEntry]:
        bcfg = self.cfg.data.get("backend") if isinstance(self.cfg.data, dict) else {}
        raw_nodes = bcfg.get("nodes") if isinstance(bcfg, dict) else None
        if raw_nodes is None or not isinstance(raw_nodes, list):
            raw_nodes = [{"id": "local", "transport": "local", "tags": ["default"]}]
        elif not raw_nodes:
            if self.fallback_local:
                raw_nodes = [{"id": "local", "transport": "local", "tags": ["default"]}]
            else:
                return []

        entries: list[_NodeEntry] = []
        seen_ids: set[str] = set()
        for idx, raw in enumerate(raw_nodes):
            if not isinstance(raw, dict):
                continue
            transport = str(raw.get("transport") or "local").strip().lower()
            node_id = str(raw.get("id") or f"{transport}-{idx + 1}").strip()
            if node_id in seen_ids:
                node_id = f"{node_id}-{idx + 1}"
            seen_ids.add(node_id)

            raw_tags = raw.get("tags")
            tags = frozenset(str(t).strip() for t in raw_tags if str(t).strip()) if isinstance(raw_tags, list) else frozenset()

            child_opts = dict(self.options)
            child_opts["fallback_local"] = False  # HybridBackend owns multi-node failover & fallback

            if transport == "local":
                backend: Any = LocalBackend(self.cfg, options=child_opts)
                is_remote = False
                init_slots = max(1, int(raw.get("max_slots") or 1))
                init_latency = 1.0
            elif transport == "ssh":
                backend = SSHCompileBackend(self.cfg, options=child_opts, node_cfg=raw)
                is_remote = True
                ram_gb = float(raw.get("ram_gb") or 32.0)
                ov = raw.get("max_slots")
                init_slots = compute_remote_slots(ram_gb, max_slots_override=int(ov) if isinstance(ov, int) and not isinstance(ov, bool) and ov > 0 else None)
                init_latency = 20.0
            elif transport == "http":
                backend = HTTPCompileBackend(self.cfg, options=child_opts, node_cfg=raw)
                is_remote = True
                ram_gb = float(raw.get("ram_gb") or 32.0)
                ov = raw.get("max_slots")
                init_slots = compute_remote_slots(ram_gb, max_slots_override=int(ov) if isinstance(ov, int) and not isinstance(ov, bool) and ov > 0 else None)
                init_latency = 15.0
            else:
                continue

            entries.append(
                _NodeEntry(
                    node_id=node_id,
                    transport=transport,
                    tags=tags,
                    backend=backend,
                    is_remote=is_remote,
                    max_slots=init_slots,
                    free_slots=init_slots,
                    latency_ms=init_latency,
                    healthy=True,
                )
            )
        return entries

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

    def _select_candidates(self, affinity: str, root_key: str) -> list[_NodeEntry]:
        """Rank candidate nodes by:
        1. Matching worker `node_affinity` tag (if != "any")
        2. Healthy remote node with warm root affinity & free slots
        3. Lowest-latency healthy node with free slots
        4. Remaining non-cooldown healthy nodes (overflow)
        """
        now = time.monotonic()
        with self._lock:
            active: list[_NodeEntry] = []
            for entry in self._nodes:
                if entry.cooldown_until > now:
                    continue
                if entry.cooldown_until > 0.0 and entry.cooldown_until <= now:
                    # Cooldown elapsed: allow half-open retry probe
                    entry.healthy = True
                    entry.cooldown_until = 0.0
                if entry.healthy:
                    active.append(entry)

            ordered: list[_NodeEntry] = []
            seen: set[str] = set()

            def _add(nodes: list[_NodeEntry]) -> None:
                for n in nodes:
                    if n.node_id not in seen:
                        seen.add(n.node_id)
                        ordered.append(n)

            # Tier 1: matching worker node_affinity tag (if != "any")
            if affinity and affinity != "any":
                matched_free = sorted(
                    [n for n in active if self._matches_affinity(n, affinity) and n.effective_free_slots() > 0],
                    key=lambda n: (root_key not in n.warm_roots, n.latency_ms, not n.is_remote),
                )
                matched_busy = sorted(
                    [n for n in active if self._matches_affinity(n, affinity) and n.effective_free_slots() <= 0],
                    key=lambda n: (root_key not in n.warm_roots, n.latency_ms),
                )
                _add(matched_free)
                _add(matched_busy)

            # Tier 2: healthy remote node with warm root affinity & free slots
            warm_remote = sorted(
                [
                    n
                    for n in active
                    if n.is_remote and n.effective_free_slots() > 0 and root_key in n.warm_roots
                ],
                key=lambda n: (n.latency_ms, -n.warm_roots[root_key]),
            )
            _add(warm_remote)

            # Tier 3: lowest-latency healthy node with free slots
            low_lat_free = sorted(
                [n for n in active if n.effective_free_slots() > 0],
                key=lambda n: (n.latency_ms, not n.is_remote),
            )
            _add(low_lat_free)

            # Overflow: remaining healthy non-cooldown nodes (all slots busy)
            remaining = sorted(active, key=lambda n: (n.latency_ms, not n.is_remote))
            _add(remaining)
            return ordered

    def _mark_success(self, entry: _NodeEntry, root_key: str, elapsed_ms: float) -> None:
        with self._lock:
            entry.healthy = True
            entry.consecutive_failures = 0
            entry.cooldown_until = 0.0
            entry.record_warm_root(root_key)
            if elapsed_ms > 0 and entry.last_health_at == 0.0:
                entry.latency_ms = round(min(entry.latency_ms, elapsed_ms), 1)

    def _mark_dead(self, entry: _NodeEntry, reason: str) -> None:
        with self._lock:
            entry.consecutive_failures += 1
            entry.healthy = False
            entry.cooldown_until = time.monotonic() + self.cooldown_sec
            entry.last_message = reason

    def compile(self, req: CompileRequest) -> CompileResult:
        t0 = time.monotonic()
        affinity = self._worker_affinity(req.worker)
        root_key = _extract_root_key(req.file_path)
        candidates = self._select_candidates(affinity, root_key)
        tried_local = False
        last_err = ""

        for entry in candidates:
            if not entry.is_remote:
                if not has_functional_local_lake(req.fc_dir):
                    continue
                tried_local = True
            with self._lock:
                entry.in_flight += 1
            call_t0 = time.monotonic()
            try:
                res = entry.backend.compile(req)
            except Exception as exc:
                self._mark_dead(entry, f"exception: {exc}")
                last_err = f"{entry.node_id}: {exc}"
                continue
            finally:
                with self._lock:
                    entry.in_flight = max(0, entry.in_flight - 1)

            if res.exit_code == 75 and "REMOTE_UNAVAILABLE" in (res.output or ""):
                self._mark_dead(entry, res.output[:200])
                last_err = res.output
                continue

            self._mark_success(entry, root_key, (time.monotonic() - call_t0) * 1000.0)
            res.node_id = entry.node_id
            return res

        # Tier 4: local fallback if enabled and functional local lake exists
        if self.fallback_local and not tried_local and has_functional_local_lake(req.fc_dir):
            res = LocalBackend(self.cfg).compile(req)
            res.node_id = "local"
            return res

        return CompileResult(
            exit_code=75,
            elapsed_sec=round(time.monotonic() - t0, 2),
            wait_sec=0.0,
            output=f"REMOTE_UNAVAILABLE (hybrid): no healthy nodes available. {last_err}".strip(),
            diagnostics=[],
            backend_name=self.name,
            node_id="none",
        )

    def verify(self, req: VerifyRequest) -> VerifyResult:
        t0 = time.monotonic()
        affinity = str(self.options.get("verify_node_affinity") or "any").strip() or "any"
        root_key = _extract_root_key(req.problem_id)
        candidates = self._select_candidates(affinity, root_key)
        tried_local = False
        last_err = ""

        for entry in candidates:
            if not entry.is_remote:
                if not has_functional_local_lake(req.fc_dir):
                    continue
                tried_local = True
            with self._lock:
                entry.in_flight += 1
            call_t0 = time.monotonic()
            try:
                res = entry.backend.verify(req)
            except Exception as exc:
                self._mark_dead(entry, f"exception: {exc}")
                last_err = f"{entry.node_id}: {exc}"
                continue
            finally:
                with self._lock:
                    entry.in_flight = max(0, entry.in_flight - 1)

            if res.exit_code == 75 and "REMOTE_UNAVAILABLE" in (res.output or ""):
                self._mark_dead(entry, res.output[:200])
                last_err = res.output
                continue

            self._mark_success(entry, root_key, (time.monotonic() - call_t0) * 1000.0)
            res.node_id = entry.node_id
            return res

        if self.fallback_local and not tried_local and has_functional_local_lake(req.fc_dir):
            res = LocalBackend(self.cfg).verify(req)
            res.node_id = "local"
            return res

        return VerifyResult(
            exit_code=75,
            elapsed_sec=round(time.monotonic() - t0, 2),
            wait_sec=0.0,
            output=f"REMOTE_UNAVAILABLE (hybrid): no healthy nodes available. {last_err}".strip(),
            backend_name=self.name,
            node_id="none",
        )

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        return LocalBackend(self.cfg).refresh_queues(req)

    def _probe_node(self, entry: _NodeEntry) -> dict[str, Any]:
        now = time.monotonic()
        try:
            h: BackendHealth = entry.backend.health_check()
            node_info = dict(h.nodes[0]) if h.nodes else {}
            ok = bool(h.ok)
            lat = round(float(h.latency_ms), 1)
            max_slots = int(node_info.get("max_slots", h.total_slots))
            free_slots = int(node_info.get("free_slots", h.free_slots))
            msg = str(node_info.get("message") or h.message)
        except Exception as exc:
            ok = False
            lat = 0.0
            max_slots = 0
            free_slots = 0
            msg = f"health probe error: {exc}"
            node_info = {}

        with self._lock:
            entry.last_health_at = now
            entry.latency_ms = lat if lat > 0 else entry.latency_ms
            entry.max_slots = max(0, max_slots)
            entry.free_slots = max(0, free_slots)
            entry.last_message = msg
            if ok:
                entry.healthy = True
                entry.consecutive_failures = 0
                entry.cooldown_until = 0.0
            else:
                entry.healthy = False
                entry.consecutive_failures += 1
                entry.cooldown_until = now + self.cooldown_sec
            cd_rem = round(max(0.0, entry.cooldown_until - now), 1)
            warm_cnt = len(entry.warm_roots)

        merged = dict(node_info)
        merged.update(
            {
                "id": entry.node_id,
                "transport": entry.transport,
                "tags": sorted(entry.tags),
                "ok": ok,
                "max_slots": max_slots,
                "free_slots": free_slots if ok else 0,
                "latency_ms": lat,
                "message": msg,
                "cooldown_remaining_sec": cd_rem,
                "warm_roots_count": warm_cnt,
            }
        )
        return merged

    def health_check(self) -> BackendHealth:
        t0 = time.monotonic()
        nodes_snapshot = list(self._nodes)
        if not nodes_snapshot:
            return BackendHealth(
                ok=False,
                backend_name=self.name,
                message="hybrid backend has no configured nodes",
                latency_ms=0.0,
                total_slots=0,
                free_slots=0,
                nodes=[],
            )

        max_workers = min(16, max(1, len(nodes_snapshot)))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            results = list(pool.map(self._probe_node, nodes_snapshot))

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
