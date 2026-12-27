"""Backend Provider interface for single-system local execution & v1 compile-only remote offload add-ons.

In v1, a custom `ComputeBackend` plugin offloads Lean 4 compilation (`compile`, including prerequisite
`.olean` builds from `stage`) via `fleet.config.json`:
    "backend": { "provider": "my_addon.ssh_backend:SSHBackend", "options": { ... } }
while proof verification (`oma.sh submit`), `.oma/batch/` queues, and submission credentials remain local.
"""
from __future__ import annotations

import importlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .config import FleetConfig, atomic_write_bytes, normalize_worker_id
from .resources import (
    CompileSlotGate,
    ResourceBudget,
    compute_budget,
    run_managed_subprocess,
)


@dataclass
class CompileRequest:
    worker: str
    file_path: Path
    fc_dir: Path
    oma_dir: Path
    max_heartbeats: int = 0
    timeout_sec: int = 600
    olean_out: Path | None = None
    extra_args: tuple[str, ...] = ()
    prerequisites: tuple[Path, ...] = ()


@dataclass
class CompileResult:
    exit_code: int
    elapsed_sec: float
    wait_sec: float
    output: str
    diagnostics: list[str] = field(default_factory=list)
    backend_name: str = "local"
    node_id: str = "local"


@dataclass
class VerifyRequest:
    submitter_name: str
    problem_id: str
    proof_path: Path
    oma_dir: Path
    fc_dir: Path
    timeout_sec: int = 1800
    check_only: bool = False


@dataclass
class VerifyResult:
    exit_code: int
    elapsed_sec: float
    wait_sec: float
    output: str
    backend_name: str = "local"
    node_id: str = "local"
    transfer_batch: dict[str, Any] | None = None


@dataclass
class BackendHealth:
    ok: bool
    backend_name: str
    message: str
    latency_ms: float = 0.0
    total_slots: int = 0
    free_slots: int = 0
    nodes: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "backend_name": self.backend_name,
            "message": self.message,
            "latency_ms": round(self.latency_ms, 1),
            "total_slots": self.total_slots,
            "free_slots": self.free_slots,
            "nodes": list(self.nodes),
        }


@dataclass
class QueueRefreshRequest:
    kinds: tuple[str, ...] = ("tree", "root")
    max_depth: int = 2
    ours_done: frozenset[str] = field(default_factory=frozenset)


@dataclass
class QueueRefreshResult:
    tree_counts: dict[str, int] = field(default_factory=dict)
    root_counts: dict[str, int] = field(default_factory=dict)
    elapsed_sec: float = 0.0
    backend_name: str = "local"


@runtime_checkable
class ComputeBackend(Protocol):
    """Extension seam for local execution and v1 compile-only remote offload plugins."""

    name: str

    def compile(self, req: CompileRequest) -> CompileResult:
        """Compile a Lean 4 proof or prerequisite `.olean` and return exit code + diagnostics."""
        ...

    def verify(self, req: VerifyRequest) -> VerifyResult:
        """Run upstream `oma.sh check` (when check_only=True) or `oma.sh submit` locally."""
        ...

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        """Refresh the shared tree and/or root discovery queues."""
        ...


_DIAG_RE = re.compile(r":\d+:\d+:\s*(?:error|warning):")


def _extract_diagnostics(output: str) -> list[str]:
    return [line for line in output.splitlines() if _DIAG_RE.search(line)]


def _reject_non_finite_json(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not allowed: {val}")


class LocalBackend:
    """Default single-system ComputeBackend with closed-loop RAM/CPU admission & process-tree cleanup."""

    name = "local"

    def __init__(self, cfg: FleetConfig, options: dict[str, Any] | None = None):
        self.cfg = cfg
        self.options = options or {}
        self._cfg_stat_key: tuple[int, int] | None = self._read_cfg_stat_key()
        self._cfg_mtime: float = self._read_cfg_mtime()

    def _read_cfg_stat_key(self) -> tuple[int, int] | None:
        cfg_path = getattr(self.cfg, "config_path", None)
        if cfg_path is None:
            return None
        try:
            if not cfg_path.is_file():
                return None
            st = cfg_path.stat()
            return (int(st.st_mtime_ns), int(st.st_size))
        except (OSError, AttributeError, TypeError, ValueError):
            return None

    def _read_cfg_mtime(self) -> float:
        cfg_path = getattr(self.cfg, "config_path", None)
        if cfg_path is None:
            return 0.0
        try:
            return cfg_path.stat().st_mtime if cfg_path.is_file() else 0.0
        except (OSError, AttributeError, TypeError):
            return 0.0

    def _maybe_reload_config(self) -> None:
        """Reload fleet.config.json dynamically when modified on disk (e.g., live aggressiveness tuning).

        Delegates to `self.cfg.reload_if_changed()` when available so custom backends instantiating
        `LocalBackend(self.cfg).verify(req)` still detect disk edits via `self.cfg`'s stat key.
        Temporarily corrupt JSON never clobbers in-memory config state.
        """
        reload_fn = getattr(self.cfg, "reload_if_changed", None)
        if callable(reload_fn):
            try:
                reload_fn()
            except Exception:
                pass
            return

        # Fallback for mock configs or FleetConfig instances lacking reload_if_changed()
        stat_key = self._read_cfg_stat_key()
        if stat_key is not None and stat_key != self._cfg_stat_key:
            try:
                cfg_path = self.cfg.config_path
                raw = json.loads(
                    cfg_path.read_text(encoding="utf-8"),
                    parse_constant=_reject_non_finite_json,
                )
                if not isinstance(raw, dict):
                    return
                reloaded = FleetConfig(raw, cfg_path)
                self.cfg.data = reloaded.data
                self._cfg_stat_key = stat_key
                self._cfg_mtime = self._read_cfg_mtime()
            except Exception:
                pass

    def _budget(self) -> ResourceBudget:
        self._maybe_reload_config()
        return compute_budget(self.cfg.aggressiveness, overrides=self.cfg.data.get("resources"))

    def compile(self, req: CompileRequest) -> CompileResult:
        if not req.fc_dir.is_dir():
            return CompileResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: formal-conjectures checkout not found at {req.fc_dir}. Run `lts-fleet init`.",
                diagnostics=[],
                backend_name=self.name,
            )

        budget = self._budget()
        norm_w = normalize_worker_id(req.worker)
        gate = CompileSlotGate(
            self.cfg,
            budget=budget,
            label=f"compile:{norm_w}",
            priority="interactive",
            worker=norm_w,
        )
        try:
            wait_sec = gate.acquire()
        except TimeoutError as exc:
            return CompileResult(
                exit_code=124,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"SLOT_WAIT_TIMEOUT: {exc}",
                diagnostics=[],
                backend_name=self.name,
            )

        t0 = time.monotonic()
        tmp_ol: Path | None = None
        try:
            env = self.cfg.resolve_elan_env()
            env["LEAN_NUM_THREADS"] = str(budget.lean_threads)
            lake_bin = self.cfg.resolve_lake(env)
            if not lake_bin:
                return CompileResult(
                    exit_code=127,
                    elapsed_sec=0.0,
                    wait_sec=wait_sec,
                    output="ERROR: `lake` binary not found in PATH or configured elan_home. Run `lts-fleet doctor`.",
                    diagnostics=[],
                    backend_name=self.name,
                )

            cmd = [
                lake_bin,
                "env",
                "lean",
                "-j",
                str(budget.lean_threads),
                "-M",
                str(budget.lean_memory_mb),
            ]
            if req.max_heartbeats > 0:
                cmd.append(f"-DmaxHeartbeats={req.max_heartbeats}")
            if req.extra_args:
                cmd.extend(req.extra_args)
            if req.olean_out is not None:
                req.olean_out.parent.mkdir(parents=True, exist_ok=True)
                tmp_ol = req.olean_out.parent / f".{req.olean_out.name}.{os.getpid()}.{time.time_ns()}.tmp"
                cmd.extend(["-o", str(tmp_ol)])
            cmd.append(str(req.file_path))

            try:
                proc = run_managed_subprocess(
                    cmd,
                    cwd=req.fc_dir,
                    env=env,
                    timeout=req.timeout_sec,
                    budget=budget,
                )
                out = (proc.stdout + "\n" + proc.stderr).strip()
                rc = proc.returncode
                if proc.timed_out:
                    out = f"COMPILE_TIMEOUT: exceeded {req.timeout_sec}s\n{out}".strip()
                elif rc == 0 and tmp_ol is not None and req.olean_out is not None:
                    if tmp_ol.is_file() and tmp_ol.stat().st_size > 0:
                        tmp_ol.replace(req.olean_out)
                        tmp_ol = None
                    else:
                        rc = 1
                        out = f"ERROR: Lean exited 0 but produced empty .olean for {req.olean_out.name}\n{out}".strip()
            except FileNotFoundError:
                out = f"ERROR: `{lake_bin}` binary could not be executed. Run `lts-fleet doctor`."
                rc = 127
        finally:
            if tmp_ol is not None:
                tmp_ol.unlink(missing_ok=True)
            gate.release()

        elapsed = round(time.monotonic() - t0, 2)
        return CompileResult(
            exit_code=rc,
            elapsed_sec=elapsed,
            wait_sec=wait_sec,
            output=out,
            diagnostics=_extract_diagnostics(out),
            backend_name=self.name,
        )

    def verify(self, req: VerifyRequest) -> VerifyResult:
        from .submitter import normalize_batch_tsv_crlf

        budget = self._budget()
        gate = CompileSlotGate(
            self.cfg,
            budget=budget,
            label=f"verify:{req.submitter_name}",
            priority="shipping",
        )
        try:
            wait_sec = gate.acquire()
        except TimeoutError as exc:
            return VerifyResult(
                exit_code=124,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"SLOT_WAIT_TIMEOUT: {exc}",
                backend_name=self.name,
            )

        t0 = time.monotonic()
        try:
            bash = self.cfg.resolve_bash()
            if not bash:
                return VerifyResult(
                    exit_code=127,
                    elapsed_sec=0.0,
                    wait_sec=wait_sec,
                    output="ERROR: `bash` not found (required by upstream tools/oma.sh). Run `lts-fleet doctor`.",
                    backend_name=self.name,
                )
            oma_sh = req.oma_dir / "tools" / "oma.sh"
            if not oma_sh.is_file():
                return VerifyResult(
                    exit_code=2,
                    elapsed_sec=0.0,
                    wait_sec=wait_sec,
                    output=f"ERROR: upstream tools/oma.sh not found at {oma_sh}",
                    backend_name=self.name,
                )

            batch_dir = req.oma_dir / ".oma" / "batch"
            if not req.check_only:
                normalize_batch_tsv_crlf(batch_dir)

            env = self.cfg.resolve_oma_env(
                req.fc_dir,
                bash_bin=bash,
                disable_auto_send=True,
            )
            action = "check" if req.check_only else "submit"
            try:
                proc = run_managed_subprocess(
                    [bash, str(oma_sh), action, req.problem_id],
                    cwd=req.oma_dir,
                    env=env,
                    timeout=req.timeout_sec,
                    budget=budget,
                )
                out = (proc.stdout + "\n" + proc.stderr).strip()
                rc = proc.returncode
                if proc.timed_out:
                    out = f"VERIFY_TIMEOUT: oma.sh {action} exceeded {req.timeout_sec}s\n{out}".strip()
            finally:
                if not req.check_only:
                    normalize_batch_tsv_crlf(batch_dir)
        finally:
            gate.release()

        return VerifyResult(
            exit_code=rc,
            elapsed_sec=round(time.monotonic() - t0, 2),
            wait_sec=wait_sec,
            output=out,
            backend_name=self.name,
        )

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        from .discover import refresh_queues_coordinated

        t0 = time.monotonic()
        tree_counts, root_counts = refresh_queues_coordinated(
            self.cfg,
            kinds=req.kinds,
            max_depth=req.max_depth,
            ours_done_override=req.ours_done or None,
        )
        return QueueRefreshResult(
            tree_counts=tree_counts,
            root_counts=root_counts,
            elapsed_sec=round(time.monotonic() - t0, 2),
            backend_name=self.name,
        )

    def health_check(self) -> BackendHealth:
        t0 = time.monotonic()
        budget = self._budget()
        gate = CompileSlotGate(self.cfg, budget=budget, label="health")
        snap = gate.snapshot(reap=False)
        lake_bin = self.cfg.resolve_lake()
        ok = bool(lake_bin)
        active = int(snap.get("active_count", 0))
        total = int(snap.get("max_slots", budget.max_concurrent_compiles))
        free = max(0, total - active)
        msg = f"local ready ({free}/{total} slots free)" if ok else "local lake binary not found"
        return BackendHealth(
            ok=ok,
            backend_name=self.name,
            message=msg,
            latency_ms=(time.monotonic() - t0) * 1000.0,
            total_slots=total,
            free_slots=free,
            nodes=[
                {
                    "id": "local",
                    "transport": "local",
                    "ok": ok,
                    "active_slots": active,
                    "max_slots": total,
                    "free_slots": free,
                    "latency_ms": round((time.monotonic() - t0) * 1000.0, 1),
                    "message": msg,
                }
            ],
        )

    def status(self) -> dict[str, Any]:
        return self.health_check().to_dict()


_BUILTIN_BACKENDS: dict[str, str] = {
    "ssh": "lts_fleet.backends.ssh_offload:SSHCompileBackend",
    "http": "lts_fleet.backends.http_worker:HTTPCompileBackend",
    "hybrid": "lts_fleet.backends.hybrid:HybridBackend",
}


def load_backend(cfg: FleetConfig) -> ComputeBackend:
    """Instantiate the configured backend provider (`local`, `ssh`, `http`, `hybrid`, or `module:ClassName`)."""
    bcfg = cfg.data.get("backend", {}) or {}
    provider = str(bcfg.get("provider") or "local").strip()
    options = bcfg.get("options") if isinstance(bcfg.get("options"), dict) else {}

    if provider in ("", "local"):
        return LocalBackend(cfg, options=options)

    resolved_provider = _BUILTIN_BACKENDS.get(provider.lower(), provider)
    if ":" not in resolved_provider:
        raise ValueError(
            f"Invalid backend provider '{provider}'. Expected 'local', 'ssh', 'http', 'hybrid', or 'package.module:ClassName'."
        )
    mod_name, cls_name = resolved_provider.split(":", 1)
    mod = importlib.import_module(mod_name)
    cls = getattr(mod, cls_name)
    instance = cls(cfg, options=options)
    if not isinstance(instance, ComputeBackend):
        raise TypeError(f"Backend '{provider}' does not implement the ComputeBackend protocol.")
    return instance
