"""Clean 3-hook Backend Provider interface for single-system local execution & future offload add-ons.

A future remote SSH or cloud add-on implements `ComputeBackend` (compile, verify, refresh_queues)
and registers itself in `fleet.config.json`:
    "backend": { "provider": "my_addon.ssh_backend:SSHBackend", "options": { ... } }
with zero changes to claims, submitter ledger, prompts, or overseer.
"""
from __future__ import annotations

import importlib
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .config import FleetConfig, normalize_worker_id
from .resources import CompileSlotGate, ResourceBudget, compute_budget, subprocess_priority_kwargs


@dataclass
class CompileRequest:
    worker: str
    file_path: Path
    fc_dir: Path
    oma_dir: Path
    max_heartbeats: int = 0
    timeout_sec: int = 600


@dataclass
class CompileResult:
    exit_code: int
    elapsed_sec: float
    wait_sec: float
    output: str
    diagnostics: list[str] = field(default_factory=list)
    backend_name: str = "local"


@dataclass
class VerifyRequest:
    submitter_name: str
    problem_id: str
    proof_path: Path
    oma_dir: Path
    fc_dir: Path
    timeout_sec: int = 1800


@dataclass
class VerifyResult:
    exit_code: int
    elapsed_sec: float
    wait_sec: float
    output: str
    backend_name: str = "local"


@dataclass
class QueueRefreshRequest:
    kinds: tuple[str, ...] = ("tree", "root")
    max_depth: int = 2


@dataclass
class QueueRefreshResult:
    tree_counts: dict[str, int] = field(default_factory=dict)
    root_counts: dict[str, int] = field(default_factory=dict)
    elapsed_sec: float = 0.0
    backend_name: str = "local"


@runtime_checkable
class ComputeBackend(Protocol):
    """3-hook extension seam separating compute execution from fleet orchestration."""

    name: str

    def compile(self, req: CompileRequest) -> CompileResult:
        """Compile a Lean 4 file and return exit code + grouped diagnostics."""
        ...

    def verify(self, req: VerifyRequest) -> VerifyResult:
        """Run full upstream `oma.sh submit <problem>` verification for a handed-off proof."""
        ...

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        """Refresh the shared tree and/or root discovery queues."""
        ...


_DIAG_RE = re.compile(r":\d+:\d+:\s*(?:error|warning):")


def _extract_diagnostics(output: str) -> list[str]:
    return [line for line in output.splitlines() if _DIAG_RE.search(line)]


class LocalBackend:
    """Default single-system ComputeBackend with closed-loop RAM/CPU admission control."""

    name = "local"

    def __init__(self, cfg: FleetConfig, options: dict[str, Any] | None = None):
        self.cfg = cfg
        self.options = options or {}

    def _budget(self) -> ResourceBudget:
        return compute_budget(self.cfg.aggressiveness, overrides=self.cfg.data.get("resources"))

    def compile(self, req: CompileRequest) -> CompileResult:
        budget = self._budget()
        gate = CompileSlotGate(self.cfg, budget=budget, label=f"compile:{normalize_worker_id(req.worker)}")
        wait_sec = gate.acquire()
        t0 = time.monotonic()
        try:
            env = self.cfg.resolve_elan_env()
            env["LEAN_NUM_THREADS"] = str(budget.lean_threads)
            cmd = [
                "lake",
                "env",
                "lean",
                "-j",
                str(budget.lean_threads),
                "-M",
                str(budget.lean_memory_mb),
            ]
            if req.max_heartbeats > 0:
                cmd.append(f"-DmaxHeartbeats={req.max_heartbeats}")
            cmd.append(str(req.file_path))

            prio = subprocess_priority_kwargs(budget)
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(req.fc_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=req.timeout_sec,
                    **prio,
                )
                out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
                rc = proc.returncode
            except subprocess.TimeoutExpired as exc:
                out = f"COMPILE_TIMEOUT: exceeded {req.timeout_sec}s\n{(exc.stdout or '')}\n{(exc.stderr or '')}".strip()
                rc = 124
            except FileNotFoundError:
                out = "ERROR: `lake` binary not found in PATH or configured elan_home. Run `lts-fleet doctor`."
                rc = 127
        finally:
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
        budget = self._budget()
        gate = CompileSlotGate(self.cfg, budget=budget, label=f"verify:{req.submitter_name}")
        wait_sec = gate.acquire()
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
            env = self.cfg.resolve_elan_env()
            env["OMA_FC"] = str(req.fc_dir)
            env["LEAN_NUM_THREADS"] = str(budget.lean_threads)
            env["OMA_SUBMIT"] = str(self.cfg.data.get("submission", {}).get("mode", "site"))
            env["OMA_BATCH_MAX"] = str(self.cfg.data.get("submission", {}).get("batch_max", 5))
            ssh_key = str(self.cfg.data.get("submission", {}).get("ssh_key_path") or "").strip()
            if ssh_key:
                env["OMA_SSH_KEY"] = ssh_key
                env["OMA_SUBMIT_KEY"] = ssh_key

            oma_sh = req.oma_dir / "tools" / "oma.sh"
            if not oma_sh.is_file():
                return VerifyResult(
                    exit_code=2,
                    elapsed_sec=0.0,
                    wait_sec=wait_sec,
                    output=f"ERROR: upstream tools/oma.sh not found at {oma_sh}",
                    backend_name=self.name,
                )

            prio = subprocess_priority_kwargs(budget)
            try:
                proc = subprocess.run(
                    [bash, str(oma_sh), "submit", req.problem_id],
                    cwd=str(req.oma_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=req.timeout_sec,
                    **prio,
                )
                out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
                rc = proc.returncode
            except subprocess.TimeoutExpired as exc:
                out = f"VERIFY_TIMEOUT: oma.sh submit exceeded {req.timeout_sec}s\n{(exc.stdout or '')}\n{(exc.stderr or '')}".strip()
                rc = 124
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
        from .discover import refresh_root_queue, refresh_tree_queue

        t0 = time.monotonic()
        tree_counts: dict[str, int] = {}
        root_counts: dict[str, int] = {}
        if "tree" in req.kinds:
            tree_counts = refresh_tree_queue(self.cfg, max_depth=req.max_depth)
        if "root" in req.kinds:
            root_counts = refresh_root_queue(self.cfg)
        return QueueRefreshResult(
            tree_counts=tree_counts,
            root_counts=root_counts,
            elapsed_sec=round(time.monotonic() - t0, 2),
            backend_name=self.name,
        )


def load_backend(cfg: FleetConfig) -> ComputeBackend:
    """Instantiate the configured backend provider (`local` or dynamic `module:ClassName`)."""
    bcfg = cfg.data.get("backend", {}) or {}
    provider = str(bcfg.get("provider") or "local").strip()
    options = bcfg.get("options") if isinstance(bcfg.get("options"), dict) else {}

    if provider in ("", "local"):
        return LocalBackend(cfg, options=options)

    if ":" not in provider:
        raise ValueError(
            f"Invalid backend provider '{provider}'. Expected 'local' or 'package.module:ClassName'."
        )
    mod_name, cls_name = provider.split(":", 1)
    mod = importlib.import_module(mod_name)
    cls = getattr(mod, cls_name)
    instance = cls(cfg, options=options)
    if not isinstance(instance, ComputeBackend):
        raise TypeError(f"Backend '{provider}' does not implement the 3-hook ComputeBackend protocol.")
    return instance
