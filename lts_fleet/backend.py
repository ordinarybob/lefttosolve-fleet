"""Backend Provider interface for single-system local execution & remote offload add-ons.

A custom `ComputeBackend` plugin offloads Lean 4 compilation (`compile`, including prerequisite
`.olean` builds from `stage`) via `fleet.config.json`:
    "backend": { "provider": "my_addon.ssh_backend:SSHBackend", "options": { ... } }
Built-in `ssh`, `http`, and `hybrid` backends can also offload `oma.sh check`/`submit` via
transfer batches while `.oma/batch/` queues and submission credentials remain local.
"""
from __future__ import annotations

import hashlib
import importlib
import inspect
import json
import math
import os
import re
import stat
import sys
import threading
import time
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .config import (
    CONFIG_FIELD_BOUNDS,
    FleetConfig,
    _is_macos_system_link,
    _is_real_int,
    _safe_finite_float,
    derive_rss_cap_mb,
    ensure_contained_path,
    file_lock,
    is_link_or_junction,
    is_unc_or_network_path,
    normalize_worker_id,
    redact_text_secrets,
    reject_json_constant,
    replace_with_retry,
)
from .resources import (
    CompileSlotGate,
    ResourceBudget,
    compute_budget,
    probe_host_cached,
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
    fc_imports_verified: bool = False
    catalog_module: str = ""


@dataclass
class CompileResult:
    exit_code: int
    elapsed_sec: float
    wait_sec: float
    output: str
    diagnostics: list[str] = field(default_factory=list)
    backend_name: str = "local"
    node_id: str = "local"
    olean_isolated_path: str | None = None
    via_backend: str = ""
    fallback_from: str = ""


@dataclass
class VerifyRequest:
    submitter_name: str
    problem_id: str
    proof_path: Path
    oma_dir: Path
    fc_dir: Path
    timeout_sec: int = 1800
    check_only: bool = False
    rss_cap_mb: int | None = None


@dataclass
class VerifyResult:
    exit_code: int
    elapsed_sec: float
    wait_sec: float
    output: str
    backend_name: str = "local"
    node_id: str = "local"
    transfer_batch: dict[str, Any] | None = None
    via_backend: str = ""
    fallback_from: str = ""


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
    """Extension seam for local execution and remote offload plugins."""

    name: str

    def compile(self, req: CompileRequest) -> CompileResult:
        """Compile a Lean 4 proof or prerequisite `.olean` and return exit code + diagnostics."""
        ...

    def verify(self, req: VerifyRequest) -> VerifyResult:
        """Run upstream `oma.sh check` (when check_only=True) or `oma.sh submit`."""
        ...

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        """Refresh the shared tree and/or root discovery queues."""
        ...

    def health_check(self) -> BackendHealth:
        """Return backend health; unimplemented backends report ok=False rather than assuming health."""
        be_name = str(getattr(self, "name", "unknown") or "unknown")
        return BackendHealth(
            ok=False,
            backend_name=be_name,
            message="health_check() not implemented by backend",
        )

    def capacity(self) -> dict[str, Any]:
        """Return structured backend slot capacity; unimplemented backends report ok=False."""
        be_name = str(getattr(self, "name", "unknown") or "unknown")
        return {
            "ok": False,
            "backend_name": be_name,
            "total_slots": 0,
            "active_slots": 0,
            "free_slots": 0,
            "compile_slots_active": 0,
            "compile_slots_max": 0,
            "message": "capacity() not implemented by backend",
        }

    @classmethod
    def __subclasshook__(cls, subclass: type) -> Any:
        if cls is ComputeBackend:
            for method in ("compile", "verify", "refresh_queues"):
                if not any(method in base.__dict__ and callable(base.__dict__[method]) for base in subclass.__mro__):
                    return False
            return True
        return NotImplemented


def _redact_msg(msg: str) -> str:
    try:
        return redact_text_secrets(msg)
    except Exception:
        return msg


def _normalize_health_result(val: Any, *, backend_name: str, elapsed_ms: float) -> dict[str, Any]:
    """Normalize a backend `health_check()` return value without fabricating `ok=True`."""
    if isinstance(val, BackendHealth):
        d = val.to_dict()
        d["message"] = _redact_msg(str(d.get("message") or ""))
        return d
    if hasattr(val, "to_dict") and callable(val.to_dict):
        try:
            d = val.to_dict()
            if isinstance(d, dict):
                val = d
        except Exception as exc:
            return BackendHealth(
                ok=False,
                backend_name=backend_name,
                message=_redact_msg(f"health_check().to_dict() failed ({type(exc).__name__}: {exc})"),
                latency_ms=elapsed_ms,
            ).to_dict()
    if isinstance(val, dict):
        raw_lat = val.get("latency_ms", elapsed_ms)
        lat_opt = _safe_finite_float(raw_lat)
        lat = lat_opt if lat_opt is not None else elapsed_ms
        total = _bounded_int_value(val.get("total_slots"), default=0, lo=0, hi=100000)
        free = _bounded_int_value(val.get("free_slots"), default=0, lo=0, hi=100000)
        nodes = list(val.get("nodes") or []) if isinstance(val.get("nodes"), list) else []
        out = {
            "ok": bool(val.get("ok", False)),
            "backend_name": str(val.get("backend_name") or backend_name),
            "message": _redact_msg(str(val.get("message") or "")),
            "latency_ms": round(lat, 1),
            "total_slots": total,
            "free_slots": free,
            "nodes": nodes,
        }
        if val.get("timed_out"):
            out["timed_out"] = True
        return out
    if isinstance(val, tuple) and len(val) >= 2:
        return BackendHealth(
            ok=bool(val[0]),
            backend_name=backend_name,
            message=_redact_msg(str(val[1])),
            latency_ms=elapsed_ms,
        ).to_dict()
    if isinstance(val, bool):
        return BackendHealth(
            ok=val,
            backend_name=backend_name,
            message="healthy" if val else "unhealthy",
            latency_ms=elapsed_ms,
        ).to_dict()
    return BackendHealth(
        ok=False,
        backend_name=backend_name,
        message=f"health_check() returned unexpected type {type(val).__name__}",
        latency_ms=elapsed_ms,
    ).to_dict()


def _fn_accepts_timeout_sec(fn: Any) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for pname, param in sig.parameters.items():
        if param.kind == inspect.Parameter.VAR_KEYWORD or pname == "timeout_sec":
            return True
    return False


def probe_backend_health(backend: Any, *, timeout_sec: float = 8.0) -> dict[str, Any]:
    """Run `backend.health_check()` with a bounded timeout and strict `ok=False` defaults."""
    t0 = time.monotonic()
    be_name = str(getattr(backend, "name", "unknown") or "unknown")
    hc_fn = getattr(backend, "health_check", None)
    if not callable(hc_fn):
        return BackendHealth(
            ok=False,
            backend_name=be_name,
            message=f"{be_name}: health_check() not implemented",
            latency_ms=(time.monotonic() - t0) * 1000.0,
        ).to_dict()

    t_opt = _safe_finite_float(timeout_sec)
    t_val = t_opt if (t_opt is not None and t_opt > 0.0) else 8.0
    forward_timeout = _fn_accepts_timeout_sec(hc_fn)

    result_box: dict[str, Any] = {}

    def _run_probe() -> None:
        try:
            if forward_timeout:
                result_box["value"] = hc_fn(timeout_sec=t_val)
            else:
                result_box["value"] = hc_fn()
        except Exception as exc:
            result_box["error"] = exc

    th = threading.Thread(target=_run_probe, name="lts-backend-health", daemon=True)
    th.start()
    th.join(timeout=max(0.05, t_val))
    elapsed_ms = (time.monotonic() - t0) * 1000.0

    if th.is_alive():
        out = BackendHealth(
            ok=False,
            backend_name=be_name,
            message=f"health_check() timed out after {t_val:.1f}s",
            latency_ms=elapsed_ms,
        ).to_dict()
        out["timed_out"] = True
        return out
    if "error" in result_box:
        err = result_box["error"]
        return BackendHealth(
            ok=False,
            backend_name=be_name,
            message=_redact_msg(f"health_check() failed ({type(err).__name__}: {err})"),
            latency_ms=elapsed_ms,
        ).to_dict()
    return _normalize_health_result(result_box.get("value"), backend_name=be_name, elapsed_ms=elapsed_ms)


_DIAG_RE = re.compile(
    r"(?::\d+:\d+:\s*(?:error|warning)(?:\([^)]+\))?:|^\s*error:|\(kernel\)\s)"
)
_TRANSIENT_WIN_COMPILE_RE = re.compile(
    r"failed to read file.*\.olean|std::bad_alloc|paging file is too small",
    re.I,
)
_WIN_COMPILE_RETRY_DELAY_SEC = 8.0

_LAKE_ENV_CACHE_LOCK = threading.Lock()
_LAKE_ENV_CACHE_MAX_ENTRIES = 16
_LAKE_ENV_FAIL_TTL_SEC = 60.0
_LAKE_ENV_VARS: tuple[str, ...] = (
    "LEAN_PATH",
    "LEAN_SRC_PATH",
    "PATH",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "LIBRARY_PATH",
    "ELAN_TOOLCHAIN",
)
# key -> (signature, (lean_bin, lake_env_dict) | None, expire_monotonic_or_0)
_LAKE_ENV_CACHE: dict[tuple[str, str, str, str], tuple[tuple[tuple[str, int, int, int], ...], tuple[str, dict[str, str]] | None, float]] = {}


def _lake_env_sig(fc_dir: Path) -> tuple[tuple[str, int, int, int], ...]:
    rels = (
        "lean-toolchain",
        "lakefile.lean",
        "lakefile.toml",
        "lake-manifest.json",
        ".lake",
        ".lake/packages",
    )
    sig: list[tuple[str, int, int, int]] = []
    for rel in rels:
        p = fc_dir / rel
        try:
            st = p.lstat()
            sig.append((rel, st.st_mtime_ns, st.st_size, st.st_ino))
        except OSError:
            sig.append((rel, -1, -1, -1))
    return tuple(sig)


def _resolve_cached_lake_env(
    lake_bin: str,
    fc_dir: Path,
    base_env: dict[str, str],
) -> tuple[str, dict[str, str]] | None:
    """Resolve and cache `lake env` Lean variables so compiles invoke `lean` directly."""
    if not os.path.isfile(lake_bin):
        return None
    cache_key = (
        os.path.normcase(os.path.abspath(str(fc_dir))),
        os.path.normcase(os.path.abspath(lake_bin)),
        base_env.get("ELAN_HOME", ""),
        base_env.get("PATH", ""),
    )
    sig = _lake_env_sig(fc_dir)
    now_m = time.monotonic()
    with _LAKE_ENV_CACHE_LOCK:
        cached = _LAKE_ENV_CACHE.get(cache_key)
        if cached is not None and cached[0] == sig:
            val, exp = cached[1], cached[2]
            if val is not None:
                if os.path.isfile(val[0]):
                    return val[0], dict(val[1])
                _LAKE_ENV_CACHE.pop(cache_key, None)
            elif now_m < exp:
                return None

    probe_code = (
        "import json, os, shutil; "
        f"keys = {_LAKE_ENV_VARS!r}; "
        "lean = shutil.which('lean') or ''; "
        "print(json.dumps({'lean': lean, 'env': {k: os.environ[k] for k in keys if k in os.environ}}))"
    )
    resolved: tuple[str, dict[str, str]] | None = None
    try:
        proc = run_managed_subprocess(
            [lake_bin, "env", sys.executable, "-I", "-c", probe_code],
            cwd=fc_dir,
            env=dict(base_env),
            timeout=15,
        )
        if proc.returncode == 0 and not proc.timed_out:
            raw_line = (proc.stdout or "").strip().splitlines()
            if raw_line:
                parsed = json.loads(raw_line[-1], parse_constant=reject_json_constant)
                if isinstance(parsed, dict):
                    lean_bin = str(parsed.get("lean") or "").strip()
                    env_map = parsed.get("env")
                    if lean_bin and os.path.isfile(lean_bin) and isinstance(env_map, dict):
                        clean_vars = {k: str(v) for k, v in env_map.items() if k in _LAKE_ENV_VARS}
                        resolved = (lean_bin, clean_vars)
    except Exception:
        resolved = None

    with _LAKE_ENV_CACHE_LOCK:
        _LAKE_ENV_CACHE.pop(cache_key, None)
        while len(_LAKE_ENV_CACHE) >= _LAKE_ENV_CACHE_MAX_ENTRIES:
            _LAKE_ENV_CACHE.pop(next(iter(_LAKE_ENV_CACHE)), None)
        exp = 0.0 if resolved is not None else (time.monotonic() + _LAKE_ENV_FAIL_TTL_SEC)
        _LAKE_ENV_CACHE[cache_key] = (sig, resolved, exp)
    return (resolved[0], dict(resolved[1])) if resolved is not None else None


def _validate_oma_check_verdict(oma_dir: Path, oma_sh: Path, proof_path: Path) -> tuple[bool, str]:
    """Strictly validate `.oma/verdict.json` after `oma.sh check` exits 0."""
    try:
        target_rel = proof_path.resolve().relative_to(oma_dir.resolve()).as_posix()
    except ValueError:
        parent_area = proof_path.parent.name
        if parent_area in ("proofs", "reductions", "statements"):
            target_rel = f"{parent_area}/{proof_path.name}"
        else:
            return False, f"VERDICT_MISMATCH: proof path {proof_path} is outside {oma_dir}"
    dot_oma = oma_dir / ".oma"
    verdict_path = dot_oma / "verdict.json"
    if is_link_or_junction(dot_oma) or is_link_or_junction(verdict_path):
        return False, "VERDICT_MISMATCH: refusing symlink/junction .oma or .oma/verdict.json"
    try:
        st = verdict_path.lstat()
    except FileNotFoundError:
        st = None
    except OSError as exc:
        return False, f"VERDICT_MISMATCH: could not stat .oma/verdict.json ({exc})"
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            return False, "VERDICT_MISMATCH: .oma/verdict.json is not a regular file"
        try:
            vobj = json.loads(
                verdict_path.read_text(encoding="utf-8", errors="replace"),
                parse_constant=reject_json_constant,
            )
        except Exception as exc:
            return False, f"VERDICT_MISMATCH: invalid JSON in .oma/verdict.json ({exc})"
        if not isinstance(vobj, dict):
            return False, "VERDICT_MISMATCH: .oma/verdict.json is not a JSON object"
        got_file = str(vobj.get("file") or "").replace("\\", "/")
        got_verdict = str(vobj.get("verdict") or "")
        if got_file != target_rel or got_verdict != "accepted":
            return (
                False,
                f"VERDICT_MISMATCH: file={got_file!r} expected={target_rel!r} verdict={got_verdict!r}",
            )
        return True, ""
    try:
        oma_txt = oma_sh.read_text(encoding="utf-8", errors="replace")
    except OSError:
        oma_txt = ""
    if "verdict.json" in oma_txt:
        return False, "VERDICT_MISSING: oma.sh check exited 0 without writing .oma/verdict.json"
    return True, ""


def ancestor_stage_lock_path(cfg: FleetConfig, oma_dir: Path) -> Path:
    """Return the per-checkout advisory lock path under `claims/` for temporary correction-ancestor staging."""
    if is_unc_or_network_path(oma_dir):
        canon = oma_dir
    else:
        try:
            canon = oma_dir.resolve()
        except (OSError, RuntimeError):
            canon = oma_dir
    key = os.path.normcase(os.path.abspath(str(canon)))
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return cfg.paths.claims_dir / f".ancestor_stage_{digest}.lock"


def _extract_diagnostics(output: str) -> list[str]:
    return [line for line in output.splitlines() if _DIAG_RE.search(line)]


def _bounded_int_value(raw: Any, *, default: int, lo: int, hi: int) -> int:
    """Validate and clamp an integer/numeric config value, rejecting bool and non-finite inputs."""
    val: int | None = None
    if _is_real_int(raw):
        val = int(raw)
    elif raw is not None and not isinstance(raw, bool):
        fv = _safe_finite_float(raw)
        if fv is not None:
            try:
                val = int(fv)
            except (ValueError, TypeError, OverflowError):
                val = None
    if val is None:
        val = int(default)
    return max(lo, min(hi, val))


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
        """Reload fleet.config.json dynamically when modified on disk via `self.cfg.reload_if_changed()`."""
        reload_fn = getattr(self.cfg, "reload_if_changed", None)
        if callable(reload_fn):
            try:
                reload_fn()
            except Exception:
                pass

    def _budget(self) -> ResourceBudget:
        self._maybe_reload_config()
        return compute_budget(self.cfg.aggressiveness, overrides=self.cfg.data.get("resources"))

    def _resolve_verify_rss_cap_mb(self, req: VerifyRequest, budget: ResourceBudget) -> int:
        mem_max = int(CONFIG_FIELD_BOUNDS["resources"]["lean_memory_mb"]["max"])
        cap_max = mem_max + 2048
        raw_req_cap = getattr(req, "rss_cap_mb", None)
        if _is_real_int(raw_req_cap) and raw_req_cap >= 0:
            return min(raw_req_cap, cap_max)
        host = getattr(budget, "host", None)
        total_ram_gb = getattr(host, "total_ram_gb", None) if host is not None else None
        total_ram_mb = (
            int(round(float(total_ram_gb) * 1024.0))
            if isinstance(total_ram_gb, (int, float)) and not isinstance(total_ram_gb, bool) and total_ram_gb > 0
            else None
        )
        return derive_rss_cap_mb(budget.lean_memory_mb, verify=True, total_ram_mb=total_ram_mb)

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
        if not req.file_path.is_file():
            return CompileResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: Lean source file not found at {req.file_path}.",
                diagnostics=[],
                backend_name=self.name,
            )

        if req.olean_out is not None:
            trace_check = req.olean_out.with_suffix(".trace")
            if (
                is_link_or_junction(req.olean_out.parent)
                or is_link_or_junction(req.olean_out)
                or is_link_or_junction(trace_check)
            ):
                return CompileResult(
                    exit_code=1,
                    elapsed_sec=0.0,
                    wait_sec=0.0,
                    output=f"ERROR: refusing to write .olean/.trace through symlink/junction: {req.olean_out}",
                    diagnostics=[],
                    backend_name=self.name,
                )

        base_env = self.cfg.resolve_elan_env(clean_secrets=True)
        lake_bin = self.cfg.resolve_lake(base_env)
        if not lake_bin:
            return CompileResult(
                exit_code=127,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output="ERROR: `lake` binary not found in PATH or configured elan_home. Run `lts-fleet doctor`.",
                diagnostics=[],
                backend_name=self.name,
            )

        norm_w = normalize_worker_id(req.worker)
        # Ensure FormalConjectures.* imports exist before acquiring a compile slot
        # unless the caller already verified them on the local backend.
        if not getattr(req, "fc_imports_verified", False):
            fc_t0 = time.monotonic()
            from .lean_ops import ensure_fc_imports_built

            fc_scan_files = [req.file_path, *(p for p in req.prerequisites if p.is_file())]
            fc_rc = ensure_fc_imports_built(
                self.cfg,
                norm_w,
                req.fc_dir,
                fc_scan_files,
                catalog_module=str(getattr(req, "catalog_module", "") or ""),
            )
            if fc_rc != 0:
                return CompileResult(
                    exit_code=fc_rc,
                    elapsed_sec=round(time.monotonic() - fc_t0, 2),
                    wait_sec=0.0,
                    output=f"ERROR: FormalConjectures prerequisite build failed (exit {fc_rc}).",
                    diagnostics=[],
                    backend_name=self.name,
                )

        cached_lake = _resolve_cached_lake_env(lake_bin, req.fc_dir, base_env)

        res_bounds = CONFIG_FIELD_BOUNDS["resources"]
        mem_min = int(res_bounds["lean_memory_mb"]["min"])
        mem_max = int(res_bounds["lean_memory_mb"]["max"])
        ct_min = int(res_bounds["compile_timeout_sec"]["min"])
        ct_max = int(res_bounds["compile_timeout_sec"]["max"])
        eff_timeout_sec = _bounded_int_value(
            req.timeout_sec, default=600, lo=ct_min, hi=ct_max
        )

        max_attempts = 2 if sys.platform == "win32" else 1
        wait_sec = 0.0
        compile_elapsed = 0.0
        out = ""
        rc = 1

        for attempt in range(max_attempts):
            budget = self._budget()
            gate = CompileSlotGate(
                self.cfg,
                budget=budget,
                label=f"compile:{norm_w}",
                priority="interactive",
                worker=norm_w,
                allow_budget_reload=True,
            )
            try:
                wait_sec += gate.acquire()
            except TimeoutError as exc:
                return CompileResult(
                    exit_code=124,
                    elapsed_sec=round(compile_elapsed, 2),
                    wait_sec=round(wait_sec, 2),
                    output=f"SLOT_WAIT_TIMEOUT: {exc}",
                    diagnostics=[],
                    backend_name=self.name,
                )

            eff_budget = gate.budget
            attempt_t0 = time.monotonic()
            tmp_ol: Path | None = None
            should_retry_win = False
            try:
                pre_compile_bytes = b""
                toolchain_sha = ""
                if req.olean_out is not None:
                    try:
                        pre_compile_bytes = req.file_path.read_bytes()
                    except OSError as exc:
                        rc = 2
                        out = f"ERROR: could not read Lean source file {req.file_path}: {exc}"
                        break
                    from .backends import _toolchain_sha256

                    toolchain_sha = _toolchain_sha256(req.fc_dir)

                attempt_env = dict(base_env)
                if cached_lake is not None:
                    lean_bin, lake_vars = cached_lake
                    attempt_env.update(lake_vars)
                    cmd = [
                        lean_bin,
                        "-j",
                        str(eff_budget.lean_threads),
                        "-M",
                        str(eff_budget.lean_memory_mb),
                    ]
                else:
                    cmd = [
                        lake_bin,
                        "env",
                        "lean",
                        "-j",
                        str(eff_budget.lean_threads),
                        "-M",
                        str(eff_budget.lean_memory_mb),
                    ]
                attempt_env["LEAN_NUM_THREADS"] = str(eff_budget.lean_threads)
                if req.max_heartbeats > 0:
                    cmd.append(f"-DmaxHeartbeats={req.max_heartbeats}")
                if req.extra_args:
                    cmd.extend(req.extra_args)
                if req.olean_out is not None:
                    trace_out = req.olean_out.with_suffix(".trace")
                    if (
                        is_link_or_junction(req.olean_out.parent)
                        or is_link_or_junction(req.olean_out)
                        or is_link_or_junction(trace_out)
                    ):
                        rc = 1
                        out = f"ERROR: refusing to write .olean/.trace through symlink/junction: {req.olean_out}"
                        break
                    try:
                        req.olean_out.parent.mkdir(parents=True, exist_ok=True)
                    except OSError as exc:
                        rc = 1
                        out = f"ERROR: failed to create .olean output directory for {req.olean_out.name}: {exc}"
                        break
                    tmp_ol = req.olean_out.parent / f".{req.olean_out.name}.{os.getpid()}.{time.time_ns()}.tmp"
                    cmd.extend(["-o", str(tmp_ol)])
                cmd.append(str(req.file_path))

                bounded_mem_mb = _bounded_int_value(
                    eff_budget.lean_memory_mb, default=8192, lo=mem_min, hi=mem_max
                )
                rss_cap_mb = derive_rss_cap_mb(bounded_mem_mb, verify=False)

                try:
                    proc = run_managed_subprocess(
                        cmd,
                        cwd=req.fc_dir,
                        env=attempt_env,
                        timeout=eff_timeout_sec,
                        budget=eff_budget,
                        rss_cap_mb=rss_cap_mb,
                        max_output_bytes=32 * 1024 * 1024,
                    )
                    out = (proc.stdout + "\n" + proc.stderr).strip()
                    rc = proc.returncode
                    if (
                        sys.platform == "win32"
                        and attempt == 0
                        and rc != 0
                        and not proc.timed_out
                        and not proc.rss_exceeded
                        and _TRANSIENT_WIN_COMPILE_RE.search(out)
                    ):
                        # Skip retrying when live commit or physical RAM is still exhausted.
                        snap = probe_host_cached(max_age_sec=0.0)
                        commit_full = snap.commit_used_pct is not None and snap.commit_used_pct >= 97.0
                        ram_floor = max(1.0, float(eff_budget.ram_reserve_gb) * 0.5)
                        if not commit_full and snap.avail_ram_gb >= ram_floor:
                            should_retry_win = True
                    elif proc.timed_out:
                        out = f"COMPILE_TIMEOUT: exceeded {eff_timeout_sec}s\n{out}".strip()
                    elif rc == 0 and tmp_ol is not None and req.olean_out is not None:
                        try:
                            if not tmp_ol.is_file() or tmp_ol.stat().st_size <= 0:
                                rc = 1
                                out = f"ERROR: Lean exited 0 but produced empty .olean for {req.olean_out.name}\n{out}".strip()
                            else:
                                trace_out = req.olean_out.with_suffix(".trace")
                                if (
                                    is_link_or_junction(req.olean_out.parent)
                                    or is_link_or_junction(req.olean_out)
                                    or is_link_or_junction(trace_out)
                                ):
                                    rc = 1
                                    out = f"ERROR: refusing to write .olean/.trace through symlink/junction: {req.olean_out}\n{out}".strip()
                                else:
                                    from .backends import write_oma_trace

                                    replace_with_retry(tmp_ol, req.olean_out)
                                    tmp_ol = None
                                    write_oma_trace(trace_out, pre_compile_bytes, toolchain_sha256=toolchain_sha)
                        except (OSError, ValueError) as exc:
                            rc = 1
                            out = f"ERROR: failed to commit .olean/.trace for {req.olean_out.name}: {exc}\n{out}".strip()
                except FileNotFoundError:
                    missing_bin = cached_lake[0] if cached_lake is not None else lake_bin
                    out = f"ERROR: `{missing_bin}` binary could not be executed. Run `lts-fleet doctor`."
                    rc = 127
            finally:
                try:
                    if tmp_ol is not None:
                        try:
                            tmp_ol.unlink(missing_ok=True)
                        except OSError:
                            pass
                finally:
                    gate.release()
                compile_elapsed += time.monotonic() - attempt_t0

            if should_retry_win:
                print(
                    "[local-gate] Transient Windows .olean mmap / paging-file hiccup detected "
                    f"— retrying once after {_WIN_COMPILE_RETRY_DELAY_SEC:.0f}s...",
                    file=sys.stderr,
                    flush=True,
                )
                if _WIN_COMPILE_RETRY_DELAY_SEC > 0:
                    time.sleep(_WIN_COMPILE_RETRY_DELAY_SEC)
                continue
            break

        return CompileResult(
            exit_code=rc,
            elapsed_sec=round(compile_elapsed, 2),
            wait_sec=round(wait_sec, 2),
            output=out,
            diagnostics=_extract_diagnostics(out),
            backend_name=self.name,
        )

    def verify(self, req: VerifyRequest) -> VerifyResult:
        from .backends import remote_oma_verify_lock
        from .submitter import normalize_batch_tsv_crlf

        bash = self.cfg.resolve_bash()
        if not bash:
            return VerifyResult(
                exit_code=127,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output="ERROR: `bash` not found (required by upstream tools/oma.sh). Run `lts-fleet doctor`.",
                backend_name=self.name,
            )
        oma_sh = req.oma_dir / "tools" / "oma.sh"
        if not oma_sh.is_file():
            return VerifyResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: upstream tools/oma.sh not found at {oma_sh}",
                backend_name=self.name,
            )

        budget = self._budget()
        eff_timeout_sec = _bounded_int_value(req.timeout_sec, default=1800, lo=1, hi=7200)
        rss_cap_mb = self._resolve_verify_rss_cap_mb(req, budget)
        env = self.cfg.resolve_oma_env(
            req.fc_dir,
            bash_bin=bash,
            disable_auto_send=True,
        )
        if req.check_only and sys.platform != "win32" and env.get("OMA_SANDBOX", "").lower() != "off":
            if (req.oma_dir / ".git").is_file() or is_link_or_junction(req.fc_dir / ".lake" / "packages"):
                print(
                    "[local-verify] Warning: OMA_SANDBOX (bwrap) may hide linked .git or symlinked "
                    ".lake/packages in a worktree checkout; verify against a self-contained submitter checkout.",
                    file=sys.stderr,
                    flush=True,
                )

        lock_wait_t0 = time.monotonic()
        lock_timeout = max(120.0, min(7200.0, float(eff_timeout_sec)))
        with ExitStack() as stack:
            if req.check_only:
                try:
                    got_vlock = stack.enter_context(
                        remote_oma_verify_lock(req.oma_dir, timeout_sec=lock_timeout)
                    )
                except ValueError as exc:
                    return VerifyResult(
                        exit_code=2,
                        elapsed_sec=0.0,
                        wait_sec=0.0,
                        output=f"ERROR: {exc}",
                        backend_name=self.name,
                    )
                if not got_vlock:
                    return VerifyResult(
                        exit_code=124,
                        elapsed_sec=0.0,
                        wait_sec=round(time.monotonic() - lock_wait_t0, 2),
                        output=f"VERIFY_LOCK_TIMEOUT: could not acquire .oma/verify.lock within {lock_timeout:.0f}s",
                        backend_name=self.name,
                    )
            vlock_wait = time.monotonic() - lock_wait_t0

            gate = CompileSlotGate(
                self.cfg,
                budget=budget,
                label=f"verify:{req.submitter_name}",
                worker=req.submitter_name,
                priority="shipping",
                allow_budget_reload=True,
            )
            try:
                wait_sec = round(vlock_wait + gate.acquire(), 2)
            except TimeoutError as exc:
                return VerifyResult(
                    exit_code=124,
                    elapsed_sec=0.0,
                    wait_sec=round(vlock_wait, 2),
                    output=f"SLOT_WAIT_TIMEOUT: {exc}",
                    backend_name=self.name,
                )

            eff_budget = gate.budget
            rss_cap_mb = self._resolve_verify_rss_cap_mb(req, eff_budget)

            t0 = time.monotonic()
            try:
                batch_dir = req.oma_dir / ".oma" / "batch"
                if not req.check_only:
                    normalize_batch_tsv_crlf(batch_dir)
                    try:
                        from .submitter import seed_oma_upstream_ref

                        seed_oma_upstream_ref(
                            req.oma_dir,
                            git_bin=self.cfg.tool_bin("git_bin", ("git",)) or "git",
                            git_env=env,
                            cfg=self.cfg,
                            holds_send_lock=False,
                        )
                    except Exception:
                        pass

                action = "check" if req.check_only else "submit"
                if req.check_only:
                    dot_oma = req.oma_dir / ".oma"
                    verdict_p = dot_oma / "verdict.json"
                    if is_link_or_junction(dot_oma) or is_link_or_junction(verdict_p):
                        return VerifyResult(
                            exit_code=2,
                            elapsed_sec=round(time.monotonic() - t0, 2),
                            wait_sec=wait_sec,
                            output="ERROR: refusing symlink/junction .oma or .oma/verdict.json",
                            backend_name=self.name,
                        )
                    try:
                        vst = verdict_p.lstat()
                    except FileNotFoundError:
                        vst = None
                    if vst is not None and not stat.S_ISREG(vst.st_mode):
                        return VerifyResult(
                            exit_code=2,
                            elapsed_sec=round(time.monotonic() - t0, 2),
                            wait_sec=wait_sec,
                            output="ERROR: .oma/verdict.json is not a regular file",
                            backend_name=self.name,
                        )
                    verdict_p.unlink(missing_ok=True)
                from .config import atomic_write_bytes
                from .lean_ops import correction_ancestor_ids, prerequisite_chain, read_oma_git_blob

                try:
                    root_id, _ = prerequisite_chain(req.problem_id)
                    ancestors = correction_ancestor_ids(root_id)
                except ValueError:
                    ancestors = []

                temp_anc_created: list[Path] = []
                anc_wait = 0.0
                try:
                    with ExitStack() as anc_stack:
                        if ancestors:
                            anc_lock_p = ancestor_stage_lock_path(self.cfg, req.oma_dir)
                            if is_link_or_junction(anc_lock_p.parent) or is_link_or_junction(anc_lock_p):
                                return VerifyResult(
                                    exit_code=2,
                                    elapsed_sec=round(time.monotonic() - t0, 2),
                                    wait_sec=wait_sec,
                                    output=f"ERROR: refusing symlink/junction ancestor staging lock: {anc_lock_p}",
                                    backend_name=self.name,
                                )
                            anc_wait_t0 = time.monotonic()
                            try:
                                got_anc_lock = anc_stack.enter_context(
                                    file_lock(anc_lock_p, timeout_sec=lock_timeout)
                                )
                            except ValueError as exc:
                                return VerifyResult(
                                    exit_code=2,
                                    elapsed_sec=round(time.monotonic() - t0, 2),
                                    wait_sec=wait_sec,
                                    output=f"ERROR: {exc}",
                                    backend_name=self.name,
                                )
                            anc_wait = time.monotonic() - anc_wait_t0
                            wait_sec = round(wait_sec + anc_wait, 2)
                            if not got_anc_lock:
                                return VerifyResult(
                                    exit_code=124,
                                    elapsed_sec=0.0,
                                    wait_sec=wait_sec,
                                    output=(
                                        f"ANCESTOR_STAGE_LOCK_TIMEOUT: could not acquire ancestor staging lock "
                                        f"for {req.oma_dir} within {lock_timeout:.0f}s"
                                    ),
                                    backend_name=self.name,
                                )
                        try:
                            if ancestors:
                                git_bin = self.cfg.tool_bin("git_bin", ("git",)) or "git"
                                for anc_id in ancestors:
                                    rel_anc = f"statements/{anc_id}.lean"
                                    try:
                                        anc_path = ensure_contained_path(
                                            req.oma_dir / rel_anc,
                                            req.oma_dir / "statements",
                                            allow_missing=True,
                                        )
                                    except ValueError:
                                        continue
                                    if is_link_or_junction(anc_path.parent) or is_link_or_junction(anc_path):
                                        continue
                                    try:
                                        if anc_path.is_file() and anc_path.stat().st_size > 0:
                                            continue
                                    except OSError:
                                        continue
                                    raw_anc = read_oma_git_blob(
                                        req.oma_dir,
                                        rel_anc,
                                        git_bin=git_bin,
                                        fallback_dirs=[self.cfg.paths.oma_root],
                                    )
                                    if raw_anc:
                                        anc_path.parent.mkdir(parents=True, exist_ok=True)
                                        atomic_write_bytes(anc_path, raw_anc)
                                        temp_anc_created.append(anc_path)

                            proc = run_managed_subprocess(
                                [bash, str(oma_sh), action, req.problem_id],
                                cwd=req.oma_dir,
                                env=env,
                                timeout=eff_timeout_sec,
                                budget=eff_budget,
                                rss_cap_mb=rss_cap_mb,
                                max_output_bytes=32 * 1024 * 1024,
                            )
                            out = (proc.stdout + "\n" + proc.stderr).strip()
                            rc = proc.returncode
                            if proc.timed_out:
                                out = f"VERIFY_TIMEOUT: oma.sh {action} exceeded {eff_timeout_sec}s\n{out}".strip()
                            elif req.check_only and rc == 0:
                                ok_v, v_err = _validate_oma_check_verdict(req.oma_dir, oma_sh, req.proof_path)
                                if not ok_v:
                                    rc = 2
                                    out = f"{v_err}\n{out}".strip()
                        finally:
                            for tp in temp_anc_created:
                                try:
                                    if not is_link_or_junction(tp):
                                        tp.unlink(missing_ok=True)
                                except OSError:
                                    pass
                finally:
                    if not req.check_only:
                        normalize_batch_tsv_crlf(batch_dir)
            finally:
                gate.release()

        return VerifyResult(
            exit_code=rc,
            elapsed_sec=round(max(0.0, time.monotonic() - t0 - anc_wait), 2),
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

    def capacity(self) -> dict[str, Any]:
        budget = self._budget()
        gate = CompileSlotGate(self.cfg, budget=budget, label="capacity")
        snap = gate.snapshot(reap=False)
        lake_bin = self.cfg.resolve_lake()
        ok = bool(lake_bin)
        active = int(snap.get("active_count", 0))
        total = int(snap.get("max_slots", budget.max_concurrent_compiles))
        free = max(0, total - active)
        return {
            "ok": ok,
            "backend_name": self.name,
            "total_slots": total,
            "active_slots": active,
            "free_slots": free,
            "compile_slots_active": active,
            "compile_slots_max": total,
        }

    def health_check(self) -> BackendHealth:
        t0 = time.monotonic()
        cap = self.capacity()
        ok = bool(cap["ok"])
        active = int(cap["active_slots"])
        total = int(cap["total_slots"])
        free = int(cap["free_slots"])
        msg = f"local ready ({free}/{total} slots free)" if ok else "local lake binary not found"
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return BackendHealth(
            ok=ok,
            backend_name=self.name,
            message=msg,
            latency_ms=elapsed_ms,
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
                    "latency_ms": round(elapsed_ms, 1),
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


_PLUGIN_PATH_LOCK = threading.Lock()


def _plugin_path_has_link_component(path: Path) -> bool:
    """Return True if any non-root ancestor or leaf component of `path` is a symlink or NTFS junction."""
    path_cls = type(path)

    def _walk(target: Path) -> bool:
        parts = target.parts
        if len(parts) <= 1:
            return False
        cur = path_cls(parts[0])
        for part in parts[1:]:
            if part in ("", "."):
                continue
            cur = cur / part
            if part == "..":
                continue
            if _is_macos_system_link(cur):
                continue
            if is_link_or_junction(cur):
                return True
        return False

    if path.is_absolute():
        raw_abs = path
    elif path.drive or path.root:
        raw_abs = path_cls(os.path.abspath(os.fspath(path)))
    else:
        raw_abs = path_cls(os.path.abspath(".")) / path

    if _walk(raw_abs):
        return True
    norm_abs = path_cls(os.path.normpath(os.fspath(raw_abs)))
    if norm_abs != raw_abs and _walk(norm_abs):
        return True
    return False


def _is_verified_user_private_group(gid: int) -> bool:
    """Return True iff `gid` is a verified POSIX User Private Group exclusively for the current user."""
    getuid = getattr(os, "getuid", None)
    getgid = getattr(os, "getgid", None)
    if not callable(getuid) or not callable(getgid):
        return False
    try:
        cur_uid = int(getuid())
        cur_gid = int(getgid())
        if int(gid) != cur_gid:
            return False
        import grp
        import pwd

        pw = pwd.getpwuid(cur_uid)
        cur_user = str(getattr(pw, "pw_name", "") or "").strip()
        if not cur_user:
            return False
        if getattr(pw, "pw_gid", cur_gid) != cur_gid:
            return False
        gr = grp.getgrgid(cur_gid)
        gr_name = str(getattr(gr, "gr_name", "") or "").strip()
        if gr_name != cur_user:
            return False
        members = {str(m).strip() for m in (getattr(gr, "gr_mem", ()) or ()) if str(m).strip()}
        if not members.issubset({cur_user}):
            return False
        getpwall = getattr(pwd, "getpwall", None)
        if callable(getpwall):
            for entry in getpwall():
                if getattr(entry, "pw_gid", None) == cur_gid and (
                    getattr(entry, "pw_uid", None) != cur_uid
                    or str(getattr(entry, "pw_name", "") or "").strip() != cur_user
                ):
                    return False
        return True
    except Exception:
        return False


def _validate_workspace_plugin_dir(target_dir: Path | str, *, label: str) -> Path | None:
    """Validate a workspace plugin directory (or `bin`/`Scripts` subdir) before exposing it."""
    raw_s = os.fspath(target_dir)
    if not raw_s or "\x00" in raw_s or is_unc_or_network_path(raw_s):
        print(
            f"[plugins] Refusing unsafe or network {label} directory: {target_dir}",
            file=sys.stderr,
            flush=True,
        )
        return None
    target_p = target_dir if isinstance(target_dir, Path) else Path(raw_s)
    if not target_p.is_absolute():
        abs_probe = os.path.abspath(raw_s)
        if is_unc_or_network_path(abs_probe):
            print(
                f"[plugins] Refusing network-resolved {label} directory: {target_dir}",
                file=sys.stderr,
                flush=True,
            )
            return None
    if _plugin_path_has_link_component(target_p):
        print(
            f"[plugins] Refusing symlink/junction {label} directory or ancestor: {target_dir}",
            file=sys.stderr,
            flush=True,
        )
        return None
    try:
        st = os.lstat(target_p)
    except FileNotFoundError:
        return None
    except OSError as exc:
        print(
            f"[plugins] Refusing unreadable {label} directory {target_dir}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return None
    if not stat.S_ISDIR(st.st_mode):
        return None
    if os.name != "nt":
        getuid = getattr(os, "getuid", None)
        if callable(getuid) and st.st_uid != getuid():
            print(
                f"[plugins] Refusing {label} directory not owned by current user: {target_dir}",
                file=sys.stderr,
                flush=True,
            )
            return None
        if st.st_mode & 0o002:
            print(
                f"[plugins] Refusing world-writable {label} directory "
                f"({oct(stat.S_IMODE(st.st_mode))}): {target_dir}",
                file=sys.stderr,
                flush=True,
            )
            return None
        if (st.st_mode & 0o020) and not _is_verified_user_private_group(st.st_gid):
            print(
                f"[plugins] Refusing group-writable {label} directory "
                f"({oct(stat.S_IMODE(st.st_mode))}): {target_dir}",
                file=sys.stderr,
                flush=True,
            )
            return None
    try:
        resolved = target_p.resolve()
    except (OSError, RuntimeError) as exc:
        print(
            f"[plugins] Refusing unresolvable {label} directory {target_dir}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return None
    if is_unc_or_network_path(resolved) or len(resolved.parts) <= 1:
        print(
            f"[plugins] Refusing unsafe resolved {label} directory: {resolved}",
            file=sys.stderr,
            flush=True,
        )
        return None
    return resolved


def _activate_workspace_plugins(plugins_dir: Path) -> None:
    """Safely expose `<workspace>/plugins` at the tail of `sys.path` (and its `bin`/`Scripts` dirs at the tail of `PATH`)."""
    resolved_dir = _validate_workspace_plugin_dir(plugins_dir, label="plugins")
    if resolved_dir is None:
        return
    with _PLUGIN_PATH_LOCK:
        resolved = str(resolved_dir)
        norm_resolved = os.path.normcase(os.path.normpath(resolved))
        existing_sp = {os.path.normcase(os.path.normpath(p)) for p in sys.path if p}
        if resolved not in sys.path and norm_resolved not in existing_sp:
            sys.path.append(resolved)
            importlib.invalidate_caches()
        cur_path = os.environ.get("PATH", "")
        path_parts = cur_path.split(os.pathsep) if cur_path else []
        norm_existing = {os.path.normcase(os.path.normpath(p)) for p in path_parts if p}
        additions: list[str] = []
        base_dir = plugins_dir if isinstance(plugins_dir, Path) else Path(os.fspath(plugins_dir))
        for sub in ("bin", "Scripts"):
            sdir = base_dir / sub
            sresolved = _validate_workspace_plugin_dir(sdir, label=f"plugins/{sub}")
            if sresolved is None:
                continue
            if not sresolved.is_relative_to(resolved_dir):
                continue
            sres = str(sresolved)
            key = os.path.normcase(os.path.normpath(sres))
            if key not in norm_existing:
                additions.append(sres)
                norm_existing.add(key)
        if additions:
            os.environ["PATH"] = (
                os.pathsep.join([*path_parts, *additions])
                if path_parts
                else os.pathsep.join(additions)
            )


def load_backend(cfg: FleetConfig, *, allow_plugins: bool | None = None) -> ComputeBackend:
    """Instantiate the configured backend provider (`local`, `ssh`, `http`, `hybrid`, or `module:ClassName`)."""
    bcfg = cfg.data.get("backend", {}) or {}
    provider = str(bcfg.get("provider") or "local").strip()
    options = bcfg.get("options") if isinstance(bcfg.get("options"), dict) else {}

    provider_low = provider.lower()
    if provider_low in ("", "local"):
        return LocalBackend(cfg, options=options)

    is_builtin = provider_low in _BUILTIN_BACKENDS
    resolved_provider = _BUILTIN_BACKENDS.get(provider_low, provider)
    if ":" not in resolved_provider:
        raise ValueError(
            f"Invalid backend provider '{provider}'. Expected 'local', 'ssh', 'http', 'hybrid', or 'package.module:ClassName'."
        )
    mod_name, cls_name = resolved_provider.split(":", 1)
    if not mod_name.strip() or not cls_name.strip():
        raise ValueError(
            f"Invalid backend provider '{provider}'. Expected 'local', 'ssh', 'http', 'hybrid', or 'package.module:ClassName'."
        )

    if not is_builtin:
        allowed = (
            cfg.is_trusted_for_plugins()
            if allow_plugins is None
            else bool(allow_plugins)
        )
        if not allowed:
            raise PermissionError(
                f"Refusing to load untrusted workspace plugin backend {provider!r}. "
                "Trust this workspace explicitly via trust_workspace_plugins(...) or "
                "opt in via path-scoped LTS_FLEET_TRUSTED_PLUGIN_ROOTS."
            )
        _activate_workspace_plugins(cfg.paths.plugins_dir)

    mod = importlib.import_module(mod_name)
    cls = getattr(mod, cls_name)
    if not is_builtin:
        if not isinstance(cls, type) or not all(
            callable(getattr(cls, m, None)) for m in ("compile", "verify", "refresh_queues")
        ):
            raise TypeError(
                f"Backend '{provider}' must resolve to a ComputeBackend class implementing compile, verify, and refresh_queues."
            )
    elif not callable(cls):
        raise TypeError(f"Backend '{provider}' is not callable.")
    instance = cls(cfg, options=options)
    if not isinstance(instance, ComputeBackend) or not hasattr(instance, "name"):
        raise TypeError(f"Backend '{provider}' does not implement the ComputeBackend protocol.")
    return instance
