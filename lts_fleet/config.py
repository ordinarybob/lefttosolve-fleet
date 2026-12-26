"""Configuration loader, atomic persistence, and cross-platform toolchain resolution for lts-fleet."""
from __future__ import annotations

import copy
import json
import os
import re
import secrets
import shutil
import stat
import sys
import time
from pathlib import Path
from typing import Any

_VALID_WORKER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_VALID_GH_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")
_PLACEHOLDER_HANDLES = {"", "your_github_handle", "your-github-handle", "changeme"}
MAX_WORKERS = 64
SERVER_LEASE_CAP = 10

DEFAULT_CONFIG: dict[str, Any] = {
    "github_handle": "",
    "workspace_dir": ".",
    "worker_count": 4,
    "worker_names": ["a", "b", "c", "d"],
    "submitter_count": 1,
    "aggressiveness": "balanced",  # quiet | balanced | max
    "resources": {
        "max_concurrent_compiles": "auto",
        "lean_threads": "auto",
        "lean_memory_mb": "auto",
        "ram_reserve_gb": "auto",
        "compile_timeout_sec": 600,
        "slot_wait_timeout_sec": 900,
        "poll_interval_sec": 2.0,
    },
    "submission": {
        "mode": "site",  # site | pr
        "flush_min_files": 5,
        "flush_idle_sec": 90,
        "send_watchdog_sec": 300,
        "ssh_key_path": "",
        "oma_sandbox": "auto",  # auto | on | off (Linux/WSL2 bwrap)
    },
    "discovery": {
        "refresh_interval_sec": 480,
        "max_depth": 2,
        "block_depth_gte": 4,
    },
    "overseer": {
        "claim_warn_minutes": 20,
        "claim_stale_minutes": 60,
        "idle_warn_minutes": 25,
        "max_proof_bytes": 524288,
        "nudge_command_argv": [],
    },
    "backend": {
        "provider": "local",
        "options": {},
    },
    "tools": {
        "elan_home": "",
        "git_bin": "git",
        "gh_bin": "gh",
        "curl_bin": "curl",
        "bash_bin": "",
    },
}


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically write bytes via PID+random-nonce sibling temp file + fsync + replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    try:
        with tmp.open("wb") as f:
            f.write(data)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                tmp.replace(path)
                return
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.02 * (attempt + 1))
        if last_err is not None:
            raise last_err
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def atomic_write_text(path: Path, text: str) -> None:
    """Atomically write UTF-8 text with LF line endings."""
    atomic_write_bytes(path, text.replace("\r\n", "\n").encode("utf-8"))


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _index_to_worker_label(index: int) -> str:
    """Convert 0-based index into Excel-style lowercase worker label: a..z, aa..az, ba..."""
    chars: list[str] = []
    n = index
    while True:
        n, rem = divmod(n, 26)
        chars.append(chr(ord("a") + rem))
        if n == 0:
            break
        n -= 1
    return "".join(reversed(chars))


def default_worker_names(count: int) -> list[str]:
    count = max(1, min(MAX_WORKERS, int(count)))
    return [_index_to_worker_label(i) for i in range(count)]


def is_valid_github_handle(handle: str) -> bool:
    h = (handle or "").strip()
    if h.lower() in _PLACEHOLDER_HANDLES:
        return False
    return bool(_VALID_GH_HANDLE_RE.fullmatch(h))


def normalize_worker_id(worker: str, *, allow_empty: bool = True) -> str:
    """Normalize a worker identifier (stripping solver-/worker- prefixes) and guard against path traversal."""
    w = (worker or "").strip().lower()
    for prefix in ("solver-", "worker-"):
        if w.startswith(prefix):
            w = w[len(prefix) :]
            break
    if not w:
        if allow_empty:
            return ""
        raise ValueError("Worker ID cannot be empty.")
    if ".." in w or "/" in w or "\\" in w or not _VALID_WORKER_RE.fullmatch(w):
        raise ValueError(
            f"Invalid worker ID {worker!r}: must match ^[a-z0-9][a-z0-9_-]*$ with no path separators."
        )
    return w


def worker_dir_name(worker: str) -> str:
    w = normalize_worker_id(worker, allow_empty=False)
    if w.startswith("submitter"):
        return w
    return f"solver-{w}"


def find_config_path(explicit: str | Path | None = None, start_dir: Path | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    env_p = os.environ.get("LTS_FLEET_CONFIG", "").strip()
    if env_p:
        return Path(env_p).expanduser().resolve()
    cur = (start_dir or Path.cwd()).resolve()
    for candidate in [cur, *cur.parents]:
        p = candidate / "fleet.config.json"
        if p.is_file():
            return p
    return cur / "fleet.config.json"


class FleetPaths:
    """Resolved paths for a single-system fleet workspace."""

    def __init__(self, root: Path):
        self.root = root.resolve()
        self.config_file = self.root / "fleet.config.json"
        self.submit_env = self.root / "submit.env"
        self.oma_root = self.root / "open-math-agents"
        self.fc_root = self.root / "formal-conjectures"
        self.workers_dir = self.root / "workers"
        self.claims_dir = self.root / "claims"
        self.bin_dir = self.claims_dir / ".bin"
        self.slots_dir = self.claims_dir / "compile_slots"
        self.daemons_dir = self.claims_dir / "daemons"
        self.inbox_dir = self.claims_dir / "inbox"
        self.heartbeats_dir = self.claims_dir / "heartbeats"
        self.events_file = self.claims_dir / "events.jsonl"
        self.skip_file = self.claims_dir / "skip_targets.jsonl"
        self.raced_cache_file = self.claims_dir / "raced_cache.jsonl"
        self.api_backoff_file = self.claims_dir / "api_backoff.json"
        self.pending_cache_file = self.claims_dir / "pending_cache.json"
        self.paused_flag = self.claims_dir / "PAUSED.flag"
        self.project_paused_flag = self.claims_dir / "PROJECT_PAUSED.flag"
        self.send_lock = self.claims_dir / "send.lock"
        self.handoff_dir = self.workers_dir / "submitter" / "handoff"
        self.handoff_pending = self.handoff_dir / "pending"
        self.handoff_processing = self.handoff_dir / "processing"
        self.handoff_done = self.handoff_dir / "done"
        self.handoff_raced = self.handoff_dir / "raced"
        self.handoff_failed = self.handoff_dir / "failed"
        self.handoff_results = self.handoff_dir / "results.jsonl"
        self.handoff_done_index = self.handoff_dir / "done_index.txt"
        self.tree_queue = self.workers_dir / ".tree_queue.json"
        self.root_queue = self.workers_dir / ".root_queue.json"
        self.logs_dir = self.root / "logs"
        self.daemon_logs_dir = self.logs_dir / "daemons"
        self.ready_prompts_dir = self.root / "prompts" / "ready"

    def ensure_runtime_dirs(self) -> None:
        for d in (
            self.workers_dir,
            self.claims_dir,
            self.slots_dir,
            self.daemons_dir,
            self.inbox_dir,
            self.heartbeats_dir,
            self.handoff_pending,
            self.handoff_processing,
            self.handoff_done,
            self.handoff_raced,
            self.handoff_failed,
            self.logs_dir,
            self.daemon_logs_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    def worker_base(self, worker: str) -> Path:
        return self.workers_dir / worker_dir_name(worker)

    def worker_oma(self, worker: str) -> Path:
        return self.worker_base(worker) / "open-math-agents"

    def worker_fc(self, worker: str) -> Path:
        return self.worker_base(worker) / "formal-conjectures"

    def worker_scratch(self, worker: str) -> Path:
        return self.worker_base(worker) / "scratch"

    def submitter_base(self, name: str = "submitter") -> Path:
        safe = normalize_worker_id(name, allow_empty=False)
        return self.workers_dir / safe

    def submitter_oma(self, name: str = "submitter") -> Path:
        return self.submitter_base(name) / "open-math-agents"

    def submitter_fc(self, name: str = "submitter") -> Path:
        return self.submitter_base(name) / "formal-conjectures"

    def all_oma_repos(self) -> list[Path]:
        repos: list[Path] = []
        if self.oma_root.is_dir():
            repos.append(self.oma_root)
        if self.workers_dir.is_dir():
            for child in sorted(self.workers_dir.iterdir()):
                cand = child / "open-math-agents"
                if cand.is_dir():
                    repos.append(cand)
        return repos


class FleetConfig:
    """Loaded fleet configuration paired with resolved workspace paths."""

    def __init__(self, data: dict[str, Any], config_path: Path, *, load_error: str = ""):
        raw = data if isinstance(data, dict) else {}
        explicit_names = raw.get("worker_names")
        self.data = _deep_merge(DEFAULT_CONFIG, raw)
        self.config_path = config_path.resolve()
        self.load_error = load_error

        # Honor worker_count whenever worker_names was omitted or empty in raw input
        if not explicit_names:
            self.data["worker_names"] = default_worker_names(int(self.data.get("worker_count", 4)))
        else:
            self.data["worker_names"] = [normalize_worker_id(str(w), allow_empty=False) for w in explicit_names]
            if "worker_count" not in raw:
                self.data["worker_count"] = len(self.data["worker_names"])

        ws_raw = str(self.data.get("workspace_dir") or ".").strip()
        ws = Path(ws_raw).expanduser()
        if not ws.is_absolute():
            ws = (self.config_path.parent / ws).resolve()
        self.paths = FleetPaths(ws)

    @classmethod
    def load(
        cls,
        explicit_path: str | Path | None = None,
        start_dir: Path | None = None,
        *,
        allow_corrupt: bool = False,
    ) -> "FleetConfig":
        cfg_path = find_config_path(explicit_path, start_dir)
        load_error = ""
        if cfg_path.is_file():
            try:
                raw = json.loads(cfg_path.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    raise ValueError("fleet.config.json root must be a JSON object")
            except (json.JSONDecodeError, OSError, ValueError) as exc:
                bak = cfg_path.with_suffix(".json.bak")
                if bak.is_file():
                    try:
                        raw = json.loads(bak.read_text(encoding="utf-8"))
                        load_error = f"Corrupt {cfg_path.name} ({exc}); recovered from {bak.name}"
                        return cls(raw, cfg_path, load_error=load_error)
                    except Exception:
                        pass
                if not allow_corrupt:
                    raise ValueError(
                        f"Could not parse {cfg_path}: {exc}. Fix the JSON or re-run `lts-fleet init`."
                    ) from exc
                raw = {}
                load_error = f"Corrupt {cfg_path.name}: {exc}"
        else:
            raw = {}
        return cls(raw, cfg_path, load_error=load_error)

    def save(self) -> None:
        if self.config_path.is_file():
            try:
                existing = self.config_path.read_bytes()
                if existing.strip():
                    atomic_write_bytes(self.config_path.with_suffix(".json.bak"), existing)
            except OSError:
                pass
        atomic_write_text(self.config_path, json.dumps(self.data, indent=2) + "\n")

    @property
    def github_handle(self) -> str:
        raw = (os.environ.get("OMA_GITHUB_HANDLE") or self.data.get("github_handle") or "").strip()
        if raw.lower() in _PLACEHOLDER_HANDLES:
            return ""
        return raw

    @property
    def aggressiveness(self) -> str:
        val = (os.environ.get("LTS_AGGRESSIVENESS") or self.data.get("aggressiveness") or "balanced").strip().lower()
        return val if val in ("quiet", "balanced", "max") else "balanced"

    @property
    def worker_names(self) -> list[str]:
        return [normalize_worker_id(str(w), allow_empty=False) for w in self.data.get("worker_names", ["a", "b", "c", "d"])]

    @property
    def submitter_count(self) -> int:
        try:
            n = int(self.data.get("submitter_count", 1))
        except (TypeError, ValueError):
            n = 1
        return max(1, min(4, n))

    @property
    def submitter_names(self) -> list[str]:
        return ["submitter" if i == 1 else f"submitter-{i}" for i in range(1, self.submitter_count + 1)]

    def tool_bin(self, key: str, fallbacks: tuple[str, ...] = ()) -> str | None:
        configured = str(self.data.get("tools", {}).get(key) or "").strip()
        candidates = [configured] if configured else []
        candidates.extend(fallbacks)
        for cand in candidates:
            if not cand:
                continue
            p = Path(cand).expanduser()
            # Only treat as explicit file path if it contains a separator or is absolute
            if (p.is_absolute() or os.sep in cand or "/" in cand) and p.is_file():
                return str(p.resolve())
            found = shutil.which(cand)
            if found:
                return found
        return None

    def resolve_bash(self) -> str | None:
        explicit = str(self.data.get("tools", {}).get("bash_bin") or "").strip()
        if explicit:
            p = Path(explicit).expanduser()
            if p.is_file():
                return str(p.resolve())
            w = shutil.which(explicit)
            if w:
                return w

        found = shutil.which("bash")
        if found and not (sys.platform == "win32" and "system32\\bash.exe" in found.lower()):
            return found

        if sys.platform == "win32":
            # Derive Git Bash relative to configured/discovered git.exe first
            git_bin = self.tool_bin("git_bin", ("git",))
            cands: list[Path] = []
            if git_bin:
                gp = Path(git_bin).resolve()
                for root in (gp.parent.parent, gp.parent):
                    cands.append(root / "bin" / "bash.exe")
                    cands.append(root / "usr" / "bin" / "bash.exe")
            local_app = os.environ.get("LOCALAPPDATA", "")
            if local_app:
                cands.append(Path(local_app) / "Programs" / "Git" / "bin" / "bash.exe")
                cands.append(Path(local_app) / "Programs" / "Git" / "usr" / "bin" / "bash.exe")
            cands.extend(
                [
                    Path(r"C:\Program Files\Git\bin\bash.exe"),
                    Path(r"C:\Program Files\Git\usr\bin\bash.exe"),
                    Path(r"C:\Program Files (x86)\Git\bin\bash.exe"),
                ]
            )
            for c in cands:
                if c.is_file():
                    return str(c)
            # Never fall through to rejected WSL System32\bash.exe on native Windows
            return None

        return found

    def resolve_ssh_keygen(self) -> str | None:
        found = shutil.which("ssh-keygen")
        if found:
            return found
        if sys.platform == "win32":
            bash = self.resolve_bash()
            cands: list[Path] = []
            if bash:
                bp = Path(bash).resolve()
                cands.append(bp.parent.parent / "usr" / "bin" / "ssh-keygen.exe")
                cands.append(bp.parent / "ssh-keygen.exe")
            cands.extend(
                [
                    Path(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe"),
                    Path(r"C:\Program Files\Git\usr\bin\ssh-keygen.exe"),
                ]
            )
            for c in cands:
                if c.is_file():
                    return str(c)
        return None

    def resolve_ssh_key_path(self) -> Path | None:
        raw = str(self.data.get("submission", {}).get("ssh_key_path") or "").strip()
        if not raw:
            return None
        p = Path(raw).expanduser()
        if not p.is_absolute():
            p = (self.paths.root / p).resolve()
        else:
            p = p.resolve()
        return p

    def ensure_tool_shims(self) -> Path | None:
        """Materialize small OS shims (`python3` on Windows, `timeout` -> `gtimeout` on macOS) for oma.sh."""
        if sys.platform == "win32":
            bdir = self.paths.bin_dir
            bdir.mkdir(parents=True, exist_ok=True)
            py_posix = Path(sys.executable).resolve().as_posix()
            # Convert C:/... to /c/...? Git Bash executes quoted C:/... directly via exec
            shim = bdir / "python3"
            content = f'#!/usr/bin/env bash\nexec "{py_posix}" "$@"\n'
            if not shim.is_file() or shim.read_text(encoding="utf-8", errors="replace") != content:
                atomic_write_text(shim, content)
            return bdir
        if sys.platform == "darwin" and not shutil.which("timeout"):
            gtimeout = shutil.which("gtimeout")
            if gtimeout:
                bdir = self.paths.bin_dir
                bdir.mkdir(parents=True, exist_ok=True)
                shim = bdir / "timeout"
                content = f'#!/bin/sh\nexec "{gtimeout}" "$@"\n'
                if not shim.is_file() or shim.read_text(encoding="utf-8", errors="replace") != content:
                    atomic_write_text(shim, content)
                    try:
                        shim.chmod(shim.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                    except OSError:
                        pass
                return bdir
        return None

    def resolve_elan_env(self) -> dict[str, str]:
        env = os.environ.copy()
        cfg_elan = str(self.data.get("tools", {}).get("elan_home") or "").strip()
        if cfg_elan:
            elan_home = str(Path(cfg_elan).expanduser().resolve())
        elif env.get("ELAN_HOME", "").strip():
            elan_home = str(Path(env["ELAN_HOME"]).expanduser())
        else:
            default_elan = Path.home() / ".elan"
            elan_home = str(default_elan) if default_elan.is_dir() else ""

        prepend: list[str] = []
        if elan_home:
            env["ELAN_HOME"] = elan_home
            prepend.append(str(Path(elan_home) / "bin"))

        # Propagate custom tools.{git_bin,gh_bin,curl_bin} parent dirs to PATH for child scripts
        for key in ("git_bin", "gh_bin", "curl_bin"):
            val = str(self.data.get("tools", {}).get(key) or "").strip()
            if val and (os.sep in val or "/" in val):
                vp = Path(val).expanduser()
                if vp.is_file():
                    prepend.append(str(vp.resolve().parent))

        existing_parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
        new_parts: list[str] = []
        for p in prepend + existing_parts:
            if p and p not in new_parts:
                new_parts.append(p)
        env["PATH"] = os.pathsep.join(new_parts)
        return env

    def resolve_lake(self, env: dict[str, str] | None = None) -> str | None:
        e = env if env is not None else self.resolve_elan_env()
        return shutil.which("lake", path=e.get("PATH"))

    def resolve_oma_env(
        self,
        fc_dir: Path,
        *,
        bash_bin: str | None = None,
        disable_auto_send: bool = False,
    ) -> dict[str, str]:
        """Build clean environment for invoking upstream `tools/oma.sh` across all OSes."""
        env = self.resolve_elan_env()
        prepend: list[str] = []
        shim_dir = self.ensure_tool_shims()
        if shim_dir is not None:
            prepend.append(str(shim_dir))
        if sys.platform == "win32":
            b = bash_bin or self.resolve_bash()
            if b:
                bp = Path(b).resolve()
                # Ensure POSIX tools (awk/sed/grep) in Git\usr\bin are on PATH
                usr_bin = bp.parent if bp.parent.name.lower() == "bin" and bp.parent.parent.name.lower() == "usr" else (bp.parent.parent / "usr" / "bin")
                if usr_bin.is_dir():
                    prepend.append(str(usr_bin))
        if prepend:
            parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
            merged: list[str] = []
            for p in prepend + parts:
                if p and p not in merged:
                    merged.append(p)
            env["PATH"] = os.pathsep.join(merged)

        env["OMA_FC"] = fc_dir.resolve().as_posix() if sys.platform == "win32" else str(fc_dir.resolve())
        sub = self.data.get("submission", {}) or {}
        env["OMA_SUBMIT"] = str(sub.get("mode", "site"))
        if disable_auto_send:
            env["OMA_BATCH"] = "1"
            env["OMA_BATCH_MAX"] = "999999"
            env["OMA_BATCH_MINUTES"] = "999999"
        ssh_key = self.resolve_ssh_key_path()
        if ssh_key is not None:
            env["OMA_SSH_KEY"] = ssh_key.as_posix() if sys.platform == "win32" else str(ssh_key)
        sandbox = str(sub.get("oma_sandbox") or "auto").strip().lower()
        if sandbox in ("on", "off"):
            env["OMA_SANDBOX"] = sandbox
        return env
