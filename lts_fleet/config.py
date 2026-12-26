"""Configuration loader and canonical workspace path layout for lts-fleet."""
from __future__ import annotations

import copy
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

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
        "batch_max": 5,
        "flush_min_files": 5,
        "flush_idle_sec": 90,
        "send_watchdog_sec": 120,
        "ssh_key_path": "",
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
        "nudge_command_template": "",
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


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def default_worker_names(count: int) -> list[str]:
    count = max(1, min(10, int(count)))
    letters = "abcdefghij"
    return [letters[i] for i in range(count)]


def normalize_worker_id(worker: str) -> str:
    w = (worker or "").strip().lower()
    if w.startswith("solver-"):
        w = w[len("solver-"):]
    return w


def worker_dir_name(worker: str) -> str:
    w = normalize_worker_id(worker)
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
        self.slots_dir = self.claims_dir / "compile_slots"
        self.inbox_dir = self.claims_dir / "inbox"
        self.heartbeats_dir = self.claims_dir / "heartbeats"
        self.events_file = self.claims_dir / "events.jsonl"
        self.skip_file = self.claims_dir / "skip_targets.jsonl"
        self.raced_cache_file = self.claims_dir / "raced_cache.jsonl"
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
        self.tree_queue = self.workers_dir / ".tree_queue.json"
        self.root_queue = self.workers_dir / ".root_queue.json"
        self.logs_dir = self.root / "logs"

    def ensure_runtime_dirs(self) -> None:
        for d in (
            self.workers_dir,
            self.claims_dir,
            self.slots_dir,
            self.inbox_dir,
            self.heartbeats_dir,
            self.handoff_pending,
            self.handoff_processing,
            self.handoff_done,
            self.handoff_raced,
            self.handoff_failed,
            self.logs_dir,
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
        return self.workers_dir / name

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

    def __init__(self, data: dict[str, Any], config_path: Path):
        self.data = _deep_merge(DEFAULT_CONFIG, data)
        self.config_path = config_path.resolve()
        ws_raw = str(self.data.get("workspace_dir") or ".").strip()
        ws = Path(ws_raw).expanduser()
        if not ws.is_absolute():
            ws = (self.config_path.parent / ws).resolve()
        self.paths = FleetPaths(ws)
        if not self.data.get("worker_names"):
            self.data["worker_names"] = default_worker_names(int(self.data.get("worker_count", 4)))

    @classmethod
    def load(cls, explicit_path: str | Path | None = None, start_dir: Path | None = None) -> "FleetConfig":
        cfg_path = find_config_path(explicit_path, start_dir)
        if cfg_path.is_file():
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        else:
            raw = {}
        return cls(raw, cfg_path)

    def save(self) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps(self.data, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    @property
    def github_handle(self) -> str:
        return (os.environ.get("OMA_GITHUB_HANDLE") or self.data.get("github_handle") or "").strip()

    @property
    def aggressiveness(self) -> str:
        val = (os.environ.get("LTS_AGGRESSIVENESS") or self.data.get("aggressiveness") or "balanced").strip().lower()
        return val if val in ("quiet", "balanced", "max") else "balanced"

    @property
    def worker_names(self) -> list[str]:
        return [normalize_worker_id(w) for w in self.data.get("worker_names", ["a", "b", "c", "d"])]

    def tool_bin(self, key: str, fallbacks: tuple[str, ...] = ()) -> str | None:
        configured = str(self.data.get("tools", {}).get(key) or "").strip()
        candidates = [configured] if configured else []
        candidates.extend(fallbacks)
        for cand in candidates:
            if not cand:
                continue
            p = Path(cand).expanduser()
            if p.is_file():
                return str(p)
            found = shutil.which(cand)
            if found:
                return found
        return None

    def resolve_bash(self) -> str | None:
        found = self.tool_bin("bash_bin", ("bash",))
        if found and not (sys.platform == "win32" and "system32\\bash.exe" in found.lower()):
            return found
        if sys.platform == "win32":
            for cand in (
                r"C:\Program Files\Git\bin\bash.exe",
                r"C:\Program Files\Git\usr\bin\bash.exe",
                r"C:\Program Files (x86)\Git\bin\bash.exe",
            ):
                if Path(cand).is_file():
                    return cand
        return found

    def resolve_elan_env(self) -> dict[str, str]:
        env = os.environ.copy()
        elan_home = str(self.data.get("tools", {}).get("elan_home") or "").strip()
        if not elan_home:
            default_elan = Path.home() / ".elan"
            if default_elan.is_dir():
                elan_home = str(default_elan)
        if elan_home:
            env["ELAN_HOME"] = elan_home
            elan_bin = str(Path(elan_home) / "bin")
            if elan_bin not in env.get("PATH", ""):
                env["PATH"] = elan_bin + os.pathsep + env.get("PATH", "")
        return env
