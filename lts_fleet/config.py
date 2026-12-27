"""Configuration loader, atomic persistence, and cross-platform toolchain resolution for lts-fleet."""
from __future__ import annotations

import copy
import json
import math
import os
import re
import secrets
import shlex
import shutil
import stat
import sys
import time
from pathlib import Path
from typing import Any

_VALID_WORKER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_VALID_POOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_VALID_GH_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")
_PLACEHOLDER_HANDLES = {"", "your_github_handle", "your-github-handle", "changeme"}
RESERVED_WORKER_IDS: frozenset[str] = frozenset({"fleet", "overseer", "refresher", "daemon_ctl", "hygiene"})
MAX_WORKERS = 64
SERVER_LEASE_CAP = 10
CONFIG_SCHEMA_VERSION = 2

VALID_HARNESSES: tuple[str, ...] = (
    "antigravity",
    "claude-code",
    "codex",
    "gemini-cli",
    "grok-build",
    "generic-mcp",
)
VALID_POOL_TIERS: tuple[str, ...] = (
    "any",
    "roots_and_leaves",
    "deep_and_rescue",
    "rescue_only",
)
VALID_QUOTA_POLICIES: tuple[str, ...] = (
    "cooldown_and_shift",
    "pause_pool",
)

DEFAULT_POOL: dict[str, Any] = {
    "name": "default",
    "harness": "antigravity",
    "model": "default",
    "workers": 4,
    "tier": "any",
    "max_attempt_minutes": 20,
    "daily_budget_usd": 0.0,
    "on_quota_hit": "cooldown_and_shift",
    "node_affinity": "any",
}

DEFAULT_CONFIG: dict[str, Any] = {
    "schema_version": CONFIG_SCHEMA_VERSION,
    "github_handle": "",
    "workspace_dir": ".",
    "aggressiveness": "balanced",  # quiet | balanced | max
    "pools": [copy.deepcopy(DEFAULT_POOL)],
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
        "submitters": 1,
        "flush_min_files": 5,
        "flush_idle_sec": 90,
        "send_watchdog_sec": 300,
        "ssh_key_path": "",
        "oma_sandbox": "auto",  # auto | on | off (Linux/WSL2 bwrap)
        "fork_sync_enabled": True,
    },
    "discovery": {
        "refresh_interval_sec": 480,
        "max_depth": 2,
        "block_depth_gte": 4,
        "statement_auditor": True,
    },
    "hygiene": {
        "enabled": True,
        "interval_sec": 60,
        "race_check_interval_sec": 90,
        "spot_check_interval_sec": 120,
        "auto_nudge_races": True,
        "auto_nudge_soundness": True,
        "orphan_guard_enabled": True,
        "orphan_guard_enforce": False,
        "max_worker_rss_mb": 14336,
        "scratch_prune_hours": 24,
        "artifact_prune_hours": 48,
    },
    "overseer": {
        "per_harness": True,
        "review_interval_minutes": 15,
        "north_star_metric": "verified_solves_per_hour",
        "claim_warn_minutes": 20,
        "claim_stale_minutes": 60,
        "idle_warn_minutes": 25,
        "max_proof_bytes": 524288,
        "ci_memory_ceiling_mb": 16384,
        "backlog_warn_count": 15,
        "backlog_warn_oldest_min": 20,
        "asymmetry_harvest_ratio": 2.0,
        "repeat_nudge_threshold": 2,
        "step_back_every_n_solves": 20,
        "max_meta_write_ratio": 0.70,
        "max_rerun_series": 4,
        "transient_skip_reason_patterns": [],
        "external_blocker": {
            "probe_cmd": "",
            "watch_files": [],
            "max_blocked_hours_before_recheck": 4.0,
        },
        "nudge_command_argv": [],
    },
    "backend": {
        "provider": "local",  # local | ssh | http | hybrid | package.module:ClassName
        "fallback_local": True,
        "nodes": [
            {
                "id": "local",
                "transport": "local",
                "tags": ["default"],
            }
        ],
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


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid non-standard JSON constant: {token!r}")


def is_link_or_junction(path: Path) -> bool:
    """Return True if `path` is a symlink or Windows NTFS junction/reparse point."""
    p = Path(path)
    try:
        if p.is_symlink():
            return True
    except OSError:
        return False
    isj = getattr(os.path, "isjunction", None)
    if callable(isj):
        try:
            if isj(p):
                return True
        except OSError:
            return False
    elif sys.platform == "win32":
        try:
            st = os.lstat(p)
            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            attrs = getattr(st, "st_file_attributes", 0)
            if bool(attrs & reparse_flag):
                return True
        except OSError:
            return False
    return False


def atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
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
        if mode is not None and sys.platform != "win32":
            os.chmod(tmp, mode)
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


def atomic_write_text(path: Path, text: str, *, mode: int | None = None) -> None:
    """Atomically write UTF-8 text with LF line endings."""
    atomic_write_bytes(path, text.replace("\r\n", "\n").encode("utf-8"), mode=mode)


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


def is_reserved_worker_id(worker: str) -> bool:
    """Return True if `worker` normalizes to a reserved internal engine ID or submitter*."""
    if not isinstance(worker, str):
        return False
    try:
        w = normalize_worker_id(worker, allow_empty=True)
    except ValueError:
        return False
    if not w:
        return False
    return w in RESERVED_WORKER_IDS or w.startswith("submitter")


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
        self.blocked_external_flag = self.claims_dir / "BLOCKED_EXTERNAL.flag"
        self.hygiene_snapshot_file = self.claims_dir / "hygiene_snapshot.json"
        self.overseer_state_file = self.claims_dir / "overseer_state.json"
        self.systematization_ledger_file = self.claims_dir / "systematization_ledger.jsonl"
        self.pool_state_file = self.claims_dir / "pool_state.json"
        self.armada_bus_file = self.claims_dir / "armada_bus.jsonl"
        self.rescue_dir = self.claims_dir / "rescue"
        self.staged_batches_dir = self.claims_dir / "staged_batches"
        self.verify_cache_dir = self.claims_dir / "verify_cache"
        self.atomic_tickets_dir = self.claims_dir / "atomic_tickets"
        self.cooldowns_dir = self.claims_dir / "cooldowns"
        self.lake_build_lock = self.claims_dir / "oma_lake_build.lock"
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
            self.rescue_dir,
            self.staged_batches_dir,
            self.verify_cache_dir,
            self.atomic_tickets_dir,
            self.cooldowns_dir,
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


def normalize_pools(raw_pools: Any) -> list[dict[str, Any]]:
    """Validate and normalize schema_version 2 worker pools with unique worker names across pools."""
    if raw_pools is None:
        raw_pools = [copy.deepcopy(DEFAULT_POOL)]
    if not isinstance(raw_pools, list) or not raw_pools:
        raise ValueError("pools must be a non-empty list of pool objects.")

    seen_pool_names: set[str] = set()
    used_workers: set[str] = set()
    normalized: list[dict[str, Any]] = []
    explicit_all: set[str] = set()

    # First pass: collect explicit worker names so auto-assigned labels never collide
    for idx, item in enumerate(raw_pools):
        if not isinstance(item, dict):
            raise TypeError(f"pools[{idx}] must be an object.")
        ew = item.get("worker_names")
        if ew is not None:
            if not isinstance(ew, list):
                raise TypeError(f"pools[{idx}].worker_names must be a list of strings.")
            for w in ew:
                if not isinstance(w, str):
                    raise TypeError(f"pools[{idx}].worker_names entries must be strings.")
                nw = normalize_worker_id(w, allow_empty=False)
                if is_reserved_worker_id(nw):
                    raise ValueError(f"pools[{idx}] contains reserved worker ID {nw!r}.")
                explicit_all.add(nw)

    auto_cursor = 0

    def _next_auto_label() -> str:
        nonlocal auto_cursor
        while True:
            lbl = _index_to_worker_label(auto_cursor)
            auto_cursor += 1
            if lbl not in used_workers and lbl not in explicit_all and not is_reserved_worker_id(lbl):
                return lbl

    total_workers = 0
    for idx, item in enumerate(raw_pools):
        p = _deep_merge(DEFAULT_POOL, item)
        name = str(p.get("name") or "").strip().lower()
        if not name or not _VALID_POOL_NAME_RE.fullmatch(name):
            raise ValueError(f"pools[{idx}].name {name!r} must match ^[a-z0-9][a-z0-9_-]{{0,63}}$.")
        if name in seen_pool_names:
            raise ValueError(f"Duplicate pool name {name!r}.")
        seen_pool_names.add(name)

        harness = str(p.get("harness") or "antigravity").strip().lower()
        if harness not in VALID_HARNESSES:
            raise ValueError(f"pools[{idx}].harness must be one of {', '.join(VALID_HARNESSES)}, got {harness!r}.")

        model = str(p.get("model") or "default").strip() or "default"

        tier = str(p.get("tier") or "any").strip().lower()
        if tier not in VALID_POOL_TIERS:
            raise ValueError(f"pools[{idx}].tier must be one of {', '.join(VALID_POOL_TIERS)}, got {tier!r}.")

        quota_pol = str(p.get("on_quota_hit") or "cooldown_and_shift").strip().lower()
        if quota_pol not in VALID_QUOTA_POLICIES:
            raise ValueError(
                f"pools[{idx}].on_quota_hit must be one of {', '.join(VALID_QUOTA_POLICIES)}, got {quota_pol!r}."
            )

        raw_max_min = p.get("max_attempt_minutes", 20)
        if isinstance(raw_max_min, bool) or not isinstance(raw_max_min, (int, float)) or not math.isfinite(float(raw_max_min)) or float(raw_max_min) < 1:
            raise ValueError(f"pools[{idx}].max_attempt_minutes must be a finite number >= 1.")

        raw_budget = p.get("daily_budget_usd", 0.0)
        if isinstance(raw_budget, bool) or not isinstance(raw_budget, (int, float)) or not math.isfinite(float(raw_budget)) or float(raw_budget) < 0:
            raise ValueError(f"pools[{idx}].daily_budget_usd must be a finite number >= 0.")

        node_aff = str(p.get("node_affinity") or "any").strip() or "any"

        explicit_wn = item.get("worker_names")
        if explicit_wn is not None:
            norm_names: list[str] = []
            for w in explicit_wn:
                nw = normalize_worker_id(str(w), allow_empty=False)
                if nw in used_workers:
                    raise ValueError(f"Duplicate worker ID {nw!r} across pools.")
                used_workers.add(nw)
                norm_names.append(nw)
            if not norm_names:
                raise ValueError(f"pools[{idx}].worker_names cannot be empty.")
            if "workers" in item:
                raw_w = item["workers"]
                if isinstance(raw_w, bool) or not isinstance(raw_w, int) or raw_w != len(norm_names):
                    raise ValueError(
                        f"pools[{idx}].workers ({raw_w!r}) must match len(worker_names) ({len(norm_names)})."
                    )
            w_count = len(norm_names)
        else:
            raw_w = p.get("workers", 4)
            if isinstance(raw_w, bool) or not isinstance(raw_w, int) or raw_w < 1 or raw_w > MAX_WORKERS:
                raise ValueError(f"pools[{idx}].workers must be an integer between 1 and {MAX_WORKERS}.")
            w_count = raw_w
            norm_names = []
            for _ in range(w_count):
                lbl = _next_auto_label()
                used_workers.add(lbl)
                norm_names.append(lbl)

        total_workers += w_count
        if total_workers > MAX_WORKERS:
            raise ValueError(f"Total workers across all pools ({total_workers}) exceeds maximum ({MAX_WORKERS}).")

        pool_out: dict[str, Any] = {
            "name": name,
            "harness": harness,
            "model": model,
            "workers": w_count,
            "tier": tier,
            "max_attempt_minutes": int(raw_max_min) if float(raw_max_min).is_integer() else round(float(raw_max_min), 2),
            "daily_budget_usd": round(float(raw_budget), 2),
            "on_quota_hit": quota_pol,
            "node_affinity": node_aff,
        }
        if explicit_wn is not None:
            pool_out["worker_names"] = norm_names
        else:
            pool_out["worker_names"] = norm_names
        normalized.append(pool_out)
    return normalized


class FleetConfig:
    """Loaded fleet configuration (schema_version 2) paired with resolved workspace paths."""

    @staticmethod
    def _normalize_data(raw: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise TypeError("fleet.config.json root must be a JSON object")
        legacy_keys = [k for k in ("worker_count", "worker_names", "submitter_count") if k in raw]
        if legacy_keys:
            raise ValueError(
                f"Legacy v1 config key(s) {legacy_keys} are not supported in schema_version {CONFIG_SCHEMA_VERSION}. "
                "Use `pools` and `submission.submitters` (run `lts-fleet init` to generate a v2 config)."
            )
        sv = raw.get("schema_version")
        if sv is not None and (isinstance(sv, bool) or sv != CONFIG_SCHEMA_VERSION):
            raise ValueError(f"Unsupported schema_version {sv!r}; expected {CONFIG_SCHEMA_VERSION}.")

        merged = _deep_merge(DEFAULT_CONFIG, raw)
        merged["schema_version"] = CONFIG_SCHEMA_VERSION
        merged["pools"] = normalize_pools(raw.get("pools"))

        sub = merged.get("submission")
        if not isinstance(sub, dict):
            raise TypeError("submission must be an object")
        raw_sub = sub.get("submitters", 1)
        if isinstance(raw_sub, bool) or not isinstance(raw_sub, int) or raw_sub < 1 or raw_sub > 4:
            raise ValueError("submission.submitters must be an integer between 1 and 4.")
        sub["submitters"] = raw_sub
        return merged

    def __init__(self, data: dict[str, Any], config_path: Path, *, load_error: str = ""):
        raw = data if isinstance(data, dict) else {}
        self.data = self._normalize_data(raw)
        self.config_path = config_path.resolve()
        self.load_error = load_error

        ws_val = self.data.get("workspace_dir")
        if ws_val is not None and not isinstance(ws_val, (str, os.PathLike)):
            raise TypeError("workspace_dir must be a string path")
        ws_raw = str(ws_val or ".").strip()
        ws = Path(ws_raw).expanduser()
        if not ws.is_absolute():
            ws = (self.config_path.parent / ws).resolve()
        self.paths = FleetPaths(ws)
        self._stat_key: tuple[int, int] | None = self._read_stat_key()

    def _read_stat_key(self) -> tuple[int, int] | None:
        try:
            st = self.config_path.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def reload_if_changed(self) -> bool:
        """Reload `self.data` in-place when `self.config_path` stat changed and parses cleanly."""
        stat_key = self._read_stat_key()
        if stat_key is None or stat_key == self._stat_key:
            return False
        try:
            raw = json.loads(
                self.config_path.read_text(encoding="utf-8"),
                parse_constant=_reject_json_constant,
            )
            if not isinstance(raw, dict):
                return False
            normalized = self._normalize_data(raw)
        except (json.JSONDecodeError, OSError, ValueError, TypeError):
            return False
        self.data = normalized
        self._stat_key = stat_key
        return True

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
                raw = json.loads(
                    cfg_path.read_text(encoding="utf-8"),
                    parse_constant=_reject_json_constant,
                )
                if not isinstance(raw, dict):
                    raise ValueError("fleet.config.json root must be a JSON object")
                return cls(raw, cfg_path, load_error=load_error)
            except (json.JSONDecodeError, OSError, ValueError, TypeError) as exc:
                bak = cfg_path.with_suffix(".json.bak")
                if bak.is_file():
                    try:
                        bak_raw = json.loads(
                            bak.read_text(encoding="utf-8"),
                            parse_constant=_reject_json_constant,
                        )
                        if not isinstance(bak_raw, dict):
                            raise ValueError(f"{bak.name} root must be a JSON object")
                        load_error = f"Corrupt {cfg_path.name} ({exc}); recovered from {bak.name}"
                        return cls(bak_raw, cfg_path, load_error=load_error)
                    except (json.JSONDecodeError, OSError, ValueError, TypeError):
                        pass
                if not allow_corrupt:
                    raise ValueError(
                        f"Could not parse {cfg_path}: {exc}. Fix the JSON or re-run `lts-fleet init`."
                    ) from exc
                load_error = f"Corrupt {cfg_path.name}: {exc}"
                return cls({}, cfg_path, load_error=load_error)
        return cls({}, cfg_path, load_error=load_error)

    def save(self) -> None:
        payload = json.dumps(self.data, indent=2, allow_nan=False) + "\n"
        if self.config_path.is_file():
            try:
                existing = self.config_path.read_bytes()
                if existing.strip():
                    parsed = json.loads(
                        existing.decode("utf-8"),
                        parse_constant=_reject_json_constant,
                    )
                    if isinstance(parsed, dict):
                        self._normalize_data(parsed)
                        atomic_write_bytes(self.config_path.with_suffix(".json.bak"), existing)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                pass
        atomic_write_text(self.config_path, payload)
        self._stat_key = self._read_stat_key()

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
    def pools(self) -> list[dict[str, Any]]:
        raw = self.data.get("pools")
        if not isinstance(raw, list) or not raw:
            return normalize_pools(None)
        return raw

    @property
    def worker_names(self) -> list[str]:
        out: list[str] = []
        for pool in self.pools:
            for w in pool.get("worker_names", []):
                out.append(normalize_worker_id(str(w), allow_empty=False))
        return out

    @property
    def worker_count(self) -> int:
        return len(self.worker_names)

    def worker_pool(self, worker: str) -> dict[str, Any] | None:
        try:
            w = normalize_worker_id(worker, allow_empty=False)
        except ValueError:
            return None
        for pool in self.pools:
            if w in pool.get("worker_names", []):
                return pool
        return None

    def worker_tier(self, worker: str) -> str:
        pool = self.worker_pool(worker)
        return str((pool or {}).get("tier") or "any")

    def worker_harness(self, worker: str) -> str:
        pool = self.worker_pool(worker)
        return str((pool or {}).get("harness") or "generic-mcp")

    def active_harnesses(self) -> list[str]:
        seen: list[str] = []
        for pool in self.pools:
            h = str(pool.get("harness") or "generic-mcp").strip().lower()
            if h and h not in seen:
                seen.append(h)
        return seen

    def set_single_pool_workers(
        self,
        count: int,
        *,
        names: list[str] | None = None,
        harness: str | None = None,
        model: str | None = None,
        tier: str | None = None,
    ) -> None:
        """Replace/resize the single default pool cleanly."""
        base = copy.deepcopy(self.pools[0]) if self.pools else copy.deepcopy(DEFAULT_POOL)
        base["workers"] = int(count)
        if names is not None:
            base["worker_names"] = list(names)
        else:
            base.pop("worker_names", None)
        if harness is not None:
            base["harness"] = harness
        if model is not None:
            base["model"] = model
        if tier is not None:
            base["tier"] = tier
        self.data["pools"] = normalize_pools([base])

    @property
    def submitter_count(self) -> int:
        sub = self.data.get("submission")
        raw = sub.get("submitters", 1) if isinstance(sub, dict) else 1
        try:
            n = int(raw)
        except (TypeError, ValueError):
            n = 1
        return max(1, min(4, n))

    @property
    def submitter_names(self) -> list[str]:
        return ["submitter" if i == 1 else f"submitter-{i}" for i in range(1, self.submitter_count + 1)]

    def tool_bin(self, key: str, fallbacks: tuple[str, ...] = ()) -> str | None:
        tools_raw = self.data.get("tools")
        tools = tools_raw if isinstance(tools_raw, dict) else {}
        configured = str(tools.get(key) or "").strip()
        candidates = [configured] if configured else []
        candidates.extend(fallbacks)
        for cand in candidates:
            if not cand:
                continue
            p = Path(cand).expanduser()
            # Only treat as explicit file path if it contains a separator or is absolute
            if p.is_absolute() or os.sep in cand or "/" in cand:
                if p.is_file():
                    if sys.platform == "win32" or os.access(p, os.X_OK):
                        return str(p.resolve())
                    continue
                found = shutil.which(cand)
                if found and (sys.platform == "win32" or os.access(found, os.X_OK)):
                    return found
                continue
            found = shutil.which(cand)
            if found:
                return found
        return None

    def resolve_bash(self) -> str | None:
        tools_raw = self.data.get("tools")
        tools = tools_raw if isinstance(tools_raw, dict) else {}
        explicit = str(tools.get("bash_bin") or "").strip()
        if explicit:
            p = Path(explicit).expanduser()
            if p.is_absolute() or os.sep in explicit or "/" in explicit:
                if p.is_file():
                    if sys.platform == "win32" or os.access(p, os.X_OK):
                        return str(p.resolve())
                else:
                    w = shutil.which(explicit)
                    if w and (sys.platform == "win32" or os.access(w, os.X_OK)):
                        return w
            else:
                w = shutil.which(explicit)
                if w and (sys.platform == "win32" or os.access(w, os.X_OK)):
                    return w

        found = shutil.which("bash")
        if found:
            low = found.replace("/", "\\").lower()
            if not (
                sys.platform == "win32"
                and any(
                    bad in low
                    for bad in ("\\system32\\bash.exe", "\\windowsapps\\bash.exe", "\\sysnative\\bash.exe")
                )
            ):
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
        sub_raw = self.data.get("submission")
        sub = sub_raw if isinstance(sub_raw, dict) else {}
        raw = str(sub.get("ssh_key_path") or "").strip()
        if not raw:
            return None
        p = Path(raw).expanduser()
        if not p.is_absolute():
            p = (self.paths.root / p).resolve()
        else:
            p = p.resolve()
        return p

    def ensure_tool_shims(
        self,
        *,
        shim_dir: Path | None = None,
        create: bool = True,
    ) -> Path | None:
        """Materialize small OS shims (`python3` across OSes, `timeout` -> `gtimeout` on macOS) for oma.sh."""
        bdir = shim_dir if shim_dir is not None else self.paths.bin_dir
        desired: dict[str, str] = {}

        if sys.platform == "win32":
            if sys.executable:
                py_posix = Path(sys.executable).resolve().as_posix()
                desired["python3"] = (
                    "#!/usr/bin/env bash\n"
                    "unset PYTHONHOME PYTHONPATH\n"
                    f'exec {shlex.quote(py_posix)} -s -X utf8 "$@"\n'
                )
        else:
            if sys.version_info >= (3, 10) and sys.executable:
                py_exec = str(Path(sys.executable).resolve())
                desired["python3"] = (
                    "#!/bin/sh\n"
                    "unset PYTHONHOME PYTHONPATH\n"
                    f'exec {shlex.quote(py_exec)} -s -X utf8 "$@"\n'
                )
            if sys.platform == "darwin" and not shutil.which("timeout"):
                gtimeout = shutil.which("gtimeout")
                if not gtimeout:
                    for cand_gt in (Path("/opt/homebrew/bin/gtimeout"), Path("/usr/local/bin/gtimeout")):
                        if cand_gt.is_file() and os.access(cand_gt, os.X_OK):
                            gtimeout = str(cand_gt)
                            break
                if gtimeout:
                    desired["timeout"] = f'#!/bin/sh\nexec {shlex.quote(gtimeout)} "$@"\n'

        if not desired:
            return None

        if not create:
            if bdir.is_dir() and all(
                (bdir / name).is_file() and (sys.platform == "win32" or os.access(bdir / name, os.X_OK))
                for name in desired
            ):
                return bdir
            return None

        def _write_shim(path: Path, content: str) -> None:
            if path.is_file():
                try:
                    existing = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    existing = None
                if existing == content:
                    if sys.platform != "win32":
                        try:
                            st = path.stat()
                            if (st.st_mode & 0o111) != 0o111:
                                os.chmod(path, 0o755)
                        except OSError:
                            pass
                    return
            atomic_write_text(path, content, mode=0o755)

        bdir.mkdir(parents=True, exist_ok=True)
        for name, content in desired.items():
            _write_shim(bdir / name, content)
        return bdir

    def resolve_elan_env(self) -> dict[str, str]:
        env = os.environ.copy()
        tools_raw = self.data.get("tools")
        tools = tools_raw if isinstance(tools_raw, dict) else {}
        cfg_elan = str(tools.get("elan_home") or "").strip()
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
            val = str(tools.get(key) or "").strip()
            if val and (os.sep in val or "/" in val):
                vp = Path(val).expanduser()
                if vp.is_file() and (sys.platform == "win32" or os.access(vp, os.X_OK)):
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
        create_shims: bool = True,
        shim_dir: Path | None = None,
    ) -> dict[str, str]:
        """Build clean environment for invoking upstream `tools/oma.sh` across all OSes."""
        env = self.resolve_elan_env()
        prepend: list[str] = []
        resolved_shim_dir = self.ensure_tool_shims(shim_dir=shim_dir, create=create_shims)
        if resolved_shim_dir is not None:
            prepend.append(str(resolved_shim_dir))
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
        sub_raw = self.data.get("submission")
        sub = sub_raw if isinstance(sub_raw, dict) else {}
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
