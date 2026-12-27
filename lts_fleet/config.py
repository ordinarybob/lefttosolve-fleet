"""Configuration loader, atomic persistence, and cross-platform toolchain resolution for lts-fleet."""
from __future__ import annotations

import copy
import json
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
_VALID_GH_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")
_PLACEHOLDER_HANDLES = {"", "your_github_handle", "your-github-handle", "changeme"}
RESERVED_WORKER_IDS: frozenset[str] = frozenset({"fleet", "overseer", "refresher", "daemon_ctl"})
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

    @staticmethod
    def _normalize_data(raw: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise TypeError("fleet.config.json root must be a JSON object")
        explicit_names = raw.get("worker_names")
        if explicit_names is not None and not isinstance(explicit_names, list):
            raise TypeError("worker_names must be a list of strings")
        merged = _deep_merge(DEFAULT_CONFIG, raw)

        # Honor worker_count whenever worker_names was omitted or empty in raw input
        if not explicit_names:
            raw_wc = merged.get("worker_count", 4)
            if isinstance(raw_wc, bool):
                raise TypeError("worker_count must be an integer")
            merged["worker_names"] = default_worker_names(int(raw_wc))
        else:
            normed: list[str] = []
            for w in explicit_names:
                if not isinstance(w, str):
                    raise TypeError(f"worker_names entries must be strings, got {type(w).__name__}")
                normed.append(normalize_worker_id(w, allow_empty=False))
            merged["worker_names"] = normed
            if "worker_count" not in raw:
                merged["worker_count"] = len(merged["worker_names"])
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
