"""Interactive single-system `init` wizard and `doctor` preflight checks."""
from __future__ import annotations

import contextlib
import hashlib
import inspect
import json
import os
import re
import secrets
import shlex
import shutil
import site
import stat
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Iterator

from . import config as _config_mod
from . import resources as _resources_mod
from .backend import BackendHealth, load_backend
from .config import (
    CONFIG_SCHEMA_VERSION,
    FleetConfig,
    MAX_WORKERS,
    SERVER_LEASE_CAP,
    atomic_write_bytes,
    atomic_write_text,
    default_worker_names,
    is_valid_github_handle,
    normalize_pools,
    normalize_worker_id,
    worker_dir_name,
)
from .daemon_ctl import daemon_status
from .events import utc_now_iso
from .resources import (
    AGGRESSIVENESS_PROFILES,
    HostSnapshot,
    compute_budget,
    host_boot_id,
    lock_owner_is_alive,
    pid_is_alive,
    probe_host,
    process_start_id,
    terminate_process_tree,
)
from .submitter import _acquire_send_lock, _oma_batch_lock_is_live, _release_send_lock

OMA_UPSTREAM_URL = "https://github.com/lefttosolve2/open-math-agents.git"
FC_UPSTREAM_URL = "https://github.com/google-deepmind/formal-conjectures.git"
_RESERVED_WORKER_IDS = frozenset({"fleet", "overseer", "refresher", "daemon_ctl"})
_SSH_KEY_LOCKS_GUARD = threading.Lock()
_SSH_KEY_LOCKS: dict[str, threading.Lock] = {}
_PACKAGES_STAMP_FILE = ".lts_packages_stamp"
_GIT_LOCK_ERR_RE = re.compile(r"index\.lock|HEAD\.lock|cannot lock ref|Unable to create .*\.lock", re.I)


def is_link_or_junction(path: Path) -> bool:
    """Return True if `path` is a symlink or Windows NTFS junction/reparse point (Python 3.10+ safe)."""
    fn = getattr(_config_mod, "is_link_or_junction", None)
    if callable(fn):
        return bool(fn(path))
    try:
        if path.is_symlink():
            return True
    except OSError:
        pass
    isj = getattr(os.path, "isjunction", None)
    if callable(isj):
        try:
            if isj(str(path)):
                return True
        except OSError:
            pass
    if sys.platform == "win32":
        try:
            st = os.lstat(str(path))
            attrs = getattr(st, "st_file_attributes", 0)
            reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
            if attrs & reparse:
                return True
        except OSError:
            pass
    return False


def is_reserved_worker_id(worker: str) -> bool:
    """Return True if `worker` collides with an internal engine or submitter identifier."""
    fn = getattr(_config_mod, "is_reserved_worker_id", None)
    if callable(fn):
        return bool(fn(worker))
    try:
        w = normalize_worker_id(worker, allow_empty=True)
    except ValueError:
        return False
    return w in _RESERVED_WORKER_IDS or w.startswith("submitter")


def _sub_cfg(cfg: FleetConfig) -> dict[str, Any]:
    raw = cfg.data.get("submission")
    return raw if isinstance(raw, dict) else {}


def _run(
    cmd: list[str],
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    capture: bool = False,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=capture,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=check,
    )


def _doctor_probe_run(
    cmd: list[str],
    *,
    timeout: float,
    env: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str] | None, str]:
    """Run a bounded diagnostic subprocess with stdin detached, returning `(res, err_msg)`."""
    try:
        res = subprocess.run(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return res, ""
    except subprocess.TimeoutExpired:
        return None, f"timed out after {timeout:.0f}s"
    except OSError as exc:
        return None, str(exc)


def _git_win_flags() -> list[str]:
    if sys.platform == "win32":
        return ["-c", "core.longpaths=true", "-c", "core.autocrlf=false"]
    return []


def _configure_git_repo_win(git_bin: str, repo: Path) -> None:
    if sys.platform != "win32":
        return
    _run([git_bin, "-C", str(repo), "config", "core.longpaths", "true"], check=False, capture=True, timeout=15)
    _run([git_bin, "-C", str(repo), "config", "core.autocrlf", "false"], check=False, capture=True, timeout=15)


def _unlink_link_or_junction(path: Path) -> None:
    """Unlink a single symlink or Windows NTFS junction without descending into its target."""
    if sys.platform == "win32" and not path.is_symlink():
        try:
            os.rmdir(str(path))
            return
        except OSError:
            pass
    try:
        os.unlink(str(path))
    except OSError:
        os.rmdir(str(path))


def _unlink_nested_reparse_points(root: Path) -> None:
    """Recursively remove nested symlinks and NTFS junctions inside `root` without following targets."""
    stack: list[Path] = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(str(cur)) as it:
                entries = list(it)
        except PermissionError:
            try:
                os.chmod(str(cur), stat.S_IRWXU)
                with os.scandir(str(cur)) as it:
                    entries = list(it)
            except OSError:
                continue
        except OSError:
            continue
        for entry in entries:
            ep = Path(entry.path)
            if is_link_or_junction(ep):
                _unlink_link_or_junction(ep)
            else:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(ep)
                except OSError:
                    pass


def _rmtree_safe(path: Path) -> None:
    """Safely remove a file, symlink, Windows NTFS junction, or directory tree without descending into junctions.

    Clears read-only attributes (e.g. Windows `.git/objects/pack/*`) and raises `OSError` if `path`
    still exists after removal.
    """
    if not os.path.lexists(str(path)):
        return

    if is_link_or_junction(path):
        _unlink_link_or_junction(path)
        if os.path.lexists(str(path)):
            raise OSError(f"Failed to unlink link/junction: {path}")
        return

    if not path.is_dir():
        try:
            os.unlink(str(path))
        except PermissionError:
            try:
                os.chmod(str(path), stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
            os.unlink(str(path))
        if os.path.lexists(str(path)):
            raise OSError(f"Failed to remove file: {path}")
        return

    # Strip nested symlinks and NTFS junctions BEFORE shutil.rmtree so Python 3.10-3.11 never descends into targets.
    _unlink_nested_reparse_points(path)

    def _on_rm_error(func: Any, p: str, _exc: Any) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        if sys.platform != "win32":
            try:
                parent = os.path.dirname(p)
                if parent:
                    st_p = os.lstat(parent)
                    os.chmod(parent, st_p.st_mode | stat.S_IWUSR | stat.S_IXUSR)
            except OSError:
                pass
        func(p)

    last_exc: OSError | None = None
    for attempt in range(3):
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(path, onexc=_on_rm_error)
            else:
                shutil.rmtree(path, onerror=_on_rm_error)
            last_exc = None
            break
        except FileNotFoundError:
            last_exc = None
            break
        except OSError as exc:
            last_exc = exc
            if attempt < 2:
                time.sleep(0.05 * (attempt + 1))

    if os.path.lexists(str(path)):
        raise OSError(f"Failed to remove path {path}: {last_exc or 'path still exists'}") from last_exc


def _remove_path(p: Path) -> None:
    """Safely remove a file, symlink, Windows junction, or directory."""
    _rmtree_safe(p)


def _sweep_stale_tmp_dirs(parent: Path, prefix: str, suffix: str = ".tmp") -> None:
    """Sweep dead-PID sibling temporary directories left behind by crashed clones or copies."""
    if not parent.is_dir():
        return
    try:
        entries = list(parent.iterdir())
    except OSError:
        return
    for cand in entries:
        name = cand.name
        if not (name.startswith(prefix) and name.endswith(suffix)):
            continue
        middle = name[len(prefix) : -len(suffix)]
        pid_part = middle.split(".", 1)[0]
        if not pid_part.isdigit():
            continue
        pid = int(pid_part)
        if pid == os.getpid() or pid_is_alive(pid):
            continue
        try:
            _rmtree_safe(cand)
        except OSError:
            pass


def _create_dir_link(link_path: Path, target_path: Path) -> None:
    """Create a symlink (or NTFS junction on Windows without Developer Mode), replacing stale/mismatched links."""
    target_has_mathlib = (target_path / "mathlib").is_dir()
    is_lake_pkgs = link_path.name == "packages" and link_path.parent.name == ".lake"
    if os.path.lexists(str(link_path)):
        valid_existing = False
        if link_path.exists():
            try:
                same_target = link_path.resolve() == target_path.resolve()
            except OSError:
                same_target = False
            if same_target:
                if is_lake_pkgs and target_has_mathlib:
                    valid_existing = (link_path / "mathlib").is_dir()
                else:
                    valid_existing = True
        if valid_existing:
            return
        # Dangling, mismatched, or incomplete link/directory — remove cleanly before recreating
        _remove_path(link_path)

    link_path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        # Create NTFS junction via PowerShell + env vars (never cmd.exe) so &|<>^!()% never undergo shell parsing
        lp_s = str(link_path)
        tp_s = str(target_path.resolve() if target_path.exists() else target_path)
        ps_env = os.environ.copy()
        ps_env["LTS_LINK"] = lp_s
        ps_env["LTS_TARGET"] = tp_s
        try:
            res = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "New-Item -ItemType Junction -Path $env:LTS_LINK "
                    "-Target ([Management.Automation.WildcardPattern]::Escape($env:LTS_TARGET)) "
                    "-ErrorAction Stop | Out-Null",
                ],
                env=ps_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            if res.returncode == 0 and is_link_or_junction(link_path):
                try:
                    if not target_path.exists() or link_path.resolve() == target_path.resolve():
                        return
                except OSError:
                    pass
                _remove_path(link_path)
        except (OSError, subprocess.TimeoutExpired):
            pass
    try:
        os.symlink(str(target_path), str(link_path), target_is_directory=True)
    except OSError as exc:
        raise RuntimeError(
            f"Could not link {link_path} -> {target_path}: {exc}. "
            "On Windows, ensure the workspace is on an NTFS volume (or enable Developer Mode)."
        ) from exc


def _swap_dir_into_place(tmp: Path, dst: Path) -> None:
    """Atomically move `tmp` into `dst`, safely replacing any existing file/link/directory at `dst`."""
    if not os.path.lexists(str(dst)):
        tmp.replace(dst)
        return
    if is_link_or_junction(dst) or not dst.is_dir():
        _rmtree_safe(dst)
        tmp.replace(dst)
        return
    old = dst.parent / f".{dst.name}.old.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    _rmtree_safe(old)
    dst.replace(old)
    try:
        tmp.replace(dst)
    except BaseException:
        if not os.path.lexists(str(dst)) and os.path.lexists(str(old)):
            try:
                old.replace(dst)
            except OSError:
                pass
        raise
    try:
        _rmtree_safe(old)
    except OSError:
        pass


def _hardlink_or_copy_tree(src: Path, dst: Path, *, stamp: str = "") -> None:
    """Create a self-contained directory tree using CoW reflinks / same-FS hardlinks (fallback to copy)."""
    src_has_mathlib = (src / "mathlib").is_dir()
    if not is_link_or_junction(dst) and dst.is_dir():
        mathlib_ok = (not src_has_mathlib) or (dst / "mathlib").is_dir()
        if mathlib_ok:
            if not stamp:
                return
            stamp_p = dst / _PACKAGES_STAMP_FILE
            try:
                if stamp_p.is_file() and stamp_p.read_text(encoding="utf-8", errors="replace").strip() == stamp:
                    return
            except OSError:
                pass

    dst.parent.mkdir(parents=True, exist_ok=True)
    _sweep_stale_tmp_dirs(dst.parent, f".{dst.name}.")
    _sweep_stale_tmp_dirs(dst.parent, f".{dst.name}.old.")
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.tmp"
    _rmtree_safe(tmp)

    try:
        copied = False
        # Try strict CoW reflink first (--reflink=always fails fast on ext4), then zero-copy hardlinks (-al)
        if sys.platform != "win32" and shutil.which("cp"):
            for flags in (["-a", "--reflink=always"], ["-al"]):
                res = subprocess.run(
                    ["cp", *flags, str(src), str(tmp)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if res.returncode == 0 and tmp.is_dir():
                    copied = True
                    break
                _rmtree_safe(tmp)

        if not copied:
            # Pure-Python portable hardlink-with-copy fallback
            def _link_or_copy(s: str, d: str) -> None:
                try:
                    os.link(s, d)
                except OSError:
                    shutil.copy2(s, d)

            shutil.copytree(src, tmp, symlinks=True, copy_function=_link_or_copy)

        if stamp:
            atomic_write_text(tmp / _PACKAGES_STAMP_FILE, stamp + "\n")
        _swap_dir_into_place(tmp, dst)
    except BaseException:
        try:
            _rmtree_safe(tmp)
        except OSError:
            pass
        raise


def _needs_self_contained_bwrap_checkout(cfg: FleetConfig) -> bool:
    """True on Linux/WSL2 when bubblewrap is installed and oma_sandbox is not explicitly 'off'."""
    if not sys.platform.startswith("linux"):
        return False
    mode = str(_sub_cfg(cfg).get("oma_sandbox") or "auto").strip().lower()
    if mode == "off":
        return False
    return bool(shutil.which("bwrap"))


def _compute_packages_stamp(fc_root: Path, want_fc_commit: str) -> str:
    parts = [want_fc_commit or "", str(fc_root.resolve())]
    manifest = fc_root / "lake-manifest.json"
    if manifest.is_file():
        try:
            parts.append(hashlib.sha256(manifest.read_bytes()).hexdigest()[:16])
        except OSError:
            pass
    mathlib_dir = fc_root / ".lake" / "packages" / "mathlib"
    if mathlib_dir.is_dir():
        try:
            parts.append(f"mathlib:{int(mathlib_dir.stat().st_mtime)}")
        except OSError:
            pass
    return "|".join(parts)


def _has_lakefile(fc_dir: Path) -> bool:
    return (fc_dir / "lakefile.toml").is_file() or (fc_dir / "lakefile.lean").is_file()


def _fc_has_working_files(fc_dir: Path) -> bool:
    try:
        return any(
            p.name not in (".git", ".lake", "OMAStatements", "OMAReductions")
            for p in fc_dir.iterdir()
        )
    except OSError:
        return False


def _fc_checkout_is_complete(fc_dir: Path, ref_fc_root: Path | None = None) -> bool:
    if not (fc_dir / ".git").exists():
        return False
    has_tc = (fc_dir / "lean-toolchain").is_file()
    has_lf = _has_lakefile(fc_dir)
    if has_tc and has_lf:
        return True
    if ref_fc_root is not None:
        if (ref_fc_root / "lean-toolchain").is_file() and not has_tc:
            return False
        if _has_lakefile(ref_fc_root) and not has_lf:
            return False
        return _fc_has_working_files(fc_dir)
    return False


def _resolve_git_dir(repo: Path) -> Path | None:
    dot_git = repo / ".git"
    if dot_git.is_dir():
        return dot_git
    if dot_git.is_file():
        try:
            first = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
            if first.lower().startswith("gitdir:"):
                raw_gd = first.split(":", 1)[1].strip()
                gd = Path(raw_gd)
                if not gd.is_absolute():
                    gd = (repo / gd).resolve()
                return gd if gd.is_dir() else None
        except (OSError, IndexError):
            return None
    return None


def _clear_stale_git_locks(repo: Path, *, max_age_sec: float = 60.0, force_static: bool = False) -> list[str]:
    """Remove stale `.git/*.lock` files whose owning process is dead or aged beyond `max_age_sec`."""
    gdir = _resolve_git_dir(repo)
    if gdir is None:
        return []
    now = time.time()
    cleaned: list[str] = []
    candidates: list[Path] = []
    for rel in ("index.lock", "HEAD.lock", "shallow.lock", "packed-refs.lock"):
        p = gdir / rel
        if p.is_file() and not is_link_or_junction(p):
            candidates.append(p)
    for pat in ("refs/remotes/upstream/*.lock", "refs/oma/**/*.lock"):
        for p in gdir.glob(pat):
            if p.is_file() and not is_link_or_junction(p):
                candidates.append(p)

    for lf in candidates:
        try:
            st = lf.stat()
            age = now - st.st_mtime
            stale = age > max_age_sec
            if not stale and st.st_size > 0 and st.st_size < 4096:
                try:
                    raw = lf.read_text(encoding="utf-8", errors="replace").strip()
                    if raw.startswith("{"):
                        meta = json.loads(raw)
                        if isinstance(meta, dict) and meta.get("pid") and not lock_owner_is_alive(meta):
                            stale = True
                    elif raw.isdigit() and not pid_is_alive(int(raw)):
                        stale = True
                except Exception:
                    pass
            if not stale and force_static and st.st_size == 0:
                # Re-check after a short beat so an active git process writing the lock is untouched
                time.sleep(0.15)
                try:
                    st2 = lf.stat()
                    if st2.st_mtime == st.st_mtime and st2.st_size == 0:
                        stale = True
                except OSError:
                    continue
            if stale:
                lf.unlink(missing_ok=True)
                cleaned.append(str(lf.relative_to(gdir)))
        except OSError:
            continue
    return cleaned


def inspect_workspace_readiness(cfg: FleetConfig) -> dict[str, Any]:
    """Pure-filesystem single source of truth for workspace, worktree, Mathlib, and bwrap readiness."""
    has_config = cfg.config_path.is_file()
    be_cfg = cfg.data.get("backend")
    provider = str((be_cfg if isinstance(be_cfg, dict) else {}).get("provider") or "local").strip().lower()
    is_local_backend = provider == "local"

    oma_present = (cfg.paths.oma_root / ".git").exists() and (cfg.paths.oma_root / "tools" / "oma.sh").is_file()
    fc_present = (cfg.paths.fc_root / ".git").exists()
    mathlib_present = (cfg.paths.fc_root / ".lake" / "packages" / "mathlib").is_dir()
    bwrap_needed = _needs_self_contained_bwrap_checkout(cfg)

    ready_workers: list[str] = []
    missing_workers: list[str] = []
    for w in cfg.worker_names:
        w_oma = cfg.paths.worker_oma(w)
        w_fc = cfg.paths.worker_fc(w)
        oma_ok = (w_oma / ".git").exists() and (w_oma / "tools" / "oma.sh").is_file()
        fc_ok = (not is_local_backend) or (
            (w_fc / ".git").exists() and (w_fc / ".lake" / "packages" / "mathlib").is_dir()
        )
        if oma_ok and fc_ok:
            ready_workers.append(w)
        else:
            missing_workers.append(w)

    ready_submitters: list[str] = []
    missing_submitters: list[str] = []
    bwrap_incompatible_submitters: list[str] = []
    for sname in cfg.submitter_names:
        s_oma = cfg.paths.submitter_oma(sname)
        s_fc = cfg.paths.submitter_fc(sname)
        s_oma_ok = (s_oma / ".git").exists() and (s_oma / "tools" / "oma.sh").is_file()
        s_fc_git_ok = (s_fc / ".git").exists()
        s_mathlib_ok = (not is_local_backend) or (s_fc / ".lake" / "packages" / "mathlib").is_dir()
        bwrap_incompat = False
        if bwrap_needed and s_oma_ok and s_fc_git_ok:
            if (
                (s_oma / ".git").is_file()
                or (s_fc / ".git").is_file()
                or is_link_or_junction(s_fc / ".lake" / "packages")
            ):
                bwrap_incompat = True
                bwrap_incompatible_submitters.append(sname)
        if s_oma_ok and s_fc_git_ok and s_mathlib_ok and not bwrap_incompat:
            ready_submitters.append(sname)
        else:
            missing_submitters.append(sname)

    initialized = bool(
        has_config
        and oma_present
        and fc_present
        and (mathlib_present or not is_local_backend)
        and ready_workers
        and ready_submitters
    )
    return {
        "has_config": has_config,
        "is_local_backend": is_local_backend,
        "oma_present": oma_present,
        "fc_present": fc_present,
        "mathlib_present": mathlib_present,
        "bwrap_needed": bwrap_needed,
        "ready_workers": ready_workers,
        "missing_workers": missing_workers,
        "ready_submitters": ready_submitters,
        "missing_submitters": missing_submitters,
        "bwrap_incompatible_submitters": bwrap_incompatible_submitters,
        "initialized": initialized,
    }


def _read_pinned_fc_commit(oma_root: Path) -> str:
    cat = oma_root / "data" / "catalog.json"
    if not cat.is_file():
        return ""
    try:
        raw = json.loads(cat.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            meta = raw.get("meta")
            if isinstance(meta, dict):
                return str(meta.get("upstreamCommit") or "").strip()
    except Exception:
        pass
    return ""


def _git_rev_parse(git_bin: str, repo: Path, ref: str = "HEAD") -> str:
    if not (repo / ".git").exists():
        return ""
    res, err = _doctor_probe_run([git_bin, "-C", str(repo), "rev-parse", ref], timeout=5)
    if err or res is None or res.returncode != 0:
        return ""
    return res.stdout.strip()


def _resolve_bundled_asset_root() -> Path | None:
    """Locate prompts/docs/extras either in repo root (editable/source) or installed share/ dir."""
    pkg_parent = Path(__file__).resolve().parent.parent
    candidates: list[Path] = [pkg_parent]

    prefixes: list[str | None] = [sys.prefix]
    try:
        prefixes.append(sysconfig.get_path("data"))
    except Exception:
        pass
    try:
        prefixes.append(site.getuserbase())
    except Exception:
        pass
    prefixes.append(getattr(sys, "base_prefix", None))

    for pref in prefixes:
        if pref:
            candidates.append(Path(pref) / "share" / "lefttosolve-fleet")

    seen: set[str] = set()
    for cand in candidates:
        key = str(cand)
        if key in seen:
            continue
        seen.add(key)
        if (cand / "prompts" / "SOLVER_PROMPT.md").is_file():
            return cand
    return None


def _materialize_workspace_assets(cfg: FleetConfig) -> None:
    """Ensure prompts/, docs/, and extras/ exist in external workspace directories for non-editable installs."""
    src_root = _resolve_bundled_asset_root()
    if src_root is None or src_root.resolve() == cfg.paths.root.resolve():
        return
    for folder in ("prompts", "docs", "extras"):
        sdir = src_root / folder
        ddir = cfg.paths.root / folder
        if not sdir.is_dir():
            continue
        for src_file in sorted(sdir.rglob("*")):
            if src_file.is_symlink() or not src_file.is_file():
                continue
            rel = src_file.relative_to(sdir)
            dst_file = ddir / rel
            if is_link_or_junction(dst_file):
                continue
            needs_copy = not dst_file.exists()
            if not needs_copy:
                try:
                    needs_copy = dst_file.is_file() and dst_file.stat().st_size == 0
                except OSError:
                    needs_copy = False
            if needs_copy:
                try:
                    data = src_file.read_bytes()
                    if data:
                        atomic_write_bytes(dst_file, data)
                except OSError:
                    pass


def _insert_after_h1(template: str, header: str) -> str:
    if template.startswith("# "):
        first_nl = template.find("\n")
        if first_nl != -1:
            return template[: first_nl + 1] + "\n" + header + template[first_nl + 1 :].lstrip("\n")
        return template + "\n\n" + header
    return header + "\n" + template


def generate_ready_prompts(cfg: FleetConfig, *, out_dir: str | Path | None = None) -> dict[str, Any]:
    """Generate ready-to-paste per-worker solver prompts, overseer.md, and per-harness overseer-<harness>.md."""
    local_prompts = cfg.paths.root / "prompts"
    bundled_root = _resolve_bundled_asset_root()
    bundled_prompts = (bundled_root / "prompts") if bundled_root is not None else None

    def _load_template(name: str) -> str:
        for base in (local_prompts, bundled_prompts):
            if base is not None:
                cand = base / name
                if cand.is_file():
                    return cand.read_text(encoding="utf-8", errors="replace")
        raise FileNotFoundError(
            f"Prompt template '{name}' not found under {local_prompts} or installed package assets."
        )

    solver_tpl = _load_template("SOLVER_PROMPT.md")
    overseer_tpl = _load_template("OVERSEER_PROMPT.md")

    target_dir = Path(out_dir).expanduser().resolve() if out_dir else cfg.paths.ready_prompts_dir
    target_dir.mkdir(parents=True, exist_ok=True)

    workers = list(cfg.worker_names)
    active_harnesses = list(cfg.active_harnesses())
    pools = list(cfg.pools)
    lease_note = (
        f"\n> **Fleet note ({len(workers)} configured workers):** LeftToSolve.com caps active server desk "
        f"leases at {SERVER_LEASE_CAP} per GitHub handle. If `--lease` reports lease-cap contention, "
        "proceed lease-free — your local `lts-fleet claim` lock and live race checks still protect your work "
        "and `/api/submit` awards full realized points.\n"
        if len(workers) > SERVER_LEASE_CAP
        else ""
    )

    solver_files: list[str] = []
    expected_solver_names: set[str] = set()
    for w in workers:
        pool = cfg.worker_pool(w) or {}
        pool_name = str(pool.get("name") or "default")
        harness = str(pool.get("harness") or cfg.worker_harness(w) or "generic-mcp")
        model = str(pool.get("model") or "default")
        tier = str(pool.get("tier") or cfg.worker_tier(w) or "any")
        max_attempt = pool.get("max_attempt_minutes", 20)

        rendered = solver_tpl.replace(
            " (replace `<WORKER_ID>` with your assigned letter, e.g. `a`, `b`, `c`, `d`)",
            "",
        )
        rendered = rendered.replace("<WORKER_ID>", w)
        header = (
            f"<!-- Generated by `lts-fleet prompts` for worker `{w}` (pool `{pool_name}`, harness `{harness}`) -->\n"
            f"> **Ready-to-paste prompt for Solver `{w}`** | Workspace: `{cfg.paths.root}` | "
            f"Mode: `{cfg.aggressiveness}` | Fleet: `{len(workers)}` worker(s)\n"
            f"> **Pool Assignment:** Pool `{pool_name}` | Harness: `{harness}` | Model: `{model}` | "
            f"Tier: `{tier}` | Max attempt: `{max_attempt}m`\n"
            f"> **MCP Workflow:** Prefer attached `lts-fleet` MCP tools (`lts-fleet mcp`: "
            f"`fleet_next_targets`, `fleet_claim`, `fleet_stage`, `fleet_compile`, `fleet_handoff`, "
            f"`fleet_release` (with `rescue=True`), `fleet_inline`) in `{harness}` when available, or run the equivalent "
            f"`lts-fleet` CLI commands directly."
            f"{lease_note}\n"
        )
        rendered = _insert_after_h1(rendered, header)

        fname = f"solver-{w}.md"
        expected_solver_names.add(fname)
        dst = target_dir / fname
        atomic_write_text(dst, rendered)
        solver_files.append(str(dst))

    pools_summary = ", ".join(
        f"`{p.get('name', 'default')}` ({p.get('harness', 'generic-mcp')}/{p.get('model', 'default')}, "
        f"tier=`{p.get('tier', 'any')}`, workers=`{','.join(p.get('worker_names', []))}`)"
        for p in pools
    )
    overseer_header = (
        "<!-- Generated by `lts-fleet prompts` for the required Built-In Active Overseer -->\n"
        f"> **Ready-to-paste prompt for the Built-In Active Overseer (Core Pillar)** | "
        f"Workspace: `{cfg.paths.root}` | Workers (`{len(workers)}`): `{', '.join(workers)}` | "
        f"Submitters: `{', '.join(cfg.submitter_names)}` | Mode: `{cfg.aggressiveness}`\n"
        f"> **Pools & Harnesses ({len(active_harnesses)}):** {pools_summary}\n"
        f"> **Per-Harness Prompts:** {', '.join(f'`overseer-{h}.md`' for h in active_harnesses)} "
        "(use one overseer per configured harness for strict provider-boundary isolation).\n\n"
    )
    overseer_rendered = _insert_after_h1(overseer_tpl, overseer_header)
    overseer_dst = target_dir / "overseer.md"
    atomic_write_text(overseer_dst, overseer_rendered)

    # Generate per-harness overseer-<harness>.md prompts with standing authority & provider-boundary isolation
    overseer_harness_files: list[str] = []
    overseer_by_harness: dict[str, str] = {}
    expected_overseer_names: set[str] = set()
    for harness in active_harnesses:
        h_pools = [p for p in pools if str(p.get("harness") or "generic-mcp").strip().lower() == harness]
        h_workers = [w for p in h_pools for w in p.get("worker_names", [])]
        other_harnesses = [oh for oh in active_harnesses if oh != harness]
        h_pools_desc = ", ".join(
            f"`{p.get('name', 'default')}` (model=`{p.get('model', 'default')}`, "
            f"tier=`{p.get('tier', 'any')}`, workers=`{','.join(p.get('worker_names', []))}`)"
            for p in h_pools
        )
        other_clause = (
            f" (other active harnesses: `{', '.join(other_harnesses)}`)"
            if other_harnesses
            else ""
        )
        h_header = (
            f"<!-- Generated by `lts-fleet prompts` for Harness Overseer `{harness}` -->\n"
            f"> **Harness Overseer (`{harness}` — Core Pillar)** | Workspace: `{cfg.paths.root}` | "
            f"Mode: `{cfg.aggressiveness}` | Submitters: `{', '.join(cfg.submitter_names)}`\n"
            f"> **Owned Pools & Workers (`{len(h_workers)}`):** {h_pools_desc}\n"
            f"> **Harness-Local Standing Authority:** You hold full standing authority across all phases to audit, "
            f"spot-check primary `.lean` artifacts, systematize recurring friction (`claims/systematization_ledger.jsonl`, "
            f"`docs/FLEET_SOP.md`, `claims/skip_targets.jsonl`), and directly nudge or redirect workers in your `{harness}` "
            f"pools (`{', '.join(h_workers)}`) without stopping to ask permission.\n"
            f"> **Strict Provider-Boundary Isolation:** Operate strictly inside the `{harness}` provider boundary"
            f"{other_clause}. Direct nudges, session interventions, and worker lifecycle actions apply ONLY to "
            f"`{harness}` workers (`{', '.join(h_workers)}`). NEVER directly nudge, command, spawn, kill, or modify "
            f"sessions belonging to another harness. Coordinate cross-harness exclusively via shared filesystem state "
            f"(`claims/`, `claims/armada_bus.jsonl`, `claims/rescue/`, `claims/skip_targets.jsonl`, "
            f"`claims/raced_cache.jsonl`, `claims/pool_state.json`).\n"
            f"> **MCP & Blocker Discipline:** Prefer attached `lts-fleet` MCP overseer tools (`lts-fleet mcp`) scoped to "
            f"harness `{harness}` when available, and spot-verify `claims/BLOCKED_EXTERNAL.flag` alongside "
            f"`claims/PAUSED.flag` / `claims/PROJECT_PAUSED.flag` before accepting any external halt.\n\n"
        )
        h_rendered = _insert_after_h1(overseer_tpl, h_header)
        h_fname = f"overseer-{harness}.md"
        expected_overseer_names.add(h_fname)
        h_dst = target_dir / h_fname
        atomic_write_text(h_dst, h_rendered)
        overseer_harness_files.append(str(h_dst))
        overseer_by_harness[harness] = str(h_dst)

    # Prune stale solver-*.md and overseer-*.md files when workers or harnesses change (never touch symlinks or overseer.md)
    pruned_stale: list[str] = []
    for existing in sorted(target_dir.glob("solver-*.md")):
        if existing.name in expected_solver_names or existing.is_symlink() or not existing.is_file():
            continue
        try:
            existing.unlink()
            pruned_stale.append(existing.name)
        except OSError:
            pass
    for existing in sorted(target_dir.glob("overseer-*.md")):
        if existing.name in expected_overseer_names or existing.is_symlink() or not existing.is_file():
            continue
        try:
            existing.unlink()
            pruned_stale.append(existing.name)
        except OSError:
            pass

    return {
        "out_dir": str(target_dir),
        "worker_count": len(workers),
        "workers": workers,
        "harnesses": active_harnesses,
        "solver_files": solver_files,
        "overseer_file": str(overseer_dst),
        "overseer_files": overseer_harness_files,
        "overseer_by_harness": overseer_by_harness,
        "pruned_stale": pruned_stale,
    }


def _run_maybe_streamed(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
) -> int:
    """Run a command in an isolated process group / Win32 Job Object, streaming merged output when `log_cb` is set."""
    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError("Provisioning cancelled.")

    popen_kwargs: dict[str, Any] = {
        "cwd": str(cwd) if cwd else None,
        "env": env,
        "stdin": subprocess.DEVNULL,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if log_cb is not None:
        popen_kwargs["stdout"] = subprocess.PIPE
        popen_kwargs["stderr"] = subprocess.STDOUT

    job: Any = None
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        mk_job = getattr(_resources_mod, "_create_win_kill_on_close_job", None)
        if callable(mk_job):
            job = mk_job()
    else:
        popen_kwargs["start_new_session"] = True

    proc: subprocess.Popen[Any] = subprocess.Popen(cmd, **popen_kwargs)
    if job:
        assign_job = getattr(_resources_mod, "_assign_win_job", None)
        if callable(assign_job):
            assign_job(job, proc.pid)

    if proc_hook is not None:
        try:
            proc_hook(proc)
        except Exception:
            pass

    done_ev = threading.Event()
    cancelled = False
    watcher: threading.Thread | None = None
    if cancel_event is not None:
        def _watch_cancel() -> None:
            nonlocal cancelled
            while not done_ev.is_set():
                if cancel_event.wait(0.1):
                    if not done_ev.is_set():
                        cancelled = True
                        terminate_process_tree(proc.pid)
                        try:
                            proc.kill()
                        except OSError:
                            pass
                    return

        watcher = threading.Thread(target=_watch_cancel, name="lts-prov-cancel", daemon=True)
        watcher.start()

    tail: list[str] = []
    try:
        if log_cb is not None and proc.stdout is not None:
            for raw_line in proc.stdout:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    terminate_process_tree(proc.pid)
                    break
                line = raw_line.rstrip()
                if line:
                    log_cb(line)
                    tail.append(line)
                    if len(tail) > 20:
                        tail.pop(0)
        rc = proc.wait()
    except BaseException:
        if job:
            close_h = getattr(_resources_mod, "_close_win_handle", None)
            if callable(close_h):
                close_h(job)
            job = None
        terminate_process_tree(proc.pid)
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        raise
    finally:
        done_ev.set()
        if watcher is not None:
            watcher.join(timeout=1.0)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        if proc.poll() is None:
            terminate_process_tree(proc.pid)
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
        if proc_hook is not None:
            try:
                proc_hook(None)
            except Exception:
                pass
        if job:
            close_h = getattr(_resources_mod, "_close_win_handle", None)
            if callable(close_h):
                close_h(job)

    if cancelled or (cancel_event is not None and cancel_event.is_set()):
        raise RuntimeError("Provisioning cancelled.")
    if check and rc != 0:
        raise subprocess.CalledProcessError(rc, cmd, output="\n".join(tail))
    return rc


def _sync_fc_to_pinned_commit(
    git_bin: str,
    fc_root: Path,
    want_commit: str,
    *,
    log_cb: Callable[[str], None] | None = None,
) -> bool:
    emit = log_cb or print
    if not want_commit:
        return True
    _clear_stale_git_locks(fc_root)
    have = _git_rev_parse(git_bin, fc_root, "HEAD")
    if have == want_commit and _fc_has_working_files(fc_root):
        return True
    emit(f"[pin] Aligning formal-conjectures to catalog upstreamCommit {want_commit[:12]}...")
    has_local = (
        _run(
            [git_bin, *_git_win_flags(), "-C", str(fc_root), "cat-file", "-e", f"{want_commit}^{{commit}}"],
            check=False,
            capture=True,
            timeout=15,
        ).returncode
        == 0
    )
    if not has_local:
        r_fetch = _run(
            [git_bin, *_git_win_flags(), "-C", str(fc_root), "fetch", "--filter=blob:none", "origin", want_commit],
            check=False,
            capture=True,
            timeout=120,
        )
        if r_fetch.returncode != 0:
            r_fetch2 = _run(
                [git_bin, *_git_win_flags(), "-C", str(fc_root), "fetch", "origin", want_commit],
                check=False,
                capture=True,
                timeout=120,
            )
            if r_fetch2.returncode != 0:
                _run(
                    [git_bin, *_git_win_flags(), "-C", str(fc_root), "fetch", "origin"],
                    check=False,
                    capture=True,
                    timeout=120,
                )
    r_co = _run(
        [git_bin, *_git_win_flags(), "-C", str(fc_root), "checkout", "--force", "--detach", want_commit],
        check=False,
        capture=True,
        timeout=120,
    )
    if r_co.returncode != 0 and _GIT_LOCK_ERR_RE.search((r_co.stderr or "") + (r_co.stdout or "")):
        _clear_stale_git_locks(fc_root, max_age_sec=0.0, force_static=True)
        r_co = _run(
            [git_bin, *_git_win_flags(), "-C", str(fc_root), "checkout", "--force", "--detach", want_commit],
            check=False,
            capture=True,
            timeout=120,
        )
    return r_co.returncode == 0 and _git_rev_parse(git_bin, fc_root, "HEAD") == want_commit


def _fetch_upstream_main_locked(
    git_bin: str,
    repo: Path,
    *,
    cfg: FleetConfig | None = None,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    warnings: list[str] | None = None,
) -> bool:
    """Fetch `upstream/main` into `repo` while holding `claims/send.lock` (when `cfg` is supplied)."""
    lock_tok: str | None = None
    if cfg is not None:
        deadline = time.monotonic() + 30.0
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Provisioning cancelled.")
            lock_tok = _acquire_send_lock(cfg, "provision")
            if lock_tok is not None:
                break
            if time.monotonic() >= deadline:
                warn_msg = (
                    "[warn] Timed out waiting for claims/send.lock (active submitter send); "
                    "skipping concurrent git fetch upstream."
                )
                if log_cb is not None:
                    log_cb(warn_msg)
                else:
                    print(warn_msg, file=sys.stderr)
                if warnings is not None:
                    warnings.append(warn_msg)
                return bool(_git_rev_parse(git_bin, repo, "refs/remotes/upstream/main"))
            time.sleep(0.2)

    try:
        _clear_stale_git_locks(repo)
        r_fetch = _run(
            [
                git_bin,
                *_git_win_flags(),
                "-C",
                str(repo),
                "fetch",
                "--filter=blob:none",
                "--no-tags",
                "upstream",
                "+refs/heads/main:refs/remotes/upstream/main",
            ],
            check=False,
            capture=True,
            timeout=120,
        )
        if r_fetch.returncode != 0:
            # Local test remotes or servers without partial clone filters may reject --filter=blob:none
            err_txt = (r_fetch.stderr or r_fetch.stdout).strip()
            if "filter" in err_txt.lower():
                r_fetch = _run(
                    [
                        git_bin,
                        *_git_win_flags(),
                        "-C",
                        str(repo),
                        "fetch",
                        "--no-tags",
                        "upstream",
                        "+refs/heads/main:refs/remotes/upstream/main",
                    ],
                    check=False,
                    capture=True,
                    timeout=120,
                )
        if r_fetch.returncode != 0:
            warn_msg = f"[warn] Could not fetch upstream/main: {(r_fetch.stderr or r_fetch.stdout).strip()[:200]}"
            if log_cb is not None:
                log_cb(warn_msg)
            else:
                print(warn_msg, file=sys.stderr)
            if warnings is not None:
                warnings.append(warn_msg)
            return False
        return True
    finally:
        if cfg is not None and lock_tok is not None:
            _release_send_lock(cfg, lock_tok)


def _ensure_oma_remotes_and_upstream(
    git_bin: str,
    oma_root: Path,
    github_handle: str,
    gh_bin: str | None,
    *,
    cfg: FleetConfig | None = None,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    warnings: list[str] | None = None,
) -> None:
    """Configure `origin` -> user's writable fork (when handle valid) and `upstream` -> official repo."""
    emit = log_cb or print
    # Ensure `upstream` points to official repo
    r_up = _run([git_bin, "-C", str(oma_root), "remote", "get-url", "upstream"], check=False, capture=True, timeout=15)
    if r_up.returncode != 0:
        _run([git_bin, "-C", str(oma_root), "remote", "add", "upstream", OMA_UPSTREAM_URL], check=False, capture=True, timeout=15)
    elif r_up.stdout.strip() != OMA_UPSTREAM_URL:
        _run([git_bin, "-C", str(oma_root), "remote", "set-url", "upstream", OMA_UPSTREAM_URL], check=False, capture=True, timeout=15)

    # Point `origin` at user's fork if handle is valid and distinct from upstream org
    if is_valid_github_handle(github_handle) and github_handle.lower() != "lefttosolve2":
        fork_url = f"https://github.com/{github_handle}/open-math-agents.git"
        r_orig = _run([git_bin, "-C", str(oma_root), "remote", "get-url", "origin"], check=False, capture=True, timeout=15)
        cur_origin = r_orig.stdout.strip() if r_orig.returncode == 0 else ""
        cur_low = cur_origin.lower()
        hdl_low = github_handle.lower()
        already_user_fork = (
            f"github.com/{hdl_low}/open-math-agents" in cur_low
            or f"github.com:{hdl_low}/open-math-agents" in cur_low
        )
        if not already_user_fork:
            fork_ok = True
            if gh_bin:
                # Create fork lazily if it doesn't exist yet
                chk = _run([gh_bin, "repo", "view", f"{github_handle}/open-math-agents"], check=False, capture=True, timeout=20)
                if chk.returncode != 0:
                    emit(f"[fork] Creating fork {github_handle}/open-math-agents via gh...")
                    r_fork = _run(
                        [gh_bin, "repo", "fork", "lefttosolve2/open-math-agents", "--clone=false", "--remote=false"],
                        check=False,
                        capture=True,
                        timeout=30,
                    )
                    if r_fork.returncode != 0:
                        fork_ok = False
                        warn_msg = (
                            f"[warn] Could not create fork {github_handle}/open-math-agents via gh "
                            f"(rc={r_fork.returncode}): {(r_fork.stderr or r_fork.stdout).strip()[:200]}. "
                            "Keeping existing origin remote."
                        )
                        if log_cb is not None:
                            log_cb(warn_msg)
                        else:
                            print(warn_msg, file=sys.stderr)
                        if warnings is not None:
                            warnings.append(warn_msg)
            if fork_ok:
                if not cur_origin:
                    _run([git_bin, "-C", str(oma_root), "remote", "add", "origin", fork_url], check=False, capture=True, timeout=15)
                else:
                    _run([git_bin, "-C", str(oma_root), "remote", "set-url", "origin", fork_url], check=False, capture=True, timeout=15)

    # Non-shallow blobless fetch of upstream/main serialized via claims/send.lock
    _fetch_upstream_main_locked(
        git_bin,
        oma_root,
        cfg=cfg,
        log_cb=log_cb,
        cancel_event=cancel_event,
        warnings=warnings,
    )


def _resolve_doctor_oma_env(cfg: FleetConfig, bash_bin: str, td: Path | None) -> dict[str, str]:
    """Build `oma.sh` probe env using `shim_dir=td` when provided without mutating uninitialized workspaces."""
    params = inspect.signature(cfg.resolve_oma_env).parameters
    supports_shim_dir = "shim_dir" in params or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
    )
    if td is not None:
        if supports_shim_dir:
            return cfg.resolve_oma_env(cfg.paths.fc_root, bash_bin=bash_bin, shim_dir=td)
        orig_bin = cfg.paths.bin_dir
        cfg.paths.bin_dir = td
        try:
            return cfg.resolve_oma_env(cfg.paths.fc_root, bash_bin=bash_bin)
        finally:
            cfg.paths.bin_dir = orig_bin
    return cfg.resolve_oma_env(cfg.paths.fc_root, bash_bin=bash_bin)


def _probe_backend_health(be: Any, *, timeout_sec: float = 8.0) -> dict[str, Any] | None:
    """Call `be.health_check()` (when present) with bounded timeout & exception safety, normalizing to a dict."""
    hc_fn = getattr(be, "health_check", None)
    if not callable(hc_fn):
        return None

    result_box: dict[str, Any] = {}
    t0 = time.monotonic()

    def _runner() -> None:
        try:
            result_box["value"] = hc_fn()
        except Exception as exc:
            result_box["error"] = exc

    th = threading.Thread(target=_runner, name="lts-doctor-backend-health", daemon=True)
    th.start()
    th.join(timeout=timeout_sec)
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
    be_name = str(getattr(be, "name", "unknown"))

    if th.is_alive():
        return {
            "ok": False,
            "backend_name": be_name,
            "message": f"health_check() timed out after {timeout_sec:.0f}s",
            "latency_ms": elapsed_ms,
            "total_slots": 0,
            "free_slots": 0,
            "nodes": [],
            "timed_out": True,
        }
    if "error" in result_box:
        err = result_box["error"]
        return {
            "ok": False,
            "backend_name": be_name,
            "message": f"health_check() failed ({type(err).__name__}: {err})",
            "latency_ms": elapsed_ms,
            "total_slots": 0,
            "free_slots": 0,
            "nodes": [],
        }

    val = result_box.get("value")
    if isinstance(val, BackendHealth):
        return val.to_dict()
    if hasattr(val, "to_dict") and callable(val.to_dict):
        try:
            d = val.to_dict()
            if isinstance(d, dict):
                return d
        except Exception:
            pass
    if isinstance(val, dict):
        return {
            "ok": bool(val.get("ok", True)),
            "backend_name": str(val.get("backend_name") or be_name),
            "message": str(val.get("message") or ""),
            "latency_ms": round(float(val.get("latency_ms", elapsed_ms)), 1),
            "total_slots": int(val.get("total_slots", 0) or 0),
            "free_slots": int(val.get("free_slots", 0) or 0),
            "nodes": list(val.get("nodes") or []) if isinstance(val.get("nodes"), list) else [],
        }
    if isinstance(val, tuple) and len(val) >= 2:
        return {
            "ok": bool(val[0]),
            "backend_name": be_name,
            "message": str(val[1]),
            "latency_ms": elapsed_ms,
            "total_slots": 0,
            "free_slots": 0,
            "nodes": [],
        }
    if isinstance(val, bool):
        return {
            "ok": val,
            "backend_name": be_name,
            "message": "healthy" if val else "unhealthy",
            "latency_ms": elapsed_ms,
            "total_slots": 0,
            "free_slots": 0,
            "nodes": [],
        }
    return None


def collect_doctor_report(cfg: FleetConfig, *, host: HostSnapshot | None = None) -> dict[str, Any]:
    """Run structured preflight diagnostics reused by both `lts-fleet doctor` and the GUI/wizard."""
    snap = host if host is not None else probe_host()
    budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
    checks: list[dict[str, str]] = []
    errors = 0
    warns = 0

    def add(status: str, check_id: str, category: str, msg: str, hint: str = "") -> None:
        nonlocal errors, warns
        if status == "err":
            errors += 1
        elif status == "warn":
            warns += 1
        checks.append(
            {
                "id": check_id,
                "category": category,
                "status": status,
                "message": msg,
                "hint": hint,
            }
        )

    if cfg.load_error:
        add("err", "config_parse", "config", cfg.load_error, "Fix fleet.config.json or run Setup Wizard.")

    # 0a. Schema version & pool validity checks
    sv = cfg.data.get("schema_version")
    if sv == CONFIG_SCHEMA_VERSION:
        add("ok", "schema_version", "config", f"Config schema_version: {sv}")
    else:
        add(
            "err",
            "schema_version",
            "config",
            f"Config schema_version is {sv!r}, expected {CONFIG_SCHEMA_VERSION}",
            "Run `lts-fleet init` to migrate fleet.config.json to schema_version 2.",
        )

    legacy_keys = [k for k in ("worker_count", "worker_names", "submitter_count") if k in cfg.data]
    if legacy_keys:
        add(
            "err",
            "legacy_config_keys",
            "config",
            f"Legacy v1 config key(s) present: {', '.join(legacy_keys)}",
            "Remove legacy top-level keys and configure `pools` and `submission.submitters`.",
        )

    try:
        validated_pools = normalize_pools(cfg.data.get("pools"))
        harnesses = cfg.active_harnesses()
        pool_summary = ", ".join(
            f"{p['name']}({p['harness']}:{p['workers']})" for p in validated_pools
        )
        add(
            "ok",
            "pools",
            "config",
            f"Worker pools ({len(validated_pools)} pool(s), {cfg.worker_count} worker(s), "
            f"harnesses={', '.join(harnesses)}): {pool_summary}",
        )
    except (ValueError, TypeError) as exc:
        add(
            "err",
            "pools",
            "config",
            f"Invalid pools configuration: {exc}",
            "Fix `pools` in fleet.config.json or re-run `lts-fleet init`.",
        )

    # 0b. Backend plugin validation & live health check
    is_local_backend = True
    backend_health: dict[str, Any] | None = None
    try:
        be = load_backend(cfg)
        is_local_backend = be.name == "local"
        backend_health = _probe_backend_health(be, timeout_sec=8.0)
        if backend_health is None:
            add("ok", "backend", "backend", f"Compute backend: {be.name}")
        else:
            hc_ok = bool(backend_health.get("ok"))
            hc_msg = str(backend_health.get("message") or ("ok" if hc_ok else "unhealthy"))
            hc_lat = float(backend_health.get("latency_ms", 0.0) or 0.0)
            hc_total = int(backend_health.get("total_slots", 0) or 0)
            hc_free = int(backend_health.get("free_slots", 0) or 0)
            nodes = backend_health.get("nodes") or []
            details: list[str] = []
            if hc_total > 0 or nodes:
                details.append(f"{hc_free}/{hc_total} slots free")
            if nodes:
                ok_nodes = sum(1 for n in nodes if isinstance(n, dict) and n.get("ok"))
                details.append(f"{ok_nodes}/{len(nodes)} node(s) ok")
            details.append(f"{hc_lat:.1f}ms")
            detail_str = f" | {', '.join(details)}" if details else ""
            add(
                "ok" if hc_ok else "err",
                "backend",
                "backend",
                f"Compute backend: {be.name} ({'ok' if hc_ok else 'err'}: {hc_msg}{detail_str})",
                "" if hc_ok else "Verify backend node connectivity/toolchain and check `backend` in fleet.config.json.",
            )
            # Emit per-node checks for multi-node or non-local backends
            if len(nodes) > 1 or (len(nodes) == 1 and not is_local_backend):
                for n in nodes:
                    if not isinstance(n, dict):
                        continue
                    nid = str(n.get("id") or "node")
                    n_ok = bool(n.get("ok"))
                    n_tr = str(n.get("transport") or be.name)
                    n_free = int(n.get("free_slots", 0) or 0)
                    n_max = int(n.get("max_slots", 0) or 0)
                    n_lat = float(n.get("latency_ms", 0.0) or 0.0)
                    n_msg = str(n.get("message") or ("ok" if n_ok else "unreachable"))
                    n_status = "ok" if n_ok else ("warn" if hc_ok else "err")
                    add(
                        n_status,
                        f"backend_node_{nid}",
                        "backend",
                        f"Backend node '{nid}' ({n_tr}): {n_msg} ({n_free}/{n_max} slots free, {n_lat:.1f}ms)",
                    )
    except Exception as exc:
        add("err", "backend", "backend", f"Configured backend.provider failed to load: {exc}")

    # 0c. External blocker flag check (read-only)
    blocked_external_msg = ""
    if cfg.paths.blocked_external_flag.is_file():
        try:
            blocked_external_msg = (
                cfg.paths.blocked_external_flag.read_text(encoding="utf-8", errors="replace").strip()
                or "BLOCKED_EXTERNAL.flag active"
            )
        except OSError:
            blocked_external_msg = "BLOCKED_EXTERNAL.flag active (unreadable)"
        add(
            "warn",
            "blocked_external",
            "runtime",
            f"External blocker active ({cfg.paths.blocked_external_flag.name}): {blocked_external_msg[:240]}",
            "Resolve the external blocker and remove claims/BLOCKED_EXTERNAL.flag (or run `lts-fleet resume`).",
        )

    # 1. Python
    if sys.version_info >= (3, 10):
        add("ok", "python", "toolchain", f"Python {sys.version.split()[0]} ({sys.executable})")
        if sys.platform == "win32" and "windowsapps" in sys.executable.lower():
            add(
                "warn",
                "python_msix",
                "toolchain",
                "Python executable is inside WindowsApps (MSIX alias) — cancelled subprocesses can orphan. "
                "Prefer a non-MSIX Python (e.g., `uv python install 3.12`) and run `extras/windows/local_orphan_guard.ps1`.",
                "Use the packaged portable bundle or install standard Python 3.12 / uv Python.",
            )
    else:
        add("err", "python", "toolchain", f"Python >= 3.10 required (found {sys.version.split()[0]})")

    # 2. Core binaries
    git_bin = cfg.tool_bin("git_bin", ("git",))
    git_ok = False
    if git_bin:
        r_un, err_un = _doctor_probe_run([git_bin, "config", "user.name"], timeout=5)
        r_em, err_em = _doctor_probe_run([git_bin, "config", "user.email"], timeout=5) if not err_un else (None, err_un)
        if err_un or err_em:
            add(
                "err",
                "git",
                "toolchain",
                f"git probe failed ({git_bin}): {err_un or err_em}",
                "Verify tools.git_bin points to a working git executable.",
            )
        else:
            git_ok = True
            add("ok", "git", "toolchain", f"git: {git_bin}")
            u_name = r_un.stdout.strip() if r_un is not None else ""
            u_email = r_em.stdout.strip() if r_em is not None else ""
            if u_name and u_email:
                add("ok", "git_identity", "toolchain", f"git identity configured: {u_name} <{u_email}>")
            else:
                add(
                    "warn",
                    "git_identity",
                    "toolchain",
                    "git user.name or user.email is unset (needed by upstream oma.sh PR fallback commits)",
                    'Run `git config --global user.name "Your Name"` and `git config --global user.email "you@example.com"`.',
                )
    else:
        add("err", "git", "toolchain", "git not found in PATH", "Install Git (on Windows: Git for Windows).")

    gh_bin = cfg.tool_bin("gh_bin", ("gh", "gh.exe"))
    if gh_bin:
        res, gh_err = _doctor_probe_run([gh_bin, "auth", "status"], timeout=10)
        if gh_err:
            add(
                "err",
                "gh",
                "toolchain",
                f"gh auth status failed ({gh_bin}): {gh_err}",
                "Verify network/keyring access and `gh auth status` in your terminal, then refresh.",
            )
        elif res is not None and res.returncode == 0:
            add("ok", "gh", "toolchain", f"gh authenticated: {gh_bin}")
        else:
            add(
                "err",
                "gh",
                "toolchain",
                f"gh found ({gh_bin}) but not logged in — run `gh auth login` (required by tools/oma.sh in both site and pr modes)",
                "Run `gh auth login` in your terminal and refresh.",
            )
    else:
        add(
            "err",
            "gh",
            "toolchain",
            "gh CLI not found — install GitHub CLI and run `gh auth login` (required by tools/oma.sh in both site and pr modes)",
            "Install GitHub CLI (https://cli.github.com) and run `gh auth login`.",
        )

    curl_bin = cfg.tool_bin("curl_bin", ("curl.exe", "curl"))
    if curl_bin:
        add("ok", "curl", "toolchain", f"curl: {curl_bin}")
    else:
        add("warn", "curl", "toolchain", "curl not found; falling back to Python urllib (may hit Cloudflare challenges on lefttosolve.com)")

    bash_bin = cfg.resolve_bash()
    if bash_bin:
        add("ok", "bash", "toolchain", f"bash: {bash_bin}")
        # Verify python3 >= 3.10 and GNU timeout separately inside bash using a temp shim_dir on cold start
        with contextlib.ExitStack() as stack:
            use_temp_shims = not cfg.paths.claims_dir.is_dir()
            td_path: Path | None = None
            if use_temp_shims:
                td_path = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="lts_doc_shims_")))
            try:
                oma_env = _resolve_doctor_oma_env(cfg, bash_bin, td_path)
            except OSError:
                # Fallback to ephemeral shim_dir if launch directory is read-only
                td_path = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="lts_doc_shims_")))
                oma_env = _resolve_doctor_oma_env(cfg, bash_bin, td_path)

            py_res, py_err = _doctor_probe_run(
                [bash_bin, "-c", "python3 -c 'import sys; assert sys.version_info >= (3, 10)'"],
                env=oma_env,
                timeout=15,
            )
            if py_err:
                add(
                    "err",
                    "bash_runtime",
                    "toolchain",
                    f"bash runtime probe failed ({bash_bin}): {py_err}",
                    "Ensure tools.bash_bin points to a working bash executable.",
                )
            else:
                py_ok = py_res is not None and py_res.returncode == 0
                to_res, to_err = _doctor_probe_run(
                    [bash_bin, "-c", "command -v timeout >/dev/null"],
                    env=oma_env,
                    timeout=15,
                )
                if to_err:
                    add(
                        "err",
                        "bash_runtime",
                        "toolchain",
                        f"bash runtime timeout probe failed ({bash_bin}): {to_err}",
                        "Ensure tools.bash_bin points to a working bash executable.",
                    )
                else:
                    to_ok = to_res is not None and to_res.returncode == 0
                    if py_ok and to_ok:
                        add("ok", "bash_runtime", "toolchain", "bash runtime has python3 >= 3.10 and timeout (required by oma.sh/check.sh)")
                    else:
                        if not py_ok:
                            py_hint = (
                                "Ensure Python >= 3.10 is available as `python3` in bash PATH "
                                "(or use the portable release bundle / standard Python 3.10+)."
                            )
                            add(
                                "err",
                                "bash_runtime_python3",
                                "toolchain",
                                f"bash runtime missing working python3 >= 3.10 ({py_hint})",
                                py_hint,
                            )
                        if not to_ok:
                            to_hint = (
                                "Install Homebrew coreutils (`brew install coreutils` for gtimeout)"
                                if sys.platform == "darwin"
                                else "Install GNU coreutils so `timeout` is available in bash PATH"
                            )
                            add(
                                "err",
                                "bash_runtime_timeout",
                                "toolchain",
                                f"bash runtime missing `timeout` command ({to_hint})",
                                to_hint,
                            )
    else:
        add(
            "err",
            "bash",
            "toolchain",
            "bash not found (required by upstream tools/oma.sh). On Windows, install Git for Windows.",
            "Install Git for Windows or ensure bash is on PATH.",
        )

    env = cfg.resolve_elan_env()
    lake_bin = cfg.resolve_lake(env)
    if lake_bin:
        add("ok", "lake", "toolchain", f"lake/elan: {lake_bin}")
    elif is_local_backend:
        add(
            "err",
            "lake",
            "toolchain",
            "lake not found — install Lean 4 via elan (https://elan.lean-lang.org)",
            "Install Lean 4 via https://elan.lean-lang.org, restart terminal, and refresh.",
        )
    else:
        add("warn", "lake", "toolchain", "local lake not found (okay if remote compile backend handles all compilation)")

    # 3. Config & workspace readiness (single source of truth)
    readiness = inspect_workspace_readiness(cfg)
    has_config = readiness["has_config"]
    if has_config:
        add("ok", "config_file", "config", f"Config loaded: {cfg.config_path}")
    else:
        add("warn", "config_file", "config", f"Config not created yet ({cfg.config_path}) — run `lts-fleet init`")

    if is_valid_github_handle(cfg.github_handle):
        add("ok", "github_handle", "config", f"GitHub handle: @{cfg.github_handle}")
    else:
        add("warn", "github_handle", "config", "github_handle is unset or invalid in fleet.config.json")

    reserved_workers = [w for w in cfg.worker_names if is_reserved_worker_id(w)]
    if reserved_workers:
        add(
            "err",
            "reserved_worker_ids",
            "config",
            f"Reserved internal engine ID(s) in worker_names: {', '.join(reserved_workers)} "
            "(collides with submitter/engine directories or heartbeats)",
            "Rename these workers in Settings or fleet.config.json (avoid fleet, overseer, refresher, daemon_ctl, submitter*).",
        )

    sub_cfg = _sub_cfg(cfg)
    sub_mode = str(sub_cfg.get("mode", "site")).strip().lower()
    oma_sandbox = str(sub_cfg.get("oma_sandbox") or "auto").strip().lower()
    if oma_sandbox == "on":
        if not sys.platform.startswith("linux"):
            add(
                "err",
                "oma_sandbox",
                "submission",
                f"submission.oma_sandbox='on' requires Linux/WSL2 with bubblewrap (bwrap), unavailable on {sys.platform}",
                "Set submission.oma_sandbox to 'auto' or 'off' in Settings or fleet.config.json.",
            )
        elif not shutil.which("bwrap"):
            add(
                "err",
                "oma_sandbox",
                "submission",
                "submission.oma_sandbox='on' is enabled, but `bwrap` (bubblewrap) was not found in PATH",
                "Install bubblewrap (e.g. `sudo apt install bubblewrap`) or set submission.oma_sandbox to 'auto'/'off'.",
            )
        else:
            add("ok", "oma_sandbox", "submission", "Linux bwrap sandbox available for submission.oma_sandbox='on'")

    want_fc = ""
    oma_present = readiness["oma_present"]
    if oma_present:
        add("ok", "oma_repo", "repos", f"open-math-agents clone present: {cfg.paths.oma_root}")
        want_fc = _read_pinned_fc_commit(cfg.paths.oma_root)
        if git_ok and git_bin:
            up_sha = _git_rev_parse(git_bin, cfg.paths.oma_root, "refs/remotes/upstream/main")
            if up_sha:
                add("ok", "oma_upstream", "repos", f"upstream/main ref present ({up_sha[:12]})")
            else:
                add("err", "oma_upstream", "repos", "open-math-agents missing refs/remotes/upstream/main — re-run `lts-fleet init`")

            r_orig, err_orig = _doctor_probe_run([git_bin, "-C", str(cfg.paths.oma_root), "remote", "get-url", "origin"], timeout=5)
            orig_url = r_orig.stdout.strip() if (not err_orig and r_orig is not None and r_orig.returncode == 0) else ""
            if "lefttosolve2/open-math-agents" in orig_url.lower():
                msg = (
                    f"open-math-agents origin points to read-only upstream ({orig_url}). "
                    "Point origin to your writable fork https://github.com/<handle>/open-math-agents.git"
                )
                if sub_mode == "pr":
                    add("err", "oma_origin", "repos", msg)
                else:
                    add("warn", "oma_origin", "repos", msg + " (required for PR fallback and --allow-shorter)")
            elif orig_url:
                add("ok", "oma_origin", "repos", f"open-math-agents origin fork: {orig_url}")

            r_sh, err_sh = _doctor_probe_run(
                [git_bin, "-C", str(cfg.paths.oma_root), "rev-parse", "--is-shallow-repository"],
                timeout=5,
            )
            shallow = r_sh.stdout.strip() if (not err_sh and r_sh is not None) else ""
            if shallow == "true":
                add("warn", "oma_shallow", "repos", "open-math-agents is a shallow clone (`--depth 1`); unshallow with `git fetch --unshallow` for merge-base support")

            # Check for stale git ref locks
            git_dir = cfg.paths.oma_root / ".git"
            if git_dir.is_dir():
                stale_locks = list(git_dir.glob("refs/remotes/upstream/*.lock")) + list(git_dir.glob("refs/oma/**/*.lock"))
                if stale_locks:
                    add("warn", "git_ref_locks", "repos", f"Stale git ref lockfile(s) detected: {[p.name for p in stale_locks[:5]]}")
    else:
        add("warn", "oma_repo", "repos", f"open-math-agents not cloned/complete at {cfg.paths.oma_root} (run `lts-fleet init`)")

    fc_present = readiness["fc_present"]
    if fc_present:
        add("ok", "fc_repo", "repos", f"formal-conjectures clone present: {cfg.paths.fc_root}")
        if git_ok and git_bin and want_fc:
            have_fc = _git_rev_parse(git_bin, cfg.paths.fc_root, "HEAD")
            if have_fc == want_fc:
                add("ok", "fc_pin", "repos", f"formal-conjectures pinned to catalog upstreamCommit ({want_fc[:12]})")
            else:
                add(
                    "err",
                    "fc_pin",
                    "repos",
                    f"formal-conjectures HEAD is {have_fc[:12] or 'unknown'}, expected catalog upstreamCommit {want_fc[:12]} — re-run `lts-fleet init`",
                )
        if readiness["mathlib_present"]:
            add("ok", "mathlib_cache", "repos", "Shared Mathlib .lake/packages cache present")
        elif is_local_backend:
            add("err", "mathlib_cache", "repos", "Shared Mathlib cache missing at formal-conjectures/.lake/packages/mathlib — run `lake exe cache get` or `lts-fleet init`")
    else:
        add("warn", "fc_repo", "repos", f"formal-conjectures not cloned yet at {cfg.paths.fc_root} (run `lts-fleet init`)")

    # Worker worktree checks
    good_workers = list(readiness["ready_workers"])
    bad_workers = list(readiness["missing_workers"])
    for w in good_workers:
        w_fc = cfg.paths.worker_fc(w)
        if git_ok and git_bin and want_fc and (w_fc / ".git").exists():
            wh = _git_rev_parse(git_bin, w_fc, "HEAD")
            if wh and wh != want_fc:
                add("err", f"worker_{w}_fc_pin", "worktrees", f"worker-{w} formal-conjectures at {wh[:12]}, expected {want_fc[:12]}")
    if good_workers and not bad_workers:
        add("ok", "workers", "worktrees", f"All {len(good_workers)}/{len(cfg.worker_names)} worker worktrees ready: {', '.join(good_workers)}")
    elif good_workers:
        add("warn", "workers", "worktrees", f"Partial worker provisioning ({len(good_workers)}/{len(cfg.worker_names)} ready; missing/incomplete: {', '.join(bad_workers)})")
    else:
        add("warn", "workers", "worktrees", "No worker worktrees provisioned yet (run `lts-fleet init`)")

    # Submitter checkout checks (all 1..submitter_count)
    bwrap_needed = readiness["bwrap_needed"]
    missing_submitters = list(readiness["missing_submitters"])
    bwrap_incompat_set = set(readiness["bwrap_incompatible_submitters"])
    for sname in cfg.submitter_names:
        s_oma = cfg.paths.submitter_oma(sname)
        s_fc = cfg.paths.submitter_fc(sname)
        base_present = (s_oma / ".git").exists() and (s_oma / "tools" / "oma.sh").is_file() and (s_fc / ".git").exists()
        if base_present:
            if sname not in missing_submitters:
                add("ok", f"submitter_{sname}", "worktrees", f"Submitter '{sname}' checkout ready: {s_oma}")
            else:
                add("warn", f"submitter_{sname}", "worktrees", f"Submitter '{sname}' checkout incomplete: {s_oma} (re-run `lts-fleet init`)")
            if git_ok and git_bin and want_fc:
                sh = _git_rev_parse(git_bin, s_fc, "HEAD")
                if sh and sh != want_fc:
                    add("err", f"submitter_{sname}_fc_pin", "worktrees", f"submitter '{sname}' formal-conjectures at {sh[:12]}, expected {want_fc[:12]}")
            if is_local_backend and not (s_fc / ".lake" / "packages" / "mathlib").is_dir():
                add("err", f"submitter_{sname}_mathlib", "worktrees", f"submitter '{sname}' missing .lake/packages/mathlib — re-run `lts-fleet init`")
            if bwrap_needed:
                if sname in bwrap_incompat_set:
                    add(
                        "err",
                        f"submitter_{sname}_bwrap",
                        "worktrees",
                        f"Linux bwrap is enabled, but submitter '{sname}' uses worktree/symlink indirection "
                        "that bwrap --tmpfs $HOME hides. Re-run `lts-fleet init` to convert to a self-contained hardlinked checkout.",
                    )
                else:
                    add("ok", f"submitter_{sname}_bwrap", "worktrees", f"Submitter '{sname}' is self-contained for Linux bwrap sandbox")
                    if git_ok and git_bin and (s_oma / ".git").is_dir():
                        s_up = _git_rev_parse(git_bin, s_oma, "refs/remotes/upstream/main")
                        if not s_up:
                            add(
                                "err",
                                f"submitter_{sname}_upstream",
                                "worktrees",
                                f"Self-contained submitter '{sname}' missing refs/remotes/upstream/main — re-run `lts-fleet init`",
                            )
                        r_so, err_so = _doctor_probe_run(
                            [git_bin, "-C", str(s_oma), "remote", "get-url", "origin"],
                            timeout=5,
                        )
                        s_orig = r_so.stdout.strip() if (not err_so and r_so is not None and r_so.returncode == 0) else ""
                        if "lefttosolve2/open-math-agents" in s_orig.lower():
                            add(
                                "err" if sub_mode == "pr" else "warn",
                                f"submitter_{sname}_origin",
                                "worktrees",
                                f"Self-contained submitter '{sname}' origin points to read-only upstream ({s_orig}) — re-run `lts-fleet init`",
                            )
        else:
            add("warn", f"submitter_{sname}", "worktrees", f"Submitter '{sname}' checkout not provisioned yet (run `lts-fleet init`)")

    if len(cfg.worker_names) > SERVER_LEASE_CAP:
        add(
            "ok",
            "lease_cap_info",
            "config",
            f"Configured {len(cfg.worker_names)} workers (>{SERVER_LEASE_CAP}): extra workers beyond "
            f"LeftToSolve's {SERVER_LEASE_CAP}-lease cap operate cleanly lease-free via local claims and live race checks",
        )

    # SSH key & ssh-keygen checks for site/shadow modes
    if sub_mode in ("site", "shadow"):
        ssh_key = cfg.resolve_ssh_key_path()
        ssh_valid = False
        ssh_empty = False
        if ssh_key is not None and not is_link_or_junction(ssh_key) and ssh_key.is_file():
            try:
                if ssh_key.stat().st_size > 0:
                    ssh_valid = True
                else:
                    ssh_empty = True
            except OSError:
                ssh_empty = True
        if ssh_valid:
            add("ok", "ssh_key", "submission", f"OMA_SUBMIT={sub_mode} SSH key present: {ssh_key}")
        elif ssh_empty:
            add(
                "err" if has_config else "warn",
                "ssh_key",
                "submission",
                f"OMA_SUBMIT={sub_mode} SSH key at {ssh_key} is empty (0 bytes) or unreadable",
                "Delete the empty key and regenerate via Setup Wizard or `lts-fleet init --generate-ssh-key`, then add it at https://github.com/settings/ssh/new.",
            )
        else:
            add(
                "err" if has_config else "warn",
                "ssh_key",
                "submission",
                f"submission.mode='{sub_mode}' enabled, but submission.ssh_key_path is unset or missing",
                "Generate an SSH Authentication Key in the Setup Wizard and add it at https://github.com/settings/ssh/new.",
            )
        skg = cfg.resolve_ssh_keygen()
        if skg:
            add("ok", "ssh_keygen", "toolchain", f"ssh-keygen: {skg}")
        else:
            add(
                "err",
                "ssh_keygen",
                "toolchain",
                f"ssh-keygen not found (required by oma.sh for OMA_SUBMIT={sub_mode} signing)",
                "Install OpenSSH or Git for Windows so ssh-keygen is available.",
            )

    toolchain_errors = sum(1 for c in checks if c["category"] == "toolchain" and c["status"] == "err")
    return {
        "ts": utc_now_iso(),
        "schema_version": cfg.data.get("schema_version"),
        "pools": cfg.pools,
        "active_harnesses": cfg.active_harnesses(),
        "backend_health": backend_health,
        "blocked_external": blocked_external_msg or None,
        "host": {
            "platform": snap.platform,
            "logical_cpus": snap.logical_cpus,
            "total_ram_gb": snap.total_ram_gb,
            "avail_ram_gb": snap.avail_ram_gb,
            "used_ram_gb": snap.used_ram_gb,
            "ram_used_pct": snap.ram_used_pct,
            "load_1m": snap.load_1m,
        },
        "budget": budget.to_dict(),
        "submitter_count": cfg.submitter_count,
        "has_config": has_config,
        "initialized": readiness["initialized"],
        "prerequisites_ok": toolchain_errors == 0,
        "missing_workers": bad_workers,
        "missing_submitters": missing_submitters,
        "bwrap_incompatible_submitters": list(readiness["bwrap_incompatible_submitters"]),
        "errors": errors,
        "warnings": warns,
        "ok": errors == 0,
        "checks": checks,
    }


def run_doctor(cfg: FleetConfig) -> int:
    """Preflight diagnostic verifying OS resources, toolchain, backend plugin, clones, worktrees, and submission config."""
    rep = collect_doctor_report(cfg)
    h = rep["host"]
    b = rep["budget"]
    print("=== LeftToSolve Fleet Doctor ===")
    print(
        f"Host: {h['platform']} | {h['logical_cpus']} logical CPUs | "
        f"RAM {h['avail_ram_gb']:.1f} / {h['total_ram_gb']:.1f} GiB free ({h['ram_used_pct']}% used)"
    )
    print(
        f"Aggressiveness: '{b['aggressiveness']}' -> max_concurrent_compiles={b['max_concurrent_compiles']}, "
        f"lean -j {b['lean_threads']} -M {b['lean_memory_mb']}, ram_reserve={b['ram_reserve_gb']} GiB, "
        f"recommended_workers={b['recommended_workers']}, submitters={rep['submitter_count']}"
    )
    tag_map = {"ok": "OK", "warn": "WARN", "err": "ERR"}
    for chk in rep["checks"]:
        tag = tag_map.get(chk["status"], "INFO")
        bracket = f"[{tag}]"
        msg = chk["message"]
        print(f"  {bracket:<6s} {msg}")
        hint = (chk.get("hint") or "").strip()
        if hint and hint not in msg:
            print(f"    hint: {hint}")
    print(f"\nDoctor summary: {rep['errors']} error(s), {rep['warnings']} warning(s).")
    return 1 if rep["errors"] > 0 else 0


def _configure_sparse_oma(git_bin: str, repo: Path, *, include_content_dirs: bool) -> None:
    dirs = ["tools", "data"]
    if include_content_dirs:
        dirs.extend(["statements", "reductions"])
    _run([git_bin, *_git_win_flags(), "-C", str(repo), "sparse-checkout", "set", "--cone", *dirs], check=False, capture=True)


def _sync_self_contained_oma_remotes(
    git_bin: str,
    oma_root: Path,
    w_oma: Path,
    *,
    cfg: FleetConfig | None = None,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    warnings: list[str] | None = None,
) -> None:
    """Sync `origin`/`upstream` remotes and `refs/remotes/upstream/main` on a self-contained submitter clone."""
    r_orig = _run([git_bin, "-C", str(oma_root), "remote", "get-url", "origin"], check=False, capture=True, timeout=15)
    orig_u = r_orig.stdout.strip() if r_orig.returncode == 0 else ""
    if orig_u:
        r_cur = _run([git_bin, "-C", str(w_oma), "remote", "get-url", "origin"], check=False, capture=True, timeout=15)
        if r_cur.returncode != 0:
            _run([git_bin, "-C", str(w_oma), "remote", "add", "origin", orig_u], check=False, capture=True, timeout=15)
        elif r_cur.stdout.strip() != orig_u:
            _run([git_bin, "-C", str(w_oma), "remote", "set-url", "origin", orig_u], check=False, capture=True, timeout=15)

    r_up = _run([git_bin, "-C", str(w_oma), "remote", "get-url", "upstream"], check=False, capture=True, timeout=15)
    if r_up.returncode != 0:
        _run([git_bin, "-C", str(w_oma), "remote", "add", "upstream", OMA_UPSTREAM_URL], check=False, capture=True, timeout=15)
    elif r_up.stdout.strip() != OMA_UPSTREAM_URL:
        _run([git_bin, "-C", str(w_oma), "remote", "set-url", "upstream", OMA_UPSTREAM_URL], check=False, capture=True, timeout=15)

    # First try local fast fetch from oma_root's refs/remotes/upstream/main (works offline too), then upstream remote
    local_ok = False
    if _git_rev_parse(git_bin, oma_root, "refs/remotes/upstream/main"):
        r_loc = _run(
            [
                git_bin,
                *_git_win_flags(),
                "-C",
                str(w_oma),
                "fetch",
                "--no-tags",
                str(oma_root),
                "+refs/remotes/upstream/main:refs/remotes/upstream/main",
            ],
            check=False,
            capture=True,
            timeout=60,
        )
        local_ok = r_loc.returncode == 0 and bool(_git_rev_parse(git_bin, w_oma, "refs/remotes/upstream/main"))
    if not local_ok:
        _fetch_upstream_main_locked(
            git_bin,
            w_oma,
            cfg=cfg,
            log_cb=log_cb,
            cancel_event=cancel_event,
            warnings=warnings,
        )


def _copy_and_verify_submitter_state(src_oma: Path, dst_oma: Path) -> None:
    """Copy preserved submitter state dirs (`.oma/`, `proofs/`, `reductions/`, `statements/`) and verify every file."""
    copied_files: list[tuple[Path, Path]] = []
    for rel_dir in (".oma", "proofs", "reductions", "statements"):
        sdir = src_oma / rel_dir
        if not sdir.is_dir() or is_link_or_junction(sdir):
            continue
        ddir = dst_oma / rel_dir
        ddir.mkdir(parents=True, exist_ok=True)
        for src_p in sorted(sdir.rglob("*")):
            if is_link_or_junction(src_p):
                continue
            rel = src_p.relative_to(sdir)
            dst_p = ddir / rel
            if src_p.is_dir():
                dst_p.mkdir(parents=True, exist_ok=True)
            elif src_p.is_file():
                dst_p.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_p, dst_p)
                copied_files.append((src_p, dst_p))

    for src_p, dst_p in copied_files:
        if not dst_p.is_file():
            raise RuntimeError(f"Submitter migration verification failed: missing copied file {dst_p}")
        if dst_p.stat().st_size != src_p.stat().st_size:
            raise RuntimeError(
                f"Submitter migration verification failed: size mismatch on {dst_p} "
                f"({dst_p.stat().st_size} != {src_p.stat().st_size})"
            )


def _sync_w_fc_commit(
    git_bin: str,
    w_fc: Path,
    fc_root: Path,
    want_fc_commit: str,
    *,
    self_contained: bool,
) -> bool:
    """Align a worker/submitter `formal-conjectures` checkout to `want_fc_commit` and verify HEAD."""
    if not want_fc_commit:
        return True
    _clear_stale_git_locks(w_fc)
    has_local = (
        _run(
            [git_bin, *_git_win_flags(), "-C", str(w_fc), "cat-file", "-e", f"{want_fc_commit}^{{commit}}"],
            check=False,
            capture=True,
            timeout=15,
        ).returncode
        == 0
    )
    if not has_local and self_contained:
        r_loc = _run(
            [git_bin, *_git_win_flags(), "-C", str(w_fc), "fetch", "--no-tags", str(fc_root), want_fc_commit],
            check=False,
            capture=True,
            timeout=120,
        )
        if r_loc.returncode != 0:
            _run(
                [git_bin, *_git_win_flags(), "-C", str(w_fc), "fetch", "--no-tags", str(fc_root), "HEAD"],
                check=False,
                capture=True,
                timeout=120,
            )
        has_local = (
            _run(
                [git_bin, *_git_win_flags(), "-C", str(w_fc), "cat-file", "-e", f"{want_fc_commit}^{{commit}}"],
                check=False,
                capture=True,
                timeout=15,
            ).returncode
            == 0
        )
        if not has_local:
            r_up = _run(
                [git_bin, *_git_win_flags(), "-C", str(w_fc), "fetch", "--filter=blob:none", "--no-tags", FC_UPSTREAM_URL, want_fc_commit],
                check=False,
                capture=True,
                timeout=120,
            )
            if r_up.returncode != 0:
                _run(
                    [git_bin, *_git_win_flags(), "-C", str(w_fc), "fetch", "--no-tags", "origin", want_fc_commit],
                    check=False,
                    capture=True,
                    timeout=120,
                )

    r_co = _run(
        [git_bin, *_git_win_flags(), "-C", str(w_fc), "checkout", "--force", "--detach", want_fc_commit],
        check=False,
        capture=True,
        timeout=120,
    )
    if r_co.returncode != 0 and _GIT_LOCK_ERR_RE.search((r_co.stderr or "") + (r_co.stdout or "")):
        _clear_stale_git_locks(w_fc, max_age_sec=0.0, force_static=True)
        r_co = _run(
            [git_bin, *_git_win_flags(), "-C", str(w_fc), "checkout", "--force", "--detach", want_fc_commit],
            check=False,
            capture=True,
            timeout=120,
        )
    if r_co.returncode != 0:
        return False
    expected_sha = want_fc_commit if want_fc_commit != "HEAD" else (_git_rev_parse(git_bin, fc_root, "HEAD") or "")
    if not expected_sha:
        return True
    return _git_rev_parse(git_bin, w_fc, "HEAD") == expected_sha


def _sweep_stale_staging_dirs(parent: Path, prefix: str) -> bool:
    """Remove dead-PID sibling `_staging_<dir_name>.<pid>` directories left by interrupted provisioning."""
    if not parent.is_dir():
        return False
    removed = False
    try:
        entries = list(parent.iterdir())
    except OSError:
        return False
    for cand in entries:
        name = cand.name
        if not name.startswith(prefix):
            continue
        rest = name[len(prefix) :]
        pid_part = rest.split(".", 1)[0]
        if not pid_part.isdigit():
            continue
        pid = int(pid_part)
        if pid == os.getpid() or pid_is_alive(pid):
            continue
        try:
            _rmtree_safe(cand)
            removed = True
        except OSError:
            pass
    return removed


def _dir_is_empty_non_link(path: Path) -> bool:
    """Return True if `path` does not exist or is an empty regular directory (not a symlink/junction)."""
    if not os.path.lexists(str(path)):
        return True
    if is_link_or_junction(path) or not path.is_dir():
        return False
    try:
        return not any(path.iterdir())
    except OSError:
        return False


def _verify_worker_functional_sentinels(worker_dir: Path) -> list[str]:
    """Verify functional sentinels for a newly staged worker/submitter directory before atomic activation."""
    missing: list[str] = []
    if not (worker_dir / "open-math-agents" / "tools" / "lint.py").is_file():
        missing.append("open-math-agents/tools/lint.py")
    if not _has_lakefile(worker_dir / "formal-conjectures"):
        missing.append("formal-conjectures/lakefile.toml (or lakefile.lean)")
    return missing


def _repair_worktree_after_move(git_bin: str, root_repo: Path, wt_dir: Path) -> None:
    """Update git worktree admin metadata after atomically renaming a staged worktree into its final path."""
    dot_git = wt_dir / ".git"
    if not dot_git.is_file() or not (root_repo / ".git").exists():
        return
    res = _run(
        [git_bin, *_git_win_flags(), "-C", str(root_repo), "worktree", "repair", str(wt_dir)],
        check=False,
        capture=True,
        timeout=30,
    )
    if res.returncode == 0:
        return
    admin_dir = _resolve_git_dir(wt_dir)
    if admin_dir is not None:
        gitdir_file = admin_dir / "gitdir"
        if gitdir_file.is_file():
            try:
                atomic_write_text(gitdir_file, dot_git.resolve().as_posix() + "\n")
            except OSError:
                pass


def _populate_worktree_dir(
    cfg: FleetConfig,
    base: Path,
    name: str,
    git_bin: str,
    fc_packages_target: Path | None,
    *,
    is_submitter: bool = False,
    want_fc_commit: str = "",
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
    warnings: list[str] | None = None,
) -> None:
    emit = log_cb or print
    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError("Provisioning cancelled.")

    w_oma = base / "open-math-agents"
    w_fc = base / "formal-conjectures"
    w_scratch = base / "scratch"
    base.mkdir(parents=True, exist_ok=True)
    w_scratch.mkdir(parents=True, exist_ok=True)

    self_contained = is_submitter and _needs_self_contained_bwrap_checkout(cfg)
    converting_oma = self_contained and (w_oma / ".git").is_file()
    converting_fc = self_contained and (cfg.paths.fc_root / ".git").exists() and (w_fc / ".git").is_file()
    converting_pkgs = self_contained and is_link_or_junction(w_fc / ".lake" / "packages")

    # Guard live submitters & batch locks before converting any worktree submitter to self-contained bwrap layout
    if converting_oma or converting_fc or converting_pkgs:
        dstat = daemon_status(cfg, only="submitter")
        running_subs = [str(d.get("name")) for d in dstat.get("daemons", []) if d.get("running")]
        if running_subs:
            raise RuntimeError(
                f"Cannot convert submitter '{name}' to self-contained bwrap checkout while submitter "
                f"daemon(s) are running ({', '.join(running_subs)}). "
                "Stop submitters first with `lts-fleet down --only submitter` and re-run `lts-fleet init`."
            )
        batch_dir = w_oma / ".oma" / "batch"
        if _oma_batch_lock_is_live(batch_dir / "lock") or _oma_batch_lock_is_live(batch_dir / "send.lock"):
            raise RuntimeError(
                f"Cannot convert submitter '{name}' while an active oma.sh batch lock exists in {batch_dir}. "
                "Stop submitters first with `lts-fleet down --only submitter` and wait for active sends to finish."
            )

    # 1. open-math-agents checkout (self-contained local clone for Linux bwrap submitters; worktree otherwise)
    oma_ready = (w_oma / ".git").exists() and (w_oma / "tools" / "oma.sh").is_file() and (
        not (cfg.paths.oma_root / "tools" / "lint.py").is_file()
        or (w_oma / "tools" / "lint.py").is_file()
    )
    if converting_oma:
        _sweep_stale_tmp_dirs(base, f".{w_oma.name}.bwrap.")
        _sweep_stale_tmp_dirs(base, f".{w_oma.name}.old.")
        tmp_oma = base / f".{w_oma.name}.bwrap.{os.getpid()}.tmp"
        _rmtree_safe(tmp_oma)
        try:
            emit(f"  [clone-bwrap] Converting {w_oma} to self-contained checkout (preserving .oma/proofs/reductions/statements)...")
            _run_maybe_streamed(
                [git_bin, *_git_win_flags(), "clone", "--local", "--sparse", str(cfg.paths.oma_root), str(tmp_oma)],
                log_cb=log_cb,
                cancel_event=cancel_event,
                proc_hook=proc_hook,
            )
            _configure_sparse_oma(git_bin, tmp_oma, include_content_dirs=False)
            _sync_self_contained_oma_remotes(
                git_bin,
                cfg.paths.oma_root,
                tmp_oma,
                cfg=cfg,
                log_cb=log_cb,
                cancel_event=cancel_event,
                warnings=warnings,
            )
            _configure_git_repo_win(git_bin, tmp_oma)
            _copy_and_verify_submitter_state(w_oma, tmp_oma)
            _swap_dir_into_place(tmp_oma, w_oma)
            _run([git_bin, "-C", str(cfg.paths.oma_root), "worktree", "prune"], check=False, capture=True, timeout=30)
        except BaseException:
            try:
                _rmtree_safe(tmp_oma)
            except OSError:
                pass
            raise
    elif not oma_ready:
        if os.path.lexists(str(w_oma)):
            _rmtree_safe(w_oma)
        _run([git_bin, "-C", str(cfg.paths.oma_root), "worktree", "prune"], check=False, capture=True, timeout=30)
        if self_contained:
            _sweep_stale_tmp_dirs(base, f".{w_oma.name}.bwrap.")
            tmp_oma = base / f".{w_oma.name}.bwrap.{os.getpid()}.tmp"
            _rmtree_safe(tmp_oma)
            try:
                emit(f"  [clone-bwrap] Creating self-contained {w_oma}...")
                _run_maybe_streamed(
                    [
                        git_bin,
                        *_git_win_flags(),
                        "clone",
                        "--local",
                        "--sparse",
                        str(cfg.paths.oma_root),
                        str(tmp_oma),
                    ],
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                )
                _configure_sparse_oma(git_bin, tmp_oma, include_content_dirs=False)
                _sync_self_contained_oma_remotes(
                    git_bin,
                    cfg.paths.oma_root,
                    tmp_oma,
                    cfg=cfg,
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    warnings=warnings,
                )
                _configure_git_repo_win(git_bin, tmp_oma)
                _swap_dir_into_place(tmp_oma, w_oma)
            except BaseException:
                try:
                    _rmtree_safe(tmp_oma)
                except OSError:
                    pass
                raise
        else:
            emit(f"  [worktree] Creating {w_oma}...")
            _run_maybe_streamed(
                [git_bin, *_git_win_flags(), "-C", str(cfg.paths.oma_root), "worktree", "add", "--detach", str(w_oma), "HEAD"],
                log_cb=log_cb,
                cancel_event=cancel_event,
                proc_hook=proc_hook,
            )
            _configure_sparse_oma(git_bin, w_oma, include_content_dirs=False)
            _configure_git_repo_win(git_bin, w_oma)
    elif self_contained:
        # Existing self-contained submitter clone: keep remotes and upstream/main in sync on re-init
        _sync_self_contained_oma_remotes(
            git_bin,
            cfg.paths.oma_root,
            w_oma,
            cfg=cfg,
            log_cb=log_cb,
            cancel_event=cancel_event,
            warnings=warnings,
        )
        _configure_git_repo_win(git_bin, w_oma)

    # 2. formal-conjectures checkout at pinned upstreamCommit
    if (cfg.paths.fc_root / ".git").exists():
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("Provisioning cancelled.")

        if converting_fc:
            _sweep_stale_tmp_dirs(base, f".{w_fc.name}.bwrap.")
            _sweep_stale_tmp_dirs(base, f".{w_fc.name}.old.")
            tmp_fc = base / f".{w_fc.name}.bwrap.{os.getpid()}.tmp"
            _rmtree_safe(tmp_fc)
            try:
                emit(f"  [clone-bwrap] Converting {w_fc} to self-contained checkout...")
                _run_maybe_streamed(
                    [git_bin, *_git_win_flags(), "clone", "--local", str(cfg.paths.fc_root), str(tmp_fc)],
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                )
                if want_fc_commit and not _sync_w_fc_commit(
                    git_bin, tmp_fc, cfg.paths.fc_root, want_fc_commit, self_contained=True
                ):
                    raise RuntimeError(f"Failed to align self-contained {w_fc} to commit {want_fc_commit}.")
                if not _fc_checkout_is_complete(tmp_fc, cfg.paths.fc_root):
                    raise RuntimeError(f"Self-contained checkout {w_fc} is missing required Lean project files.")
                _configure_git_repo_win(git_bin, tmp_fc)
                _swap_dir_into_place(tmp_fc, w_fc)
                _run([git_bin, "-C", str(cfg.paths.fc_root), "worktree", "prune"], check=False, capture=True, timeout=30)
            except BaseException:
                try:
                    _rmtree_safe(tmp_fc)
                except OSError:
                    pass
                raise
        else:
            # Detect damaged partial w_fc checkouts (e.g. only .git without lean-toolchain/lakefile)
            if (w_fc / ".git").exists() and not _fc_checkout_is_complete(w_fc, cfg.paths.fc_root):
                _clear_stale_git_locks(w_fc)
                target_repair = want_fc_commit or "HEAD"
                _sync_w_fc_commit(git_bin, w_fc, cfg.paths.fc_root, target_repair, self_contained=self_contained)
                if not _fc_checkout_is_complete(w_fc, cfg.paths.fc_root):
                    _rmtree_safe(w_fc)
                    _run([git_bin, "-C", str(cfg.paths.fc_root), "worktree", "prune"], check=False, capture=True, timeout=30)

            if not (w_fc / ".git").exists():
                if os.path.lexists(str(w_fc)):
                    _rmtree_safe(w_fc)
                _run([git_bin, "-C", str(cfg.paths.fc_root), "worktree", "prune"], check=False, capture=True, timeout=30)
                target_ref = want_fc_commit or "HEAD"
                if self_contained:
                    _sweep_stale_tmp_dirs(base, f".{w_fc.name}.bwrap.")
                    tmp_fc = base / f".{w_fc.name}.bwrap.{os.getpid()}.tmp"
                    _rmtree_safe(tmp_fc)
                    try:
                        emit(f"  [clone-bwrap] Creating self-contained {w_fc}...")
                        _run_maybe_streamed(
                            [git_bin, *_git_win_flags(), "clone", "--local", str(cfg.paths.fc_root), str(tmp_fc)],
                            log_cb=log_cb,
                            cancel_event=cancel_event,
                            proc_hook=proc_hook,
                        )
                        if want_fc_commit and not _sync_w_fc_commit(
                            git_bin, tmp_fc, cfg.paths.fc_root, want_fc_commit, self_contained=True
                        ):
                            raise RuntimeError(f"Failed to align self-contained {w_fc} to commit {want_fc_commit}.")
                        if not _fc_checkout_is_complete(tmp_fc, cfg.paths.fc_root):
                            raise RuntimeError(f"Self-contained checkout {w_fc} is incomplete (missing lean-toolchain/lakefile).")
                        _configure_git_repo_win(git_bin, tmp_fc)
                        _swap_dir_into_place(tmp_fc, w_fc)
                    except BaseException:
                        try:
                            _rmtree_safe(tmp_fc)
                        except OSError:
                            pass
                        raise
                else:
                    emit(f"  [worktree] Creating {w_fc}...")
                    _run_maybe_streamed(
                        [git_bin, *_git_win_flags(), "-C", str(cfg.paths.fc_root), "worktree", "add", "--detach", str(w_fc), target_ref],
                        log_cb=log_cb,
                        cancel_event=cancel_event,
                        proc_hook=proc_hook,
                    )
                    _configure_git_repo_win(git_bin, w_fc)
                    if want_fc_commit and _git_rev_parse(git_bin, w_fc, "HEAD") != want_fc_commit:
                        raise RuntimeError(f"Failed to align worktree {w_fc} to commit {want_fc_commit}.")
                    if not _fc_checkout_is_complete(w_fc, cfg.paths.fc_root):
                        raise RuntimeError(f"Worktree checkout {w_fc} is incomplete (missing lean-toolchain/lakefile).")
            elif want_fc_commit:
                _clear_stale_git_locks(w_fc)
                cur_h = _git_rev_parse(git_bin, w_fc, "HEAD")
                if cur_h != want_fc_commit:
                    if not _sync_w_fc_commit(
                        git_bin, w_fc, cfg.paths.fc_root, want_fc_commit, self_contained=self_contained
                    ):
                        raise RuntimeError(
                            f"Failed to align {w_fc} to pinned upstreamCommit {want_fc_commit} "
                            f"(HEAD is {_git_rev_parse(git_bin, w_fc, 'HEAD') or 'unknown'})."
                        )
                if not _fc_checkout_is_complete(w_fc, cfg.paths.fc_root):
                    raise RuntimeError(f"Checkout {w_fc} is incomplete (missing lean-toolchain/lakefile).")

    if w_fc.is_dir():
        (w_fc / "OMAStatements").mkdir(parents=True, exist_ok=True)
        (w_fc / "OMAReductions").mkdir(parents=True, exist_ok=True)
        if fc_packages_target and (fc_packages_target / "mathlib").is_dir():
            dst_pkgs = w_fc / ".lake" / "packages"
            if self_contained:
                pkg_stamp = _compute_packages_stamp(cfg.paths.fc_root, want_fc_commit)
                _hardlink_or_copy_tree(fc_packages_target, dst_pkgs, stamp=pkg_stamp)
            else:
                _create_dir_link(dst_pkgs, fc_packages_target)


def _provision_worktree(
    cfg: FleetConfig,
    name: str,
    git_bin: str,
    fc_packages_target: Path | None,
    *,
    is_submitter: bool = False,
    want_fc_commit: str = "",
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
    warnings: list[str] | None = None,
) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError("Provisioning cancelled.")

    workers_dir = cfg.paths.workers_dir
    workers_dir.mkdir(parents=True, exist_ok=True)
    if _sweep_stale_staging_dirs(workers_dir, f"_staging_{name}."):
        if (cfg.paths.oma_root / ".git").exists():
            _run([git_bin, "-C", str(cfg.paths.oma_root), "worktree", "prune"], check=False, capture=True, timeout=30)
        if (cfg.paths.fc_root / ".git").exists():
            _run([git_bin, "-C", str(cfg.paths.fc_root), "worktree", "prune"], check=False, capture=True, timeout=30)

    base = workers_dir / name
    if _dir_is_empty_non_link(base):
        # Brand-new worker/submitter directory: stage atomically and verify functional sentinels before rename
        staging = workers_dir / f"_staging_{name}.{os.getpid()}"
        _rmtree_safe(staging)
        try:
            _populate_worktree_dir(
                cfg,
                staging,
                name,
                git_bin,
                fc_packages_target,
                is_submitter=is_submitter,
                want_fc_commit=want_fc_commit,
                log_cb=log_cb,
                cancel_event=cancel_event,
                proc_hook=proc_hook,
                warnings=warnings,
            )
            missing_sentinels = _verify_worker_functional_sentinels(staging)
            if missing_sentinels:
                raise RuntimeError(
                    f"Functional sentinel check failed for staged worker '{name}'; "
                    f"missing: {', '.join(missing_sentinels)}"
                )
            _swap_dir_into_place(staging, base)
            _repair_worktree_after_move(git_bin, cfg.paths.oma_root, base / "open-math-agents")
            _repair_worktree_after_move(git_bin, cfg.paths.fc_root, base / "formal-conjectures")
        except BaseException:
            try:
                _rmtree_safe(staging)
            except OSError:
                pass
            if (cfg.paths.oma_root / ".git").exists():
                _run([git_bin, "-C", str(cfg.paths.oma_root), "worktree", "prune"], check=False, capture=True, timeout=30)
            if (cfg.paths.fc_root / ".git").exists():
                _run([git_bin, "-C", str(cfg.paths.fc_root), "worktree", "prune"], check=False, capture=True, timeout=30)
            raise
        return

    # Existing worker/submitter directory: idempotent repair, commit sync, and bwrap conversion
    _populate_worktree_dir(
        cfg,
        base,
        name,
        git_bin,
        fc_packages_target,
        is_submitter=is_submitter,
        want_fc_commit=want_fc_commit,
        log_cb=log_cb,
        cancel_event=cancel_event,
        proc_hook=proc_hook,
        warnings=warnings,
    )


def _write_submit_env(cfg: FleetConfig) -> None:
    """Write optional manual-shell `submit.env` helper (lts-fleet itself reads fleet.config.json)."""
    sub = _sub_cfg(cfg)
    mode = str(sub.get("mode", "site"))
    ssh_key = cfg.resolve_ssh_key_path()
    lines = [
        "# Optional manual shell helper auto-generated by `lts-fleet init` (gitignored — do not commit).",
        "# Note: `lts-fleet` commands read `fleet.config.json` directly.",
        f"export OMA_SUBMIT={shlex.quote(mode)}",
    ]
    if ssh_key is not None:
        key_str = ssh_key.as_posix() if sys.platform == "win32" else str(ssh_key)
        lines.append(f"export OMA_SSH_KEY={shlex.quote(key_str)}")
    atomic_write_text(cfg.paths.submit_env, "\n".join(lines) + "\n")


def _atomic_clone(
    git_bin: str,
    args: list[str],
    dst: Path,
    *,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
) -> None:
    """Clone into a sibling .tmp directory and atomically move into place so interrupted clones never poison init."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    _sweep_stale_tmp_dirs(dst.parent, f".{dst.name}.clone.")
    tmp = dst.parent / f".{dst.name}.clone.{os.getpid()}.tmp"
    _rmtree_safe(tmp)
    try:
        _run_maybe_streamed(
            [git_bin, *_git_win_flags(), "clone", *args, str(tmp)],
            log_cb=log_cb,
            cancel_event=cancel_event,
            proc_hook=proc_hook,
        )
        _configure_git_repo_win(git_bin, tmp)
        if os.path.lexists(str(dst)):
            _rmtree_safe(dst)
        tmp.replace(dst)
    except BaseException:
        try:
            _rmtree_safe(tmp)
        except OSError:
            pass
        raise


def detect_gh_handle(cfg: FleetConfig) -> str:
    """Detect the authenticated GitHub login via `gh api user -q .login` if available."""
    gh_bin = cfg.tool_bin("gh_bin", ("gh", "gh.exe"))
    if not gh_bin:
        return ""
    try:
        out = subprocess.check_output(
            [gh_bin, "api", "user", "-q", ".login"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        ).strip()
        if is_valid_github_handle(out):
            return out
    except Exception:
        pass
    return ""


def _get_ssh_key_lock(path: Path) -> threading.Lock:
    key = os.path.normcase(str(path))
    with _SSH_KEY_LOCKS_GUARD:
        lk = _SSH_KEY_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _SSH_KEY_LOCKS[key] = lk
        return lk


def _has_control_chars(s: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in s)


def _is_valid_ssh_pubkey(txt: str) -> bool:
    s = (txt or "").strip()
    if not s:
        return False
    first_line = s.splitlines()[0].strip()
    parts = first_line.split()
    return len(parts) >= 2 and first_line.startswith(("ssh-", "ecdsa-", "sk-"))


def _resolve_key_path_no_leaf_deref(cfg: FleetConfig, raw_path: str | Path) -> Path:
    p = Path(raw_path).expanduser()
    if not p.is_absolute():
        p = cfg.paths.root / p
    if not p.name:
        return p.resolve()
    return p.parent.resolve() / p.name


def ensure_ssh_key(
    cfg: FleetConfig,
    gh_handle: str,
    key_path: str | Path | None = None,
    *,
    create: bool = False,
) -> dict[str, Any]:
    """Inspect or create the Ed25519 SSH Authentication Key used by `OMA_SUBMIT=site`."""
    if key_path is not None:
        raw_kp = str(key_path)
        if _has_control_chars(raw_kp):
            return {
                "ok": False,
                "created": False,
                "path": "",
                "pub_path": "",
                "public_key": "",
                "error": "SSH key path contains invalid control characters or NUL bytes.",
            }
        raw_kp = raw_kp.strip()
    else:
        raw_kp = ""

    if raw_kp:
        target = _resolve_key_path_no_leaf_deref(cfg, raw_kp)
    else:
        raw_cfg = str(_sub_cfg(cfg).get("ssh_key_path") or "")
        if _has_control_chars(raw_cfg):
            return {
                "ok": False,
                "created": False,
                "path": "",
                "pub_path": "",
                "public_key": "",
                "error": "Configured submission.ssh_key_path contains invalid control characters or NUL bytes.",
            }
        raw_cfg = raw_cfg.strip()
        if raw_cfg:
            target = _resolve_key_path_no_leaf_deref(cfg, raw_cfg)
        else:
            target = (Path.home() / ".ssh").resolve() / "oma_lefttosolve_ed25519"

    pub = target.with_suffix(target.suffix + ".pub") if target.suffix else Path(str(target) + ".pub")

    def _err_resp(msg: str) -> dict[str, Any]:
        return {
            "ok": False,
            "created": False,
            "path": str(target),
            "pub_path": str(pub),
            "public_key": "",
            "error": msg,
        }

    with _get_ssh_key_lock(target):
        if is_link_or_junction(target):
            return _err_resp(f"Refusing to read or overwrite symlink/junction SSH key path: {target}")
        if is_link_or_junction(pub):
            return _err_resp(f"Refusing to read or overwrite symlink/junction SSH public key path: {pub}")
        if os.path.lexists(str(target)) and target.is_dir():
            return _err_resp(f"SSH key path is a directory, not a regular file: {target}")

        def _derive_pubkey_via_keygen() -> tuple[str, str]:
            skg_bin = cfg.resolve_ssh_keygen()
            if not skg_bin:
                return "", "ssh-keygen not found to derive missing public key."
            skg_env = os.environ.copy()
            skg_env["SSH_ASKPASS"] = ""
            skg_env["SSH_ASKPASS_REQUIRE"] = "never"
            try:
                yres = _run(
                    [skg_bin, "-y", "-P", "", "-f", str(target)],
                    env=skg_env,
                    check=False,
                    capture=True,
                    timeout=15,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                return "", f"ssh-keygen -y failed: {exc}"
            if yres.returncode != 0:
                return "", f"ssh-keygen -y failed (rc={yres.returncode}): {(yres.stderr or yres.stdout).strip()[:200]}"
            derived = (yres.stdout or "").strip()
            if not _is_valid_ssh_pubkey(derived):
                return "", "Derived SSH public key was empty or malformed."
            if create and not is_link_or_junction(pub):
                try:
                    atomic_write_text(pub, derived + "\n")
                except OSError:
                    pass
            return derived, ""

        if target.is_file():
            try:
                key_size = target.stat().st_size
            except OSError as exc:
                return _err_resp(f"Could not stat SSH key {target}: {exc}")
            if key_size <= 0:
                return _err_resp(f"Existing SSH private key at {target} is empty (0 bytes) or corrupt. Delete it and regenerate.")

            pub_txt = ""
            if pub.is_file():
                try:
                    pub_txt = pub.read_text(encoding="utf-8", errors="replace").strip()
                except OSError:
                    pub_txt = ""
            if not _is_valid_ssh_pubkey(pub_txt):
                pub_txt, derive_err = _derive_pubkey_via_keygen()
                if not _is_valid_ssh_pubkey(pub_txt):
                    return _err_resp(f"SSH private key at {target} lacks a valid public key ({derive_err or 'invalid .pub'}).")
            return {
                "ok": True,
                "created": False,
                "path": str(target),
                "pub_path": str(pub),
                "public_key": pub_txt,
                "error": "",
            }

        if not create:
            return _err_resp(f"SSH key not found at {target}")

        skg = cfg.resolve_ssh_keygen()
        if not skg:
            return _err_resp("ssh-keygen not found. Install OpenSSH or Git for Windows first.")

        parent_existed = target.parent.exists()
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if not parent_existed and sys.platform != "win32":
                try:
                    os.chmod(str(target.parent), 0o700)
                except OSError:
                    pass
        except OSError as exc:
            return _err_resp(f"Could not create SSH key directory {target.parent}: {exc}")

        clean_handle = "".join(ch for ch in (gh_handle or "") if not _has_control_chars(ch)).strip()
        comment = f"{clean_handle or 'fleet'}-lefttosolve-submit"
        tmp_key = target.parent / f".{target.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        tmp_pub = Path(str(tmp_key) + ".pub")
        created_by_us = False
        try:
            try:
                kres = _run(
                    [skg, "-t", "ed25519", "-N", "", "-C", comment, "-f", str(tmp_key)],
                    check=False,
                    capture=True,
                    timeout=15,
                )
            except subprocess.TimeoutExpired:
                return _err_resp("ssh-keygen timed out after 15s.")
            except OSError as exc:
                return _err_resp(f"ssh-keygen could not be executed: {exc}")

            if kres.returncode != 0:
                return _err_resp(f"ssh-keygen failed (rc={kres.returncode}): {(kres.stderr or kres.stdout).strip()[:200]}")

            if tmp_key.is_file() and tmp_key.stat().st_size > 0:
                if sys.platform != "win32":
                    try:
                        os.chmod(str(tmp_key), 0o600)
                    except OSError:
                        pass
                try:
                    os.link(str(tmp_key), str(target))
                    created_by_us = True
                except FileExistsError:
                    # Another process installed the key first — keep theirs intact
                    created_by_us = False
                except OSError:
                    if not os.path.lexists(str(target)):
                        tmp_key.replace(target)
                        created_by_us = True
                    else:
                        created_by_us = False
                if created_by_us and tmp_pub.is_file() and not is_link_or_junction(pub):
                    try:
                        tmp_pub.replace(pub)
                    except OSError:
                        pass
            elif target.is_file() and target.stat().st_size > 0:
                # Supports test doubles mocking `_run` that write directly to `target`
                created_by_us = True
            else:
                return _err_resp("ssh-keygen exited 0 but did not produce a non-empty private key file.")
        finally:
            try:
                tmp_key.unlink(missing_ok=True)
            except OSError:
                pass
            try:
                tmp_pub.unlink(missing_ok=True)
            except OSError:
                pass

        if not target.is_file() or target.stat().st_size <= 0:
            return _err_resp(f"Generated SSH private key at {target} is missing or empty.")

        pub_txt = ""
        if pub.is_file() and not is_link_or_junction(pub):
            try:
                pub_txt = pub.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                pub_txt = ""
        if not _is_valid_ssh_pubkey(pub_txt):
            pub_txt, derive_err = _derive_pubkey_via_keygen()
            if not _is_valid_ssh_pubkey(pub_txt):
                return _err_resp(f"Generated SSH key at {target} has no valid public key ({derive_err or 'invalid .pub'}).")

        return {
            "ok": True,
            "created": created_by_us,
            "path": str(target),
            "pub_path": str(pub),
            "public_key": pub_txt,
            "error": "",
        }


@contextlib.contextmanager
def _workspace_provision_lock(cfg: FleetConfig, timeout_sec: float = 1.0) -> Iterator[None]:
    """Serialize `provision_workspace()` across processes with an atomic PID-verified `claims/.provision.lock`."""
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    lock_path = cfg.paths.claims_dir / ".provision.lock"
    token = uuid.uuid4().hex
    meta = json.dumps(
        {
            "pid": os.getpid(),
            "boot_id": host_boot_id(),
            "proc_start": process_start_id(os.getpid()),
            "token": token,
            "ts": utc_now_iso(),
        }
    ).encode("utf-8")
    deadline = time.monotonic() + max(0.2, timeout_sec)
    acquired = False

    while True:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, meta)
                try:
                    os.fsync(fd)
                except OSError:
                    pass
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            holder: dict[str, Any] | None = None
            age = 0.0
            try:
                st = lock_path.stat()
                age = time.time() - st.st_mtime
                raw = lock_path.read_text(encoding="utf-8", errors="replace").strip()
                if raw.startswith("{"):
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict):
                        holder = parsed
            except (OSError, json.JSONDecodeError, ValueError):
                holder = None
            if holder is not None and not lock_owner_is_alive(holder):
                lock_path.unlink(missing_ok=True)
                continue
            if holder is None and age > 1.0:
                lock_path.unlink(missing_ok=True)
                continue
            if time.monotonic() >= deadline:
                hpid = holder.get("pid") if isinstance(holder, dict) else "unknown"
                raise RuntimeError(
                    f"Workspace provisioning is already in progress (pid={hpid}, lock={lock_path})."
                )
            time.sleep(0.05)

    try:
        yield
    finally:
        if acquired:
            try:
                if lock_path.is_file() and not is_link_or_junction(lock_path):
                    raw = lock_path.read_text(encoding="utf-8", errors="replace").strip()
                    cur = json.loads(raw) if raw.startswith("{") else {}
                    if cur.get("token") == token:
                        lock_path.unlink(missing_ok=True)
            except Exception:
                pass


def provision_workspace(
    cfg: FleetConfig,
    *,
    skip_clone: bool = False,
    skip_cache: bool = False,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
) -> dict[str, Any]:
    """Save config, materialize assets & prompts, clone/pin repos, warm cache, and provision worktrees."""
    emit = log_cb or print
    warnings: list[str] = []
    prompts_res: dict[str, Any] | None = None

    def emit_err(msg: str) -> None:
        if log_cb is not None:
            log_cb(msg)
        else:
            print(msg, file=sys.stderr)

    def _fail(err_msg: str) -> dict[str, Any]:
        return {
            "ok": False,
            "returncode": 1,
            "error": err_msg,
            "warnings": warnings,
            "config_path": str(cfg.config_path),
            "prompts": prompts_res,
        }

    if cancel_event is not None and cancel_event.is_set():
        return _fail("Provisioning cancelled.")

    try:
        with _workspace_provision_lock(cfg):
            cfg.data["schema_version"] = CONFIG_SCHEMA_VERSION
            for legacy_key in ("worker_count", "worker_names", "submitter_count"):
                cfg.data.pop(legacy_key, None)
            cfg.data["pools"] = normalize_pools(cfg.data.get("pools"))
            if not isinstance(cfg.data.get("submission"), dict):
                cfg.data["submission"] = {}
            cfg.data["submission"]["submitters"] = cfg.submitter_count

            cfg.save()
            cfg.paths.ensure_runtime_dirs()
            _write_submit_env(cfg)
            _materialize_workspace_assets(cfg)

            try:
                prompts_res = generate_ready_prompts(cfg)
                h_list = ", ".join(f"overseer-{h}.md" for h in prompts_res.get("harnesses", []))
                emit(
                    f"[ok] Generated {len(prompts_res['solver_files'])} solver prompt(s) + overseer.md"
                    f"{f' + {h_list}' if h_list else ''} in {prompts_res['out_dir']}"
                )
            except FileNotFoundError as exc:
                w_msg = f"[warn] Could not generate ready prompts: {exc}"
                emit_err(w_msg)
                warnings.append(w_msg)

            if not cfg.paths.skip_file.exists():
                atomic_write_text(cfg.paths.skip_file, "")

            emit(f"[ok] Saved configuration to {cfg.config_path}")

            if skip_clone:
                emit("[skip] Skipped cloning repositories (--skip-clone).")
                return {
                    "ok": True,
                    "returncode": 0,
                    "error": "",
                    "warnings": warnings,
                    "config_path": str(cfg.config_path),
                    "prompts": prompts_res,
                }

            git_bin = cfg.tool_bin("git_bin", ("git",))
            if not git_bin:
                err = "ERROR: git is required to clone repositories."
                emit_err(err)
                return _fail(err)

            gh_bin = cfg.tool_bin("gh_bin", ("gh", "gh.exe"))
            gh_handle = str(cfg.data.get("github_handle") or "").strip() or cfg.github_handle

            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Provisioning cancelled.")

            # 3. Clone open-math-agents (non-shallow blobless sparse clone — preserves full history for merge-base!)
            if not ((cfg.paths.oma_root / ".git").exists() and (cfg.paths.oma_root / "tools" / "oma.sh").is_file()):
                emit(f"[clone] Cloning {OMA_UPSTREAM_URL} (blobless sparse clone)...")
                _atomic_clone(
                    git_bin,
                    ["--filter=blob:none", "--sparse", OMA_UPSTREAM_URL],
                    cfg.paths.oma_root,
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                )
            _configure_sparse_oma(git_bin, cfg.paths.oma_root, include_content_dirs=True)
            _ensure_oma_remotes_and_upstream(
                git_bin,
                cfg.paths.oma_root,
                gh_handle,
                gh_bin,
                cfg=cfg,
                log_cb=log_cb,
                cancel_event=cancel_event,
                warnings=warnings,
            )

            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Provisioning cancelled.")

            # 4. Clone formal-conjectures once, pin strictly to catalog.json["meta"]["upstreamCommit"], & warm Mathlib cache
            want_fc = _read_pinned_fc_commit(cfg.paths.oma_root)
            if not (cfg.paths.fc_root / ".git").exists():
                emit(f"[clone] Cloning {FC_UPSTREAM_URL} (blobless)...")
                _atomic_clone(
                    git_bin,
                    ["--filter=blob:none", FC_UPSTREAM_URL],
                    cfg.paths.fc_root,
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                )
            if want_fc:
                if not _sync_fc_to_pinned_commit(git_bin, cfg.paths.fc_root, want_fc, log_cb=log_cb):
                    err = f"ERROR: Failed to align formal-conjectures to pinned upstreamCommit {want_fc}."
                    emit_err(err)
                    return _fail(err)

            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Provisioning cancelled.")

            env = cfg.resolve_elan_env()
            lake_bin = cfg.resolve_lake(env)
            if not skip_cache:
                if lake_bin:
                    emit("[cache] Warming shared Mathlib olean cache via `lake exe cache get` (one-time)...")
                    rc_cache = _run_maybe_streamed(
                        [lake_bin, "exe", "cache", "get"],
                        cwd=cfg.paths.fc_root,
                        env=env,
                        check=False,
                        log_cb=log_cb,
                        cancel_event=cancel_event,
                        proc_hook=proc_hook,
                    )
                    if rc_cache != 0:
                        w_msg = (
                            f"[warn] `lake exe cache get` exited {rc_cache}. "
                            "Verify elan/Lean setup and re-run `lts-fleet init` before starting workers."
                        )
                        emit_err(w_msg)
                        warnings.append(w_msg)
                else:
                    w_msg = (
                        "[warn] `lake` not found — Mathlib cache was not warmed yet. "
                        "Install Lean 4 via elan and re-run `lts-fleet init`."
                    )
                    emit_err(w_msg)
                    warnings.append(w_msg)

            # 5. Provision isolated worker & submitter checkouts
            fc_pkgs = cfg.paths.fc_root / ".lake" / "packages"
            fc_pkgs_arg = fc_pkgs if (fc_pkgs / "mathlib").is_dir() else None
            for w in cfg.worker_names:
                _provision_worktree(
                    cfg,
                    worker_dir_name(w),
                    git_bin,
                    fc_pkgs_arg,
                    is_submitter=False,
                    want_fc_commit=want_fc,
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                    warnings=warnings,
                )
            for sub_name in cfg.submitter_names:
                _provision_worktree(
                    cfg,
                    sub_name,
                    git_bin,
                    fc_pkgs_arg,
                    is_submitter=True,
                    want_fc_commit=want_fc,
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                    warnings=warnings,
                )

            emit("[ok] Workspace provisioning complete.")
            return {
                "ok": True,
                "returncode": 0,
                "error": "",
                "warnings": warnings,
                "config_path": str(cfg.config_path),
                "prompts": prompts_res,
            }
    except (subprocess.CalledProcessError, RuntimeError, OSError) as exc:
        if isinstance(exc, subprocess.CalledProcessError):
            detail = (exc.output or exc.stderr or "").strip()
            err_msg = f"Command failed (rc={exc.returncode}): {detail[:300]}" if detail else str(exc)
        else:
            err_msg = str(exc)
        emit_err(f"ERROR: {err_msg}")
        return _fail(err_msg)


def run_init(
    cfg: FleetConfig,
    *,
    handle: str = "",
    aggressiveness: str = "",
    workers: int = 0,
    submitters: int = 0,
    worker_names: list[str] | None = None,
    pools: list[dict[str, Any]] | None = None,
    harness: str = "",
    non_interactive: bool = False,
    skip_clone: bool = False,
    skip_cache: bool = False,
    generate_ssh_key: bool = False,
) -> int:
    """Initialize a complete single-system LeftToSolve multi-agent workspace idempotently."""
    # Reject explicitly passed invalid --handle immediately rather than falling back to saved config
    raw_handle_arg = (handle or "").strip()
    if raw_handle_arg and not is_valid_github_handle(raw_handle_arg):
        print(f"ERROR: Invalid GitHub handle '{raw_handle_arg}'.", file=sys.stderr)
        return 2

    snap = probe_host()
    print("=== LeftToSolve Fleet Setup Wizard (Single-System Edition) ===")
    print(
        f"Detected host: {snap.platform} | {snap.logical_cpus} logical CPUs | "
        f"{snap.total_ram_gb:.1f} GiB RAM ({snap.avail_ram_gb:.1f} GiB available)\n"
    )
    print("Aggressiveness presets calibrated for this machine:")
    for mode_name in ("quiet", "balanced", "max"):
        b = compute_budget(mode_name, host=snap)
        print(
            f"  - {mode_name:8s}: up to {b.max_concurrent_compiles} concurrent Lean compiles "
            f"(-j {b.lean_threads} -M {b.lean_memory_mb}), reserve {b.ram_reserve_gb} GiB RAM, "
            f"recommended {b.recommended_workers} solver(s) | {AGGRESSIVENESS_PROFILES[mode_name]['description']}"
        )
    print()

    def ask(prompt: str, default: str) -> str:
        if non_interactive:
            return default
        raw = input(f"{prompt} [{default}]: ").strip()
        return raw if raw else default

    # 1. Gather choices
    gh_default = raw_handle_arg if raw_handle_arg else cfg.github_handle
    if not is_valid_github_handle(gh_default):
        detected = detect_gh_handle(cfg)
        if detected:
            gh_default = detected

    if non_interactive and not is_valid_github_handle(gh_default):
        print(
            "ERROR: Could not resolve a valid GitHub handle in --non-interactive mode. "
            "Pass --handle <your-github-handle> or run `gh auth login` first.",
            file=sys.stderr,
        )
        return 2

    gh_handle = ask("GitHub handle (used on lefttosolve.com)", gh_default or "")
    if not is_valid_github_handle(gh_handle):
        print(f"ERROR: Invalid GitHub handle '{gh_handle}'.", file=sys.stderr)
        return 2

    agg_default = aggressiveness or cfg.aggressiveness or "balanced"
    agg = ask("Aggressiveness profile (quiet / balanced / max)", agg_default).lower()
    if agg not in AGGRESSIVENESS_PROFILES:
        agg = "balanced"

    budget = compute_budget(agg, host=snap)
    saved_w = cfg.worker_count if cfg.config_path.is_file() else 0
    saved_s = cfg.submitter_count if cfg.config_path.is_file() else 0
    default_w = workers or (len(worker_names) if worker_names else 0) or saved_w or budget.recommended_workers
    default_s = submitters or saved_s or budget.recommended_submitters

    try:
        w_count = max(
            1,
            min(
                MAX_WORKERS,
                int(ask(f"Number of parallel solver worktrees (1-{MAX_WORKERS}; >{SERVER_LEASE_CAP} runs extra workers lease-free)", str(default_w))),
            ),
        )
        s_count = max(1, min(4, int(ask("Number of background submitters (1-4)", str(default_s)))))
    except ValueError as exc:
        print(f"ERROR: Worker and submitter counts must be integers ({exc}).", file=sys.stderr)
        return 2

    if worker_names is not None:
        try:
            chosen_names = [normalize_worker_id(str(w), allow_empty=False) for w in worker_names]
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if len(chosen_names) != w_count or len(set(chosen_names)) != len(chosen_names):
            print("ERROR: Explicit worker_names must be unique and match worker_count.", file=sys.stderr)
            return 2
        bad_reserved = [w for w in chosen_names if is_reserved_worker_id(w)]
        if bad_reserved:
            print(f"ERROR: Reserved worker ID(s) not allowed: {', '.join(bad_reserved)}.", file=sys.stderr)
            return 2
    else:
        existing_names = list(cfg.worker_names)
        if len(existing_names) == w_count and not any(is_reserved_worker_id(w) for w in existing_names):
            chosen_names = existing_names
        else:
            chosen_names = default_worker_names(w_count)

    if w_count > SERVER_LEASE_CAP:
        print(
            f"[info] Configured {w_count} workers (>{SERVER_LEASE_CAP}): LeftToSolve.com caps active server desk "
            f"leases at {SERVER_LEASE_CAP} per GitHub handle. Workers beyond {SERVER_LEASE_CAP} solve and submit "
            "cleanly lease-free using local atomic claim locks and live race checks."
        )
    if w_count > max(SERVER_LEASE_CAP, budget.recommended_workers * 2):
        print(
            f"[warn] {w_count} workers is more than 2x the hardware recommendation ({budget.recommended_workers}) "
            f"for {snap.total_ram_gb:.1f} GiB RAM in '{agg}' mode — compile queues may grow during heavy bursts.",
            file=sys.stderr,
        )

    sub_cfg = _sub_cfg(cfg)
    if not isinstance(cfg.data.get("submission"), dict):
        cfg.data["submission"] = dict(sub_cfg)
    ssh_key_path = str(cfg.data["submission"].get("ssh_key_path") or "").strip()
    resolved_ssh = cfg.resolve_ssh_key_path()
    pub_key_reminder = ""
    if resolved_ssh is None or not resolved_ssh.is_file():
        target_key = resolved_ssh if resolved_ssh is not None else (Path.home() / ".ssh" / "oma_lefttosolve_ed25519")
        want_key = generate_ssh_key or (
            not non_interactive
            and ask(f"Generate/use SSH key for fast OMA_SUBMIT=site at {target_key}? (y/n)", "y").lower().startswith("y")
        )
        if want_key:
            key_res = ensure_ssh_key(cfg, gh_handle, target_key, create=True)
            if key_res["ok"]:
                ssh_key_path = key_res["path"]
                pub_key_reminder = key_res["public_key"]
            else:
                print(f"[warn] {key_res['error']}", file=sys.stderr)

    # 2. Apply choices to schema_version 2 config, run non-fatal toolchain preflight warnings, and provision workspace
    cfg.data["schema_version"] = CONFIG_SCHEMA_VERSION
    for legacy_key in ("worker_count", "worker_names", "submitter_count"):
        cfg.data.pop(legacy_key, None)
    cfg.data["github_handle"] = gh_handle
    cfg.data["aggressiveness"] = agg
    if pools is not None:
        try:
            cfg.data["pools"] = normalize_pools(pools)
        except (ValueError, TypeError) as exc:
            print(f"ERROR: Invalid pools configuration: {exc}", file=sys.stderr)
            return 2
    elif len(cfg.pools) > 1 and worker_names is None and not harness and w_count == cfg.worker_count:
        cfg.data["pools"] = normalize_pools(cfg.pools)
    else:
        try:
            cfg.set_single_pool_workers(
                w_count,
                names=chosen_names,
                harness=(harness.strip().lower() if harness.strip() else None),
            )
        except (ValueError, TypeError) as exc:
            print(f"ERROR: Invalid worker pool settings: {exc}", file=sys.stderr)
            return 2
    cfg.data["submission"]["submitters"] = s_count
    cfg.data["submission"]["ssh_key_path"] = ssh_key_path

    # Non-fatal host toolchain preflight (preserves offline --non-interactive --skip-clone exit 0)
    try:
        doc_rep = collect_doctor_report(cfg, host=snap)
        tc_issues = [
            c for c in doc_rep.get("checks", [])
            if c.get("category") == "toolchain" and c.get("status") in ("err", "warn")
        ]
        if tc_issues:
            print("Host toolchain preflight warnings (non-fatal):", file=sys.stderr)
            for chk in tc_issues:
                tag = "ERR" if chk.get("status") == "err" else "WARN"
                msg = chk["message"]
                print(f"  [{tag}] {msg}", file=sys.stderr)
                hint = (chk.get("hint") or "").strip()
                if hint and hint not in msg:
                    print(f"    hint: {hint}", file=sys.stderr)
    except Exception:
        pass

    prov = provision_workspace(cfg, skip_clone=skip_clone, skip_cache=skip_cache)
    if not prov["ok"]:
        return int(prov["returncode"] or 1)
    if skip_clone:
        return 0

    print("\n=== Initialization Complete ===")
    if pub_key_reminder:
        print("\nIMPORTANT — Add this SSH Authentication Key at https://github.com/settings/ssh/new for OMA_SUBMIT=site:")
        print(f"  {pub_key_reminder}\n")
    print("Next steps:")
    print("  1. Verify everything with:   lts-fleet doctor")
    print("  2. Start background daemons: lts-fleet up --detach   (stop anytime with `lts-fleet down`)")
    print("  3. Launch solver agents using ready prompts in prompts/ready/solver-<id>.md (" + ", ".join(cfg.worker_names) + ")")
    per_harness = ", ".join(f"prompts/ready/overseer-{h}.md" for h in cfg.active_harnesses())
    print(f"  4. Launch Active Overseer session(s) using {per_harness} (or prompts/ready/overseer.md; 15-20m cadence)")
    return 0
