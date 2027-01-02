"""Interactive single-system `init` wizard and `doctor` preflight checks."""
from __future__ import annotations

import contextlib
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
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
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Callable, Iterator

from . import config as _config_mod
from . import resources as _resources_mod
from .backend import load_backend, probe_backend_health
from .config import (
    CONFIG_SCHEMA_VERSION,
    FleetConfig,
    FleetPaths,
    MAX_SUBMITTERS,
    MAX_WORKERS,
    SERVER_LEASE_CAP,
    _win32_extended_path,
    acquire_reapable_lock,
    atomic_write_bytes,
    atomic_write_text,
    backend_uses_local_compute,
    clean_stale_batch_locks,
    clean_stale_git_locks,
    cleanup_stale_git_and_batch_locks,
    default_worker_names,
    ensure_contained_path,
    file_lock,
    is_safe_ssh_key_path,
    is_unc_or_network_path,
    is_v1_config_dict,
    is_valid_github_handle,
    is_wsl_bash_path,
    migrate_v1_config_dict,
    normalize_pools,
    normalize_worker_id,
    redact_text_secrets,
    redact_url_userinfo,
    release_reapable_lock,
    replace_with_retry,
    resolve_git_dir_confined,
    sanitize_error_for_client,
    validate_config_data,
    validate_git_sha,
    which_no_cwd,
    worker_dir_name,
)
from .daemon_ctl import cleanup_stale_daemon_records, daemon_status, list_managed_daemon_records
from .events import recover_orphaned_jsonl_rotation_temps, utc_now_iso
from .http_util import resolve_github_git_env
from .resources import (
    AGGRESSIVENESS_PROFILES,
    HostSnapshot,
    compute_budget,
    hidden_subprocess_kwargs,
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
_SSH_PUBKEY_CACHE_GUARD = threading.Lock()
_SSH_PUBKEY_CACHE: dict[tuple[str, tuple[int, int], tuple[int, int] | None], str] = {}
_BWRAP_PROBE_GUARD = threading.Lock()
_BWRAP_PROBE_CACHE: dict[tuple[str, int, int], tuple[float, tuple[bool, str]]] = {}
_BWRAP_PROBE_TTL_SEC = 45.0
_READINESS_CACHE_GUARD = threading.Lock()
_READINESS_CACHE: dict[str, tuple[float, tuple[int, int], bool, dict[str, Any]]] = {}
_READINESS_CACHE_TTL_SEC = 12.0
_PACKAGES_STAMP_FILE = ".lts_packages_stamp"
_CACHE_STAMP_FILE = ".lts_cache_commit"
_GIT_LOCK_ERR_RE = re.compile(r"index\.lock|HEAD\.lock|cannot lock ref|Unable to create .*\.lock", re.I)
_PINNED_FC_CACHE_GUARD = threading.Lock()
_PINNED_FC_CACHE: dict[str, tuple[tuple[int, int, int], str]] = {}
_DEFAULT_TMP_MIN_AGE_SEC = 1800.0
_DEFAULT_GIT_LOCK_MIN_AGE_SEC = 1800.0
_IDLE_PROVISION_GIT_LOCK_MIN_AGE_SEC = 120.0


class _ManualReviewError(RuntimeError):
    """Raised when replacing a checkout is blocked to preserve user work or active locks."""


def _win_long_path(path: Path | str) -> str:
    """Apply Windows extended-length prefix (`\\\\?\\`) for local absolute paths."""
    s = os.fspath(path) if isinstance(path, os.PathLike) else str(path)
    if sys.platform != "win32" or not s:
        return s
    if s.startswith("\\\\?\\") or s.startswith("\\\\.\\"):
        return s
    if is_unc_or_network_path(s):
        return s
    norm = os.path.normpath(s)
    if not os.path.isabs(norm):
        norm = os.path.normpath(os.path.abspath(norm))
    if len(norm) >= 3 and norm[1] == ":" and norm[2] == "\\":
        return _win32_extended_path(Path(norm))
    return norm


def _scrub_stream_line(line: str) -> str:
    """Redact credentials, tokens, headers, and query/flag secrets from subprocess lines."""
    if not line:
        return line
    return redact_text_secrets(line)


def _strip_git_trace_env(env: dict[str, str]) -> dict[str, str]:
    """Strip Git trace/curl debug variables that can expose Authorization headers on stderr."""
    for k in list(env.keys()):
        ku = k.upper()
        if ku == "GIT_CURL_VERBOSE" or ku.startswith("GIT_TRACE"):
            env.pop(k, None)
    return env


def _github_git_env(
    cfg: FleetConfig | None,
    *,
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build GitHub-authenticated git env with trace/curl debug vars stripped."""
    env = dict(resolve_github_git_env(cfg, base_env=base_env))
    return _strip_git_trace_env(env)


def _gh_bin_names() -> tuple[str, ...]:
    return ("gh", "gh.exe") if sys.platform == "win32" else ("gh",)


def _curl_bin_names() -> tuple[str, ...]:
    return ("curl.exe", "curl") if sys.platform == "win32" else ("curl",)


def is_link_or_junction(path: Path) -> bool:
    """Return True if `path` is a symlink or Windows NTFS junction/reparse point (Python 3.10+ safe)."""
    fn = getattr(_config_mod, "is_link_or_junction", None)
    if callable(fn):
        return bool(fn(path))
    try:
        if path.is_symlink():
            return True
    except OSError:
        return False
    isj = getattr(os.path, "isjunction", None)
    if callable(isj):
        try:
            if isj(str(path)):
                return True
        except OSError:
            return False
    elif sys.platform == "win32":
        try:
            st = os.lstat(str(path))
            tag = getattr(st, "st_reparse_tag", None)
            if tag is not None:
                mount_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
                symlink_tag = getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C)
                return int(tag) in (mount_tag, symlink_tag)
            attrs = getattr(st, "st_file_attributes", 0)
            reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
            if attrs & reparse:
                return True
        except OSError:
            return False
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
        **hidden_subprocess_kwargs(),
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
            **hidden_subprocess_kwargs(),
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
    _run([git_bin, *_git_win_flags(), "-C", str(repo), "config", "core.longpaths", "true"], check=False, capture=True, timeout=15)
    _run([git_bin, *_git_win_flags(), "-C", str(repo), "config", "core.autocrlf", "false"], check=False, capture=True, timeout=15)


def _clear_win_readonly_attr(path_s: str) -> None:
    """Clear FILE_ATTRIBUTE_READONLY on a Windows path (including reparse points) without following links."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        attrs = kernel32.GetFileAttributesW(path_s)
        invalid = 0xFFFFFFFF
        readonly = 0x00000001
        if attrs != invalid and (attrs & readonly):
            kernel32.SetFileAttributesW(path_s, attrs & ~readonly)
    except Exception:
        pass


def _unlink_link_or_junction(path: Path) -> None:
    """Unlink a single symlink or Windows NTFS junction without descending into its target."""
    lp = _win_long_path(path)
    is_sym = False
    try:
        is_sym = path.is_symlink()
    except OSError:
        is_sym = False
    if sys.platform == "win32" and not is_sym:
        for attempt in range(2):
            try:
                os.rmdir(lp)
                return
            except PermissionError:
                if attempt == 0:
                    _clear_win_readonly_attr(lp)
                    try:
                        os.chmod(lp, stat.S_IWRITE | stat.S_IREAD)
                    except OSError:
                        pass
                    continue
            except OSError:
                break
    for attempt in range(2):
        try:
            os.unlink(lp)
            return
        except PermissionError:
            if attempt == 0:
                if sys.platform == "win32":
                    _clear_win_readonly_attr(lp)
                if not is_sym:
                    try:
                        os.chmod(lp, stat.S_IWRITE | stat.S_IREAD)
                    except OSError:
                        pass
                continue
            break
        except OSError:
            break
    try:
        os.rmdir(lp)
    except PermissionError:
        if sys.platform == "win32":
            _clear_win_readonly_attr(lp)
        os.rmdir(lp)


def _unlink_nested_reparse_points(root: Path) -> None:
    """Recursively remove nested symlinks and NTFS junctions inside `root` without following targets."""
    stack: list[Path] = [root]
    while stack:
        cur = stack.pop()
        cur_lp = _win_long_path(cur)
        try:
            with os.scandir(cur_lp) as it:
                entries = list(it)
        except PermissionError:
            try:
                os.chmod(cur_lp, stat.S_IRWXU)
                with os.scandir(cur_lp) as it:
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
    lp = _win_long_path(path)
    if not os.path.lexists(lp):
        return

    if is_link_or_junction(path):
        _unlink_link_or_junction(path)
        if os.path.lexists(lp):
            raise OSError(f"Failed to unlink link/junction: {path}")
        return

    if not os.path.isdir(lp):
        try:
            os.unlink(lp)
        except PermissionError:
            if sys.platform == "win32":
                _clear_win_readonly_attr(lp)
            try:
                os.chmod(lp, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
            os.unlink(lp)
        if os.path.lexists(lp):
            raise OSError(f"Failed to remove file: {path}")
        return

    # Strip nested symlinks and NTFS junctions BEFORE shutil.rmtree so Python 3.10-3.11 never descends into targets.
    if sys.platform == "win32":
        _unlink_nested_reparse_points(path)

    def _on_rm_error(func: Any, p: str, _exc: Any) -> None:
        plp = _win_long_path(p)
        if sys.platform == "win32":
            _clear_win_readonly_attr(plp)
        try:
            st_cur = os.lstat(plp)
            new_mode = st_cur.st_mode | stat.S_IWUSR | stat.S_IRUSR
            if stat.S_ISDIR(st_cur.st_mode):
                new_mode |= stat.S_IXUSR
            os.chmod(plp, new_mode)
        except OSError:
            try:
                os.chmod(plp, stat.S_IRWXU)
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
        func(plp)

    target_arg: str | Path = lp if sys.platform == "win32" else path
    last_exc: OSError | None = None
    for attempt in range(3):
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(target_arg, onexc=_on_rm_error)
            else:
                shutil.rmtree(target_arg, onerror=_on_rm_error)
            last_exc = None
            break
        except FileNotFoundError:
            last_exc = None
            break
        except OSError as exc:
            last_exc = exc
            if attempt < 2:
                time.sleep(0.05 * (attempt + 1))

    if os.path.lexists(lp):
        raise OSError(f"Failed to remove path {path}: {last_exc or 'path still exists'}") from last_exc


def _remove_path(p: Path) -> None:
    """Safely remove a file, symlink, Windows junction, or directory."""
    _rmtree_safe(p)


def _extract_pid_from_temp_name(
    name: str,
    prefixes: tuple[str, ...],
    suffix: str = ".tmp",
    *,
    pid_from_end: bool = False,
) -> int | None:
    """Extract an embedded numeric PID from a known temp/staging directory name, if present."""
    for pref in sorted(prefixes, key=len, reverse=True):
        if not name.startswith(pref):
            continue
        if suffix and not name.endswith(suffix):
            continue
        middle = name[len(pref) : (len(name) - len(suffix)) if suffix else len(name)]
        tok = middle.rsplit(".", 1)[-1] if pid_from_end else middle.split(".", 1)[0]
        if tok.isdigit():
            try:
                return int(tok)
            except ValueError:
                return None
        return None
    return None


def _is_temp_dir_safe_to_remove(
    path: Path,
    pid: int | None,
    *,
    min_age_sec: float = _DEFAULT_TMP_MIN_AGE_SEC,
) -> bool:
    """Return True only when a temp/staging dir is not a link, has a dead PID, or exceeds the age floor."""
    if is_link_or_junction(path):
        return False
    if pid is not None:
        if pid == os.getpid() or pid_is_alive(pid):
            return False
        return True
    try:
        return (time.time() - path.stat().st_mtime) >= min_age_sec
    except OSError:
        return False


def _read_regular_file_bytes(path: Path) -> bytes:
    """Read bytes from a regular file without following symlinks or junctions."""
    if is_link_or_junction(path):
        raise ValueError(f"Refusing to follow symlink/junction: {path}")
    flags = os.O_RDONLY
    if sys.platform != "win32" and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing to read non-regular file: {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load_raw_v1_config_if_present(cfg_path: Path) -> tuple[bytes, dict[str, Any]] | None:
    """Return `(raw_bytes, parsed_dict)` when `cfg_path` holds a v1 config, else None."""
    if not os.path.lexists(str(cfg_path)) or is_link_or_junction(cfg_path) or not cfg_path.is_file():
        return None
    try:
        raw_bytes = _read_regular_file_bytes(cfg_path)
        if not raw_bytes.strip():
            return None
        parsed = json.loads(
            raw_bytes.decode("utf-8-sig"),
            parse_constant=_config_mod._reject_json_constant,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
        return None
    if isinstance(parsed, dict) and is_v1_config_dict(parsed):
        return raw_bytes, parsed
    return None


def _backup_raw_v1_config(cfg_path: Path, raw_bytes: bytes) -> Path:
    """Write a raw `.v1.bak` copy without following symlinks (mode 0o600 on POSIX)."""
    if is_link_or_junction(cfg_path):
        raise ValueError(f"Refusing to back up symlink/junction config path: {cfg_path}")
    bak_path = cfg_path.with_name(f"{cfg_path.name}.v1.bak")
    if is_link_or_junction(bak_path):
        raise ValueError(f"Refusing to overwrite symlink/junction backup path: {bak_path}")
    if os.path.lexists(str(bak_path)):
        try:
            existing = _read_regular_file_bytes(bak_path)
            if existing == raw_bytes:
                if sys.platform != "win32":
                    try:
                        os.chmod(bak_path, 0o600)
                    except OSError:
                        pass
                return bak_path
        except (OSError, ValueError):
            pass
    atomic_write_bytes(bak_path, raw_bytes, mode=0o600)
    return bak_path


_OLD_BACKUP_RE = re.compile(r"^\.(.+)\.old\.(\d+)\.[0-9a-fA-F]+\.tmp$")


def _parse_old_backup_name(name: str) -> str | None:
    """Return the original sibling name for a `_swap_dir_into_place` backup, else None."""
    m = _OLD_BACKUP_RE.fullmatch(name)
    if not m:
        return None
    orig = m.group(1)
    if not orig or orig in (".", "..") or "/" in orig or "\\" in orig or "\x00" in orig:
        return None
    return orig


def _old_backup_pid(name: str) -> int | None:
    """Return the numeric PID embedded in a `_swap_dir_into_place` backup name, else None."""
    m = _OLD_BACKUP_RE.fullmatch(name)
    if not m:
        return None
    try:
        return int(m.group(2))
    except ValueError:
        return None


def _dir_is_empty_stub(path: Path) -> bool:
    """Return True if `path` is a non-link directory containing zero entries."""
    if is_link_or_junction(path) or not path.is_dir():
        return False
    try:
        with os.scandir(str(path)) as it:
            return next(it, None) is None
    except OSError:
        return False


def _sweep_stale_tmp_dirs(parent: Path, prefix: str, suffix: str = ".tmp") -> None:
    """Sweep dead-PID sibling temporary directories left behind by crashed clones or copies."""
    if is_link_or_junction(parent) or not parent.is_dir():
        return
    try:
        entries = list(parent.iterdir())
    except OSError:
        return
    pid_from_end = prefix == ".pkg."
    old_groups: dict[str, list[Path]] = {}
    for cand in entries:
        orig_name = _parse_old_backup_name(cand.name)
        if orig_name is not None:
            if suffix == ".tmp" and prefix in (f".{orig_name}.", f".{orig_name}.old."):
                if not is_link_or_junction(cand):
                    old_groups.setdefault(orig_name, []).append(cand)
            continue
        pid = _extract_pid_from_temp_name(cand.name, (prefix,), suffix, pid_from_end=pid_from_end)
        if pid is None:
            continue
        if not _is_temp_dir_safe_to_remove(cand, pid):
            continue
        try:
            _rmtree_safe(cand)
        except OSError:
            pass

    for orig_name, backups in old_groups.items():
        dead_backups: list[tuple[int, str, Path]] = []
        skip_group = False
        for b in backups:
            b_pid = _old_backup_pid(b.name)
            if b_pid is None or b_pid == os.getpid() or pid_is_alive(b_pid):
                skip_group = True
                break
            try:
                mtime_ns = os.lstat(str(b)).st_mtime_ns
            except OSError:
                skip_group = True
                break
            dead_backups.append((mtime_ns, b.name, b))
        if skip_group or not dead_backups:
            continue
        dst = parent / orig_name
        if not os.path.lexists(str(dst)):
            if is_link_or_junction(parent):
                continue
            dead_backups.sort(key=lambda item: (item[0], item[1]), reverse=True)
            newest = dead_backups[0][2]
            if not is_link_or_junction(newest) and not os.path.lexists(str(dst)):
                try:
                    replace_with_retry(newest, dst)
                except OSError:
                    pass
            # Never delete older backups while recovering a missing destination.
            continue
        if _dir_is_empty_stub(dst):
            continue
        if is_link_or_junction(dst) and not dst.exists():
            continue
        for _mt, _nm, b in dead_backups:
            b_pid = _old_backup_pid(b.name)
            if not _is_temp_dir_safe_to_remove(b, b_pid):
                continue
            try:
                _rmtree_safe(b)
            except OSError:
                pass


def _create_ntfs_junction_win32(link_path: Path, target_path: Path) -> str:
    """Create an NTFS directory junction directly via Win32 FSCTL_SET_REPARSE_POINT; returns '' on success."""
    if sys.platform != "win32":
        return "not windows"
    import ctypes
    from ctypes import wintypes
    import struct

    link_s = _win_long_path(os.path.abspath(str(link_path)))
    tgt_raw = str(target_path.resolve() if target_path.exists() else os.path.abspath(str(target_path)))
    if is_unc_or_network_path(tgt_raw) or tgt_raw.startswith("\\\\?\\UNC\\"):
        return "refusing UNC or network junction target"
    if tgt_raw.startswith("\\\\?\\"):
        tgt_print = tgt_raw[4:]
        tgt_subst = "\\??\\" + tgt_print
    else:
        tgt_print = os.path.normpath(tgt_raw)
        tgt_subst = "\\??\\" + tgt_print

    subst_b = (tgt_subst + "\x00").encode("utf-16-le")
    print_b = (tgt_print + "\x00").encode("utf-16-le")
    subst_len = len(subst_b) - 2
    print_len = len(print_b) - 2
    path_buf = subst_b + print_b
    io_reparse_tag_mount_point = 0xA0000003
    reparse_data_len = 8 + len(path_buf)
    buf = struct.pack(
        "<LHHHHHH",
        io_reparse_tag_mount_point,
        reparse_data_len,
        0,
        0,
        subst_len,
        len(subst_b),
        print_len,
    ) + path_buf

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.DeviceIoControl.restype = wintypes.BOOL
    kernel32.DeviceIoControl.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    generic_write = 0x40000000
    open_existing = 3
    file_flag_open_reparse_point = 0x00200000
    file_flag_backup_semantics = 0x02000000
    fsctl_set_reparse_point = 0x000900A4
    invalid_handle = wintypes.HANDLE(-1).value

    created_dir = False
    if not os.path.lexists(link_s):
        try:
            os.mkdir(link_s)
            created_dir = True
        except OSError as exc:
            return sanitize_error_for_client(exc, max_len=200)

    handle = kernel32.CreateFileW(
        link_s,
        generic_write,
        0,
        None,
        open_existing,
        file_flag_open_reparse_point | file_flag_backup_semantics,
        None,
    )
    if handle == invalid_handle or not handle:
        err = ctypes.get_last_error()
        if created_dir:
            try:
                os.rmdir(link_s)
            except OSError:
                pass
        return f"CreateFileW failed (winerror={err})"

    try:
        bytes_ret = wintypes.DWORD(0)
        ok = kernel32.DeviceIoControl(
            handle,
            fsctl_set_reparse_point,
            buf,
            len(buf),
            None,
            0,
            ctypes.byref(bytes_ret),
            None,
        )
        if not ok:
            err = ctypes.get_last_error()
            if created_dir:
                kernel32.CloseHandle(handle)
                handle = None
                try:
                    os.rmdir(link_s)
                except OSError:
                    pass
            return f"DeviceIoControl(FSCTL_SET_REPARSE_POINT) failed (winerror={err})"
        return ""
    finally:
        if handle:
            kernel32.CloseHandle(handle)


def _create_dir_link(link_path: Path, target_path: Path) -> None:
    """Create a symlink (or NTFS junction on Windows without Developer Mode), replacing stale/mismatched links."""
    if is_link_or_junction(link_path.parent):
        raise RuntimeError(f"Refusing to create link inside symlink/junction parent: {link_path.parent}")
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
    junc_err = ""
    if sys.platform == "win32":
        junc_err = _create_ntfs_junction_win32(link_path, target_path)
        if not junc_err and is_link_or_junction(link_path):
            try:
                if not target_path.exists() or link_path.resolve() == target_path.resolve():
                    return
            except OSError:
                pass
            _remove_path(link_path)
            junc_err = "created junction did not resolve to target path"
    try:
        os.symlink(str(target_path), str(link_path), target_is_directory=True)
    except OSError as exc:
        detail = f" (NTFS junction error: {junc_err})" if junc_err else ""
        raise RuntimeError(
            f"Could not link {link_path} -> {target_path}: {exc}{detail}. "
            "On Windows, ensure the workspace is on an NTFS volume (or enable Developer Mode)."
        ) from exc


def _swap_dir_into_place(tmp: Path, dst: Path) -> None:
    """Atomically move `tmp` into `dst` with retry, preserving existing `dst` on failure."""
    if not os.path.lexists(str(dst)):
        replace_with_retry(tmp, dst)
        return
    if is_link_or_junction(dst) or not dst.is_dir():
        _rmtree_safe(dst)
        replace_with_retry(tmp, dst)
        return
    old = dst.parent / f".{dst.name}.old.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    _rmtree_safe(old)
    replace_with_retry(dst, old)
    try:
        replace_with_retry(tmp, dst)
    except BaseException:
        if not os.path.lexists(str(dst)) and os.path.lexists(str(old)):
            try:
                replace_with_retry(old, dst)
            except OSError:
                pass
        raise
    try:
        _rmtree_safe(old)
    except OSError:
        pass


def _hardlink_or_copy_tree(
    src: Path,
    dst: Path,
    *,
    stamp: str = "",
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
    log_cb: Callable[[str], None] | None = None,
) -> None:
    """Create a self-contained directory tree using CoW reflinks / same-FS hardlinks (fallback to copy)."""
    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError("Provisioning cancelled.")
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

    if is_link_or_junction(dst.parent):
        raise RuntimeError(f"Refusing to copy tree into symlink/junction parent: {dst.parent}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    _sweep_stale_tmp_dirs(dst.parent, f".{dst.name}.")
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.tmp"
    _rmtree_safe(tmp)

    same_fs = True
    try:
        same_fs = os.lstat(str(src)).st_dev == os.lstat(str(dst.parent)).st_dev
    except OSError:
        same_fs = True

    if not same_fs and log_cb is not None:
        try:
            free_gb = shutil.disk_usage(str(dst.parent)).free / (1024 ** 3)
            log_cb(
                f"[copy] Cross-filesystem copy into {dst.name} ({free_gb:.1f} GiB free on target volume); "
                "reflinks/hardlinks are unavailable."
            )
            if free_gb < 2.0:
                log_cb(f"[warn] Low free disk space ({free_gb:.1f} GiB) for cross-filesystem copy of {dst.name}.")
        except OSError:
            pass

    try:
        copied = False
        # Try strict CoW reflink first (--reflink=always fails fast on ext4), then hardlinks (-al) or cp -a
        if sys.platform != "win32" and shutil.which("cp"):
            cp_modes = (
                (["-a", "--reflink=always"], ["-al"])
                if same_fs
                else (["-a", "--reflink=always"], ["-a"])
            )
            for flags in cp_modes:
                if cancel_event is not None and cancel_event.is_set():
                    raise RuntimeError("Provisioning cancelled.")
                rc_cp = _run_maybe_streamed(
                    ["cp", *flags, str(src), str(tmp)],
                    check=False,
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                    stall_timeout_sec=120.0,
                    timeout_sec=600.0,
                )
                if rc_cp == 0 and tmp.is_dir():
                    copied = True
                    break
                _rmtree_safe(tmp)

        if not copied:
            # Pure-Python portable hardlink-with-copy fallback with cross-FS fast-path & cancellation
            file_count = [0]
            try_link = [same_fs]

            def _link_or_copy(s: str, d: str) -> None:
                if cancel_event is not None and cancel_event.is_set():
                    raise RuntimeError("Provisioning cancelled.")
                file_count[0] += 1
                if log_cb is not None and file_count[0] % 2000 == 0:
                    try:
                        log_cb(f"[copy] Copied {file_count[0]} files into {dst.name}...")
                    except Exception:
                        pass
                s_lp = _win_long_path(s)
                d_lp = _win_long_path(d)
                if try_link[0]:
                    try:
                        os.link(s_lp, d_lp)
                        return
                    except OSError as exc:
                        if getattr(exc, "errno", None) == 18:  # EXDEV
                            try_link[0] = False
                shutil.copy2(s_lp, d_lp)

            shutil.copytree(_win_long_path(src), _win_long_path(tmp), symlinks=True, copy_function=_link_or_copy)

        if stamp:
            atomic_write_text(tmp / _PACKAGES_STAMP_FILE, stamp + "\n")
        _swap_dir_into_place(tmp, dst)
    except BaseException:
        try:
            _rmtree_safe(tmp)
        except OSError:
            pass
        raise


def _bwrap_is_usable() -> tuple[bool, str]:
    """Run a cached functional Linux bubblewrap probe to catch blocked unprivileged user namespaces."""
    if not sys.platform.startswith("linux"):
        return False, f"unsupported platform {sys.platform}"
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return False, "bwrap not found in PATH"
    try:
        st = os.stat(bwrap)
        key = (bwrap, st.st_mtime_ns, st.st_size)
    except OSError:
        key = (bwrap, 0, 0)
    now_m = time.monotonic()
    with _BWRAP_PROBE_GUARD:
        cached = _BWRAP_PROBE_CACHE.get(key)
        if cached is not None and (now_m - cached[0]) < _BWRAP_PROBE_TTL_SEC:
            return cached[1]
    true_bin = "/bin/true" if Path("/bin/true").is_file() else (shutil.which("true") or "/bin/true")
    try:
        res = subprocess.run(
            [
                bwrap,
                "--unshare-all",
                "--ro-bind",
                "/",
                "/",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--",
                true_bin,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        if res.returncode == 0:
            result = (True, "")
        else:
            detail = sanitize_error_for_client((res.stderr or res.stdout or f"exit {res.returncode}").strip(), max_len=200)
            result = (False, detail or f"bwrap exited {res.returncode}")
    except subprocess.TimeoutExpired:
        result = (False, "bwrap functional probe timed out after 5s")
    except OSError as exc:
        result = (False, sanitize_error_for_client(exc, max_len=200))
    with _BWRAP_PROBE_GUARD:
        _BWRAP_PROBE_CACHE[key] = (time.monotonic(), result)
    return result


def _needs_self_contained_bwrap_checkout(cfg: FleetConfig) -> bool:
    """True on Linux/WSL2 when bubblewrap is usable and oma_sandbox is not explicitly 'off'."""
    if not sys.platform.startswith("linux"):
        return False
    mode = str(_sub_cfg(cfg).get("oma_sandbox") or "auto").strip().lower()
    if mode == "off":
        return False
    ok, _err = _bwrap_is_usable()
    return ok


def _sha256_file_short(path: Path) -> str:
    if is_link_or_junction(path) or not path.is_file():
        return ""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    except OSError:
        return ""


def _compute_fc_cache_key(fc_root: Path, want_fc_commit: str = "") -> str:
    """Key Mathlib cache validity on manifest + toolchain hashes (falling back to commit SHA if no manifest)."""
    mf_hash = _sha256_file_short(fc_root / "lake-manifest.json")
    tc_hash = _sha256_file_short(fc_root / "lean-toolchain")
    if mf_hash:
        return f"mf:{mf_hash}|tc:{tc_hash}"
    return f"rev:{want_fc_commit or ''}|tc:{tc_hash}"


def _mathlib_has_nonempty_olean(fc_dir: Path) -> bool:
    """Return True if Mathlib's built `Mathlib.olean` itself exists as a regular non-empty file."""
    olean_dir = fc_dir / ".lake" / "packages" / "mathlib" / ".lake" / "build" / "lib" / "lean"
    if is_link_or_junction(olean_dir) or not olean_dir.is_dir():
        return False
    sentinel = olean_dir / "Mathlib.olean"
    sent_lp = _win_long_path(sentinel)
    if not os.path.lexists(sent_lp) or is_link_or_junction(sentinel):
        return False
    try:
        st = os.lstat(sent_lp)
        return stat.S_ISREG(st.st_mode) and st.st_size > 0
    except OSError:
        return False


def _pkg_dir_has_lake_sentinel(pkg_dir: Path, sub_dir: str = "") -> bool:
    """Return True if a Lean package checkout has a Lake config file or declared subDir."""
    base = pkg_dir
    if sub_dir and ".." not in Path(sub_dir).parts and not Path(sub_dir).is_absolute():
        cand = pkg_dir / sub_dir
        if os.path.isdir(_win_long_path(cand)) and not is_link_or_junction(cand):
            base = cand
    for fname in ("lakefile.lean", "lakefile.toml"):
        fp = base / fname
        if os.path.isfile(_win_long_path(fp)) and not is_link_or_junction(fp):
            return True
    return False


def _manifest_sibling_packages_ok(fc_root: Path) -> bool:
    """Return True when git packages declared in `lake-manifest.json` exist with valid Lake sentinels."""
    manifest_p = fc_root / "lake-manifest.json"
    if is_link_or_junction(manifest_p) or not manifest_p.is_file():
        return True
    try:
        manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return False
    if not isinstance(manifest, dict):
        return False
    pkgs_dir = fc_root / ".lake" / "packages"
    pkgs_lp = _win_long_path(pkgs_dir)
    if is_link_or_junction(pkgs_dir) or not os.path.isdir(pkgs_lp):
        return False
    for pkg in manifest.get("packages") or []:
        if not isinstance(pkg, dict) or pkg.get("type") != "git":
            continue
        name = str(pkg.get("name") or "").strip()
        if not name or name.startswith(".") or not _SAFE_PKG_NAME_RE.match(name):
            continue
        pd = pkgs_dir / name
        if is_link_or_junction(pd) or not os.path.isdir(_win_long_path(pd)):
            return False
        sub_dir = str(pkg.get("subDir") or "").strip()
        if not _pkg_dir_has_lake_sentinel(pd, sub_dir=sub_dir):
            return False
    return True


def invalidate_readiness_cache(ws_root: Path | None = None) -> None:
    """Clear cached `inspect_workspace_readiness()` results after mutations."""
    with _READINESS_CACHE_GUARD:
        if ws_root is None:
            _READINESS_CACHE.clear()
        else:
            key = os.path.normcase(os.path.normpath(str(ws_root)))
            _READINESS_CACHE.pop(key, None)


def _packages_link_is_valid(
    fc_dir: Path,
    shared_pkgs: Path,
    *,
    self_contained: bool,
    require_mathlib_olean: bool = False,
    shared_mathlib_ok: bool = False,
) -> bool:
    pkgs = fc_dir / ".lake" / "packages"
    if not os.path.lexists(_win_long_path(pkgs)):
        return False
    if self_contained:
        if is_link_or_junction(pkgs) or not pkgs.is_dir():
            return False
    else:
        if not pkgs.exists():
            return False
        try:
            if pkgs.resolve() != shared_pkgs.resolve():
                return False
        except OSError:
            return False
        if require_mathlib_olean and shared_mathlib_ok:
            return True
    if require_mathlib_olean:
        return _mathlib_has_nonempty_olean(fc_dir)
    return (pkgs / "mathlib").is_dir()


def _compute_packages_stamp(fc_root: Path, want_fc_commit: str) -> str:
    cache_key = _compute_fc_cache_key(fc_root, want_fc_commit)
    parts = [cache_key, str(fc_root.resolve())]
    stamp_p = fc_root / ".lake" / _CACHE_STAMP_FILE
    cache_rec = ""
    if not is_link_or_junction(stamp_p) and stamp_p.is_file():
        try:
            cache_rec = stamp_p.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            cache_rec = ""
    parts.append(f"cache:{cache_rec}")
    parts.append(f"olean:{1 if _mathlib_has_nonempty_olean(fc_root) else 0}")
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


def _resolve_git_dir(repo: Path, *, boundary_root: Path | None = None) -> Path | None:
    return resolve_git_dir_confined(repo, boundary_root=boundary_root)


def _repo_is_shallow(repo: Path, *, boundary_root: Path | None = None) -> bool:
    """Return True if `repo` (or its worktree common git dir) is a shallow clone."""
    gdir = _resolve_git_dir(repo, boundary_root=boundary_root)
    if gdir is None:
        return False
    if (gdir / "shallow").is_file() and not is_link_or_junction(gdir / "shallow"):
        return True
    cdir_fn = getattr(_config_mod, "_resolve_git_common_dir_confined", None)
    if callable(cdir_fn):
        cdir = cdir_fn(gdir, boundary_root=boundary_root)
        if cdir is not None and cdir != gdir:
            shallow_f = cdir / "shallow"
            return shallow_f.is_file() and not is_link_or_junction(shallow_f)
    return False


_STATIC_GIT_LOCK_RELS: tuple[str, ...] = (
    "index.lock",
    "HEAD.lock",
    "shallow.lock",
    "packed-refs.lock",
    "packed-refs.new",
    "config.lock",
    "info/sparse-checkout.lock",
    "info/exclude.lock",
)
_GIT_LOCK_GLOBS: tuple[str, ...] = (
    "refs/remotes/upstream/*.lock",
    "refs/oma/**/*.lock",
    "worktrees/*/*.lock",
    "worktrees/*/info/*.lock",
)


def _stale_git_lock_age_sec(cfg: FleetConfig | None = None) -> float:
    """Return a conservative minimum age for PID-less `.git/*.lock` files above `send_watchdog_sec`."""
    wd = 300.0
    if cfg is not None:
        raw_wd = _sub_cfg(cfg).get("send_watchdog_sec", 300)
        try:
            wd_f = float(raw_wd)
            if wd_f > 0:
                wd = wd_f
        except (TypeError, ValueError):
            pass
    return max(_DEFAULT_GIT_LOCK_MIN_AGE_SEC, wd * 2.0 + 120.0)


def _is_send_lock_live(cfg: FleetConfig) -> bool:
    """Return True if `claims/send.lock` is held by a live owner or is freshly created."""
    sl = cfg.paths.send_lock
    if not os.path.lexists(str(sl)):
        return False
    if is_link_or_junction(sl) or not sl.is_file():
        return True
    try:
        st = sl.stat()
        raw = sl.read_text(encoding="utf-8", errors="replace").strip()
        if raw.startswith("{"):
            meta = json.loads(raw)
            if isinstance(meta, dict) and meta.get("pid"):
                return bool(lock_owner_is_alive(meta))
        return (time.time() - st.st_mtime) <= 30.0
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        try:
            return (time.time() - sl.stat().st_mtime) <= 30.0
        except OSError:
            return False


def _has_live_batch_lock(oma_dir: Path, *, cfg: FleetConfig | None = None) -> bool:
    if cfg is not None:
        try:
            from .lean_ops import checkout_sync_lock_path

            with file_lock(checkout_sync_lock_path(cfg, oma_dir), nonblocking=True) as idle:
                if not idle:
                    return True
        except Exception:
            pass
    bdir = oma_dir / ".oma" / "batch"
    return _oma_batch_lock_is_live(bdir / "lock") or _oma_batch_lock_is_live(bdir / "send.lock")


def _has_active_compile_slots(cfg: FleetConfig) -> bool:
    """Read-only check for live `claims/compile_slots/slot_*.lock` holders without spawning host probes."""
    slots_dir = cfg.paths.slots_dir
    if not slots_dir.is_dir() or is_link_or_junction(slots_dir):
        return False
    now = time.time()
    try:
        entries = list(slots_dir.glob("slot_*.lock"))
    except OSError:
        return False
    for p in entries:
        if is_link_or_junction(p):
            continue
        try:
            raw = p.read_text(encoding="utf-8", errors="replace").strip()
            if raw.startswith("{"):
                meta = json.loads(raw)
                if isinstance(meta, dict):
                    if meta.get("pid") and lock_owner_is_alive(meta):
                        return True
                    continue
            if (now - p.stat().st_mtime) <= 30.0:
                return True
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            try:
                if (now - p.stat().st_mtime) <= 30.0:
                    return True
            except OSError:
                continue
    return False


def _clear_stale_git_locks(
    repo: Path,
    *,
    max_age_sec: float = _DEFAULT_GIT_LOCK_MIN_AGE_SEC,
    force_static: bool = False,
    boundary_root: Path | None = None,
) -> list[str]:
    """Remove stale `.git/*.lock` files via the shared confined lock cleaner."""
    del force_static
    return clean_stale_git_locks(
        repo,
        boundary_root=boundary_root,
        stale_sec=max_age_sec,
        include_common_dir=True,
    )


def inspect_workspace_readiness(cfg: FleetConfig) -> dict[str, Any]:
    """Pure-filesystem single source of truth for workspace, worktree, Mathlib, and bwrap readiness."""
    has_config = cfg.config_path.is_file()
    is_local_backend = backend_uses_local_compute(cfg)
    ws_root = cfg.paths.root
    cache_key_ws = os.path.normcase(os.path.normpath(str(ws_root)))
    try:
        cst = cfg.config_path.stat() if has_config else None
        cfg_sig = (cst.st_mtime_ns, cst.st_size) if cst is not None else (0, 0)
    except OSError:
        cfg_sig = (0, 0)
    now_m = time.monotonic()
    with _READINESS_CACHE_GUARD:
        cached = _READINESS_CACHE.get(cache_key_ws)
        if (
            cached is not None
            and (now_m - cached[0]) < _READINESS_CACHE_TTL_SEC
            and cached[1] == cfg_sig
            and cached[2] == is_local_backend
        ):
            return {
                **cached[3],
                "ready_workers": list(cached[3]["ready_workers"]),
                "missing_workers": list(cached[3]["missing_workers"]),
                "ready_submitters": list(cached[3]["ready_submitters"]),
                "missing_submitters": list(cached[3]["missing_submitters"]),
                "bwrap_incompatible_submitters": list(cached[3]["bwrap_incompatible_submitters"]),
            }

    oma_present = (
        _resolve_git_dir(cfg.paths.oma_root, boundary_root=ws_root) is not None
        and (cfg.paths.oma_root / "tools" / "oma.sh").is_file()
    )
    fc_present = _resolve_git_dir(cfg.paths.fc_root, boundary_root=ws_root) is not None
    want_fc = _read_pinned_fc_commit(cfg.paths.oma_root) if oma_present else ""
    cache_key = _compute_fc_cache_key(cfg.paths.fc_root, want_fc) if fc_present else ""
    mathlib_present = fc_present and _mathlib_cache_is_warm(cfg.paths.fc_root, cache_key)
    shared_pkgs = cfg.paths.fc_root / ".lake" / "packages"
    bwrap_needed = _needs_self_contained_bwrap_checkout(cfg)

    ready_workers: list[str] = []
    missing_workers: list[str] = []
    for w in cfg.worker_names:
        w_oma = cfg.paths.worker_oma(w)
        w_fc = cfg.paths.worker_fc(w)
        oma_ok = (
            _resolve_git_dir(w_oma, boundary_root=ws_root) is not None
            and (w_oma / "tools" / "oma.sh").is_file()
        )
        fc_ok = (not is_local_backend) or (
            _resolve_git_dir(w_fc, boundary_root=ws_root) is not None
            and mathlib_present
            and _packages_link_is_valid(
                w_fc,
                shared_pkgs,
                self_contained=False,
                require_mathlib_olean=True,
                shared_mathlib_ok=mathlib_present,
            )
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
        s_oma_ok = (
            _resolve_git_dir(s_oma, boundary_root=ws_root) is not None
            and (s_oma / "tools" / "oma.sh").is_file()
        )
        s_fc_git_ok = _resolve_git_dir(s_fc, boundary_root=ws_root) is not None
        s_mathlib_ok = (not is_local_backend) or (
            mathlib_present
            and _packages_link_is_valid(
                s_fc,
                shared_pkgs,
                self_contained=bwrap_needed,
                require_mathlib_olean=True,
                shared_mathlib_ok=mathlib_present,
            )
        )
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
    result = {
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
    if ws_root.is_dir():
        with _READINESS_CACHE_GUARD:
            _READINESS_CACHE[cache_key_ws] = (time.monotonic(), cfg_sig, is_local_backend, result)
    return {
        **result,
        "ready_workers": list(ready_workers),
        "missing_workers": list(missing_workers),
        "ready_submitters": list(ready_submitters),
        "missing_submitters": list(missing_submitters),
        "bwrap_incompatible_submitters": list(bwrap_incompatible_submitters),
    }


def _github_repo_slug(url: str) -> str | None:
    """Parse exact GitHub HTTPS/SSH/SCP URL into lowercase `owner/repo`, rejecting non-github hosts."""
    s = str(url or "").strip()
    if not s:
        return None
    owner_repo = ""
    if s.startswith("https://") or s.startswith("ssh://"):
        try:
            parsed = urllib.parse.urlparse(s)
        except ValueError:
            return None
        host = (parsed.hostname or "").lower()
        if host != "github.com":
            return None
        if parsed.scheme == "https" and parsed.netloc.lower() != "github.com":
            return None
        if parsed.port is not None and parsed.scheme == "https" and parsed.port != 443:
            return None
        owner_repo = parsed.path.lstrip("/")
    else:
        m = re.fullmatch(r"(?:[^@/\s:]+@)?github\.com:([^/\s]+/[^/\s]+?)(?:\.git)?/?", s, re.I)
        if not m:
            return None
        owner_repo = m.group(1)
    owner_repo = owner_repo.rstrip("/")
    if owner_repo.lower().endswith(".git"):
        owner_repo = owner_repo[:-4]
    parts = owner_repo.split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None
    return f"{parts[0].lower()}/{parts[1].lower()}"


def _is_github_https_url(url: str) -> bool:
    """Return True iff `url` is a strict `https://github.com/...` URL (no embedded userinfo or custom port)."""
    s = str(url or "").strip()
    if not s.startswith("https://"):
        return False
    try:
        parsed = urllib.parse.urlparse(s)
    except ValueError:
        return False
    return (
        parsed.scheme == "https"
        and parsed.netloc.lower() == "github.com"
        and parsed.path.startswith("/")
        and len(parsed.path) > 1
    )


def _plain_git_env(cfg: FleetConfig | None, *, base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a git/elan subprocess environment stripped of injected GitHub auth tokens and git trace vars."""
    if base_env is not None:
        env = dict(base_env)
    elif cfg is not None:
        env = cfg.resolve_elan_env()
    else:
        env = os.environ.copy()
    for k in list(env.keys()):
        ku = k.upper()
        if ku == "GIT_CONFIG_COUNT" or ku.startswith("GIT_CONFIG_KEY_") or ku.startswith("GIT_CONFIG_VALUE_"):
            env.pop(k, None)
    _strip_git_trace_env(env)
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    return env


def _read_pinned_fc_commit(oma_root: Path) -> str:
    data_dir = oma_root / "data"
    cat = data_dir / "catalog.json"
    if is_link_or_junction(data_dir) or is_link_or_junction(cat) or not cat.is_file():
        return ""
    cache_key = os.path.normcase(os.path.normpath(str(cat)))
    try:
        st = cat.stat()
        stat_sig = (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        return ""
    with _PINNED_FC_CACHE_GUARD:
        cached = _PINNED_FC_CACHE.get(cache_key)
        if cached is not None and cached[0] == stat_sig:
            return cached[1]
    result = ""
    try:
        raw = json.loads(cat.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            meta = raw.get("meta")
            if isinstance(meta, dict):
                val = str(meta.get("upstreamCommit") or "").strip()
                if val:
                    result = validate_git_sha(val)
    except Exception:
        return ""
    with _PINNED_FC_CACHE_GUARD:
        _PINNED_FC_CACHE[cache_key] = (stat_sig, result)
    return result


def _read_git_ref_fast(repo: Path, ref: str, *, boundary_root: Path | None = None) -> str:
    """Read detached HEAD, loose ref, packed-refs, or FETCH_HEAD directly from `.git` without spawning git."""
    if ref not in ("HEAD", "FETCH_HEAD", "refs/remotes/upstream/main", "refs/remotes/origin/main"):
        return ""
    gdir = _resolve_git_dir(repo, boundary_root=boundary_root)
    if gdir is None:
        return ""
    cdir_fn = getattr(_config_mod, "_resolve_git_common_dir_confined", None)
    cdir = cdir_fn(gdir, boundary_root=boundary_root) if callable(cdir_fn) else gdir
    if cdir is None:
        cdir = gdir

    sha_re = re.compile(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?")

    def _read_hex(p: Path) -> str:
        if is_link_or_junction(p) or not p.is_file():
            return ""
        try:
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 256:
                return ""
            val = p.read_text(encoding="utf-8", errors="replace").strip()
            if sha_re.fullmatch(val):
                return val
        except OSError:
            return ""
        return ""

    def _read_packed_ref(target_ref: str) -> str:
        pf = cdir / "packed-refs"
        if is_link_or_junction(pf) or not pf.is_file():
            return ""
        try:
            st = os.lstat(pf)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
                return ""
            for raw_ln in pf.read_text(encoding="utf-8", errors="replace").splitlines():
                if not raw_ln or raw_ln.startswith("#") or raw_ln.startswith("^"):
                    continue
                parts = raw_ln.split(" ", 1)
                if len(parts) == 2 and parts[1].strip() == target_ref and sha_re.fullmatch(parts[0].strip()):
                    return parts[0].strip()
        except OSError:
            return ""
        return ""

    if ref == "FETCH_HEAD":
        fh = gdir / "FETCH_HEAD"
        if is_link_or_junction(fh) or not fh.is_file():
            return ""
        try:
            st = os.lstat(fh)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 65536:
                return ""
            first = fh.read_text(encoding="utf-8", errors="replace").splitlines()
            if first:
                tok = first[0].split("\t", 1)[0].strip()
                if sha_re.fullmatch(tok):
                    return tok
        except OSError:
            return ""
        return ""

    if ref == "HEAD":
        head_f = gdir / "HEAD"
        if is_link_or_junction(head_f) or not head_f.is_file():
            return ""
        try:
            txt = head_f.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return ""
        if sha_re.fullmatch(txt):
            return txt
        if txt.startswith("ref:"):
            sym = txt[4:].strip()
            if sym.startswith("refs/") and ".." not in sym and "\\" not in sym:
                return _read_hex(cdir / sym) or _read_packed_ref(sym)
        return ""
    return _read_hex(cdir / ref) or _read_packed_ref(ref)


def _read_git_origin_url_fast(repo: Path, *, boundary_root: Path | None = None) -> str:
    """Read a simple `[remote \"origin\"] url = ...` from confined `.git/config`, returning '' on includes/complex configs."""
    gdir = _resolve_git_dir(repo, boundary_root=boundary_root)
    if gdir is None:
        return ""
    cdir_fn = getattr(_config_mod, "_resolve_git_common_dir_confined", None)
    cdir = cdir_fn(gdir, boundary_root=boundary_root) if callable(cdir_fn) else gdir
    if cdir is None:
        cdir = gdir
    cfg_f = cdir / "config"
    if is_link_or_junction(cfg_f) or not cfg_f.is_file():
        return ""
    try:
        st = os.lstat(cfg_f)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 262144:
            return ""
        txt = cfg_f.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    in_origin = False
    found_url = ""
    for raw in txt.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            hdr = line[1:-1].strip()
            hdr_low = hdr.lower()
            if hdr_low.startswith("include"):
                return ""
            in_origin = bool(re.fullmatch(r'remote\s+"origin"', hdr))
            continue
        if in_origin and "=" in line:
            k, v = line.split("=", 1)
            if k.strip().lower() == "url":
                val = v.strip()
                if val and not found_url:
                    found_url = val
                else:
                    return ""
    return found_url


def _git_rev_parse(
    git_bin: str,
    repo: Path,
    ref: str = "HEAD",
    *,
    boundary_root: Path | None = None,
) -> str:
    if not os.path.lexists(str(repo / ".git")):
        return ""
    if boundary_root is not None:
        gdir = _resolve_git_dir(repo, boundary_root=boundary_root)
        if gdir is None:
            return ""
        cdir_fn = getattr(_config_mod, "_resolve_git_common_dir_confined", None)
        if callable(cdir_fn) and cdir_fn(gdir, boundary_root=boundary_root) is None:
            return ""
    fast = _read_git_ref_fast(repo, ref, boundary_root=boundary_root)
    if fast:
        return fast
    res, err = _doctor_probe_run([git_bin, *_git_win_flags(), "-C", str(repo), "rev-parse", ref], timeout=5)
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


def _has_link_under_root(path: Path, root: Path) -> bool:
    """Return True if `path` or any directory component from `root` down to `path` is a symlink/junction."""
    if is_link_or_junction(root):
        return True
    try:
        root_res = root.resolve()
        rel = path.relative_to(root)
    except (OSError, ValueError):
        return True
    cur = root
    for part in rel.parts:
        cur = cur / part
        if is_link_or_junction(cur):
            return True
    try:
        cur.resolve().relative_to(root_res)
    except (OSError, ValueError):
        return True
    return False


_ASSET_MANIFEST_SCHEMA_VERSION = 1
_ASSET_MANIFEST_REL = Path("claims") / "asset_manifest.json"


def _load_asset_manifest(manifest_path: Path, ws_root: Path) -> tuple[dict[str, str], bool]:
    """Load SHA-256 manifest of unmodified shipped workspace assets.

    Returns `(files_map, needs_rewrite)` and emits warnings to stderr on I/O or schema errors.
    """
    if not manifest_path.exists():
        return {}, False
    try:
        if not manifest_path.is_file():
            print(
                f"[lts-fleet] warning: workspace asset manifest is not a regular file: {manifest_path}",
                file=sys.stderr,
            )
            return {}, False
        parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError) as exc:
        print(
            f"[lts-fleet] warning: could not read workspace asset manifest {manifest_path}: {exc}",
            file=sys.stderr,
        )
        return {}, True
    if not isinstance(parsed, dict) or not isinstance(parsed.get("files"), dict):
        print(
            f"[lts-fleet] warning: invalid workspace asset manifest schema in {manifest_path}; resetting.",
            file=sys.stderr,
        )
        return {}, True
    files_map: dict[str, str] = {}
    for k, v in parsed["files"].items():
        if isinstance(k, str) and isinstance(v, str) and k and v:
            files_map[k] = v.lower()
    return files_map, False


def _materialize_workspace_assets(
    cfg: FleetConfig,
    *,
    force_refresh: bool = False,
    errors_out: list[str] | None = None,
) -> None:
    """Ensure prompts/, docs/, and extras/ exist and upgrade unmodified shipped assets via SHA-256 manifest."""
    src_root = _resolve_bundled_asset_root()
    if src_root is None:
        msg = "Bundled workspace assets directory could not be located."
        if errors_out is not None:
            errors_out.append(msg)
        return
    if src_root.resolve() == cfg.paths.root.resolve():
        return
    ws_root = cfg.paths.root
    if is_link_or_junction(ws_root):
        msg = f"Refusing to refresh assets in symlink/junction workspace: {ws_root}"
        if errors_out is not None:
            errors_out.append(msg)
        return
    ws_res = ws_root.resolve()
    manifest_path = ws_root / _ASSET_MANIFEST_REL
    manifest_safe = not _has_link_under_root(manifest_path, ws_root)
    if manifest_safe:
        prev_manifest, manifest_dirty = _load_asset_manifest(manifest_path, ws_root)
    else:
        print(
            f"[lts-fleet] warning: skipping workspace asset manifest through symlink/junction: {manifest_path}",
            file=sys.stderr,
        )
        prev_manifest, manifest_dirty = {}, False
    next_manifest = dict(prev_manifest)

    text_exts = {".md", ".ps1", ".sh", ".txt", ".json"}

    def _drift_hash(data: bytes, suffix: str) -> str:
        if suffix.lower() in text_exts:
            norm = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
            return hashlib.sha256(norm).hexdigest()
        return hashlib.sha256(data).hexdigest()

    for folder in ("prompts", "docs", "extras"):
        sdir = src_root / folder
        ddir = ws_root / folder
        if not sdir.is_dir():
            continue
        if is_link_or_junction(ddir):
            print(
                f"[lts-fleet] warning: skipping workspace asset directory symlink/junction: {ddir}",
                file=sys.stderr,
            )
            continue
        for src_file in sorted(sdir.rglob("*")):
            if is_link_or_junction(src_file) or not src_file.is_file():
                continue
            rel = src_file.relative_to(sdir)
            rel_key = f"{folder}/{rel.as_posix()}"
            if rel_key.startswith("docs/assets/") or rel_key.startswith("prompts/ready/"):
                continue
            dst_file = ddir / rel
            if _has_link_under_root(dst_file, ws_root):
                print(
                    f"[lts-fleet] warning: skipping workspace asset through symlink/junction: {rel_key}",
                    file=sys.stderr,
                )
                continue
            try:
                dst_file.parent.resolve().relative_to(ws_res)
            except (OSError, ValueError) as exc:
                print(
                    f"[lts-fleet] warning: skipping workspace asset outside root ({rel_key}): {exc}",
                    file=sys.stderr,
                )
                continue
            try:
                bundled_data = src_file.read_bytes()
            except OSError as exc:
                print(
                    f"[lts-fleet] warning: could not read bundled asset {rel_key}: {exc}",
                    file=sys.stderr,
                )
                continue
            if not bundled_data:
                continue
            bundled_sha = _drift_hash(bundled_data, src_file.suffix)

            write_asset = False
            if not dst_file.exists():
                write_asset = True
            elif force_refresh:
                if not dst_file.is_file():
                    print(
                        f"[lts-fleet] warning: cannot overwrite non-file workspace asset {rel_key}",
                        file=sys.stderr,
                    )
                    continue
                # Preserve Cargo-Pack-managed docs and migrate local sections rather than downgrading
                pack_refresh_bytes: bytes | None = None
                try:
                    from .cargo_pack import (
                        DOC_APPLY_MAP,
                        LOCAL_ADDENDUM_MAP,
                        _append_sections_to_local_addendum,
                        _extract_custom_markdown_sections,
                        ensure_local_doc_addenda,
                        is_cargo_pack_managed_doc,
                    )

                    rev_doc_map = {v: k for k, v in DOC_APPLY_MAP.items()}
                    pack_rel = rev_doc_map.get(rel_key)
                    if pack_rel:
                        cur_raw = dst_file.read_bytes()
                        cur_sha_f = _drift_hash(cur_raw, dst_file.suffix)
                        if is_cargo_pack_managed_doc(ws_root, rel_key, cur_sha_f):
                            pack_copy = ws_root / "pack" / pack_rel
                            if (
                                pack_copy.is_file()
                                and not _has_link_under_root(pack_copy, ws_root)
                            ):
                                pack_refresh_bytes = pack_copy.read_bytes()
                                base_texts = [
                                    bundled_data.decode("utf-8", errors="replace"),
                                    pack_refresh_bytes.decode("utf-8", errors="replace"),
                                ]
                                custom_secs = _extract_custom_markdown_sections(
                                    cur_raw.decode("utf-8", errors="replace"),
                                    base_texts,
                                    pack_refresh_bytes.decode("utf-8", errors="replace"),
                                )
                                local_rel = LOCAL_ADDENDUM_MAP.get(rel_key, "")
                                if custom_secs and local_rel:
                                    local_p = ws_root / local_rel
                                    if _has_link_under_root(local_p, ws_root):
                                        raise ValueError(
                                            f"Refusing to migrate local sections through symlink/junction: {local_rel}"
                                        )
                                    if local_p.exists() and not local_p.is_file():
                                        raise ValueError(
                                            f"Local addendum path is not a regular file: {local_rel}"
                                        )
                                    ensure_local_doc_addenda(ws_root)
                                    _append_sections_to_local_addendum(ws_root, local_rel, custom_secs)
                except Exception as exc:
                    msg = f"could not check/migrate Cargo Pack doc {rel_key}: {exc}"
                    if errors_out is not None:
                        errors_out.append(msg)
                    print(f"[lts-fleet] warning: {msg}", file=sys.stderr)
                    continue
                if pack_refresh_bytes is not None:
                    bundled_data = pack_refresh_bytes
                    bundled_sha = _drift_hash(bundled_data, src_file.suffix)
                write_asset = True
            else:
                if not dst_file.is_file():
                    print(
                        f"[lts-fleet] warning: skipping non-file workspace asset {rel_key}",
                        file=sys.stderr,
                    )
                    continue
                try:
                    current_data = dst_file.read_bytes()
                except OSError as exc:
                    print(
                        f"[lts-fleet] warning: could not read workspace asset {rel_key}: {exc}",
                        file=sys.stderr,
                    )
                    continue
                if len(current_data) == 0:
                    write_asset = True
                else:
                    current_raw_sha = hashlib.sha256(current_data).hexdigest()
                    current_sha = _drift_hash(current_data, dst_file.suffix)
                    if current_sha == bundled_sha:
                        next_manifest[rel_key] = bundled_sha
                    else:
                        try:
                            from .cargo_pack import is_cargo_pack_managed_doc

                            pack_managed = is_cargo_pack_managed_doc(ws_root, rel_key, current_sha)
                        except Exception:
                            pack_managed = False
                        if pack_managed:
                            continue
                        prev_sha = prev_manifest.get(rel_key)
                        if prev_sha is not None and (current_sha == prev_sha or current_raw_sha == prev_sha):
                            write_asset = True
                        else:
                            print(
                                f"[lts-fleet] warning: keeping customized workspace asset {rel_key}; "
                                "pass --refresh-assets to overwrite.",
                                file=sys.stderr,
                            )

            if write_asset:
                try:
                    atomic_write_bytes(dst_file, bundled_data)
                except OSError as exc:
                    msg = f"could not write workspace asset {rel_key}: {exc}"
                    if errors_out is not None:
                        errors_out.append(msg)
                    print(f"[lts-fleet] warning: {msg}", file=sys.stderr)
                    continue
                next_manifest[rel_key] = bundled_sha

    if manifest_safe and (manifest_dirty or next_manifest != prev_manifest):
        try:
            if _has_link_under_root(manifest_path, ws_root):
                print(
                    f"[lts-fleet] warning: refusing to write workspace asset manifest through symlink/junction: {manifest_path}",
                    file=sys.stderr,
                )
            else:
                manifest_path.parent.resolve().relative_to(ws_res)
                payload = {
                    "schema_version": _ASSET_MANIFEST_SCHEMA_VERSION,
                    "files": dict(sorted(next_manifest.items())),
                }
                atomic_write_text(
                    manifest_path,
                    json.dumps(payload, indent=2, sort_keys=True) + "\n",
                )
        except (OSError, ValueError) as exc:
            print(
                f"[lts-fleet] warning: could not write workspace asset manifest {manifest_path}: {exc}",
                file=sys.stderr,
            )

    try:
        from .cargo_pack import ensure_local_doc_addenda

        ensure_local_doc_addenda(ws_root)
    except Exception as exc:
        msg = f"could not ensure local doc addenda: {exc}"
        if errors_out is not None:
            errors_out.append(msg)
        print(f"[lts-fleet] warning: {msg}", file=sys.stderr)


def _insert_after_h1(template: str, header: str) -> str:
    if template.startswith("# "):
        first_nl = template.find("\n")
        if first_nl != -1:
            return template[: first_nl + 1] + "\n" + header + template[first_nl + 1 :].lstrip("\n")
        return template + "\n\n" + header
    return header + "\n" + template


def _load_prompt_template(cfg: FleetConfig, name: str) -> str:
    local_prompts = cfg.paths.root / "prompts"
    bundled_root = _resolve_bundled_asset_root()
    bundled_prompts = (bundled_root / "prompts") if bundled_root is not None else None
    for base in (local_prompts, bundled_prompts):
        if base is not None:
            cand = base / name
            if base == local_prompts and _has_link_under_root(cand, cfg.paths.root):
                continue
            if not is_link_or_junction(cand) and cand.is_file():
                return cand.read_text(encoding="utf-8", errors="replace")
    raise FileNotFoundError(
        f"Prompt template '{name}' not found under {local_prompts} or installed package assets."
    )


def _render_solver_prompt(
    cfg: FleetConfig,
    solver_tpl: str,
    worker: str,
    *,
    workers: list[str],
    lease_note: str,
) -> str:
    pool = cfg.worker_pool(worker) or {}
    pool_name = str(pool.get("name") or "default")
    harness = str(pool.get("harness") or cfg.worker_harness(worker) or "generic-mcp")
    model = str(pool.get("model") or "default")
    effort = str(pool.get("effort") or "default")
    tier = str(pool.get("tier") or cfg.worker_tier(worker) or "any")
    ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    claim_warn = ov_cfg.get("claim_warn_minutes", 20)

    rendered = solver_tpl.replace(
        " (replace `<WORKER_ID>` with your assigned letter, e.g. `a`, `b`, `c`, `d`)",
        "",
    )
    rendered = rendered.replace("<WORKER_ID>", worker)
    agy_note = (
        f"\n> **Antigravity Execution Discipline:** Prioritize writing and compiling Lean 4 proofs over web browsing. "
        f"Do NOT call `search_web` during routine screening or before trying Lean — use at most 1 quick `search_web` "
        f"call ONLY to verify a specific citation for a likely solved-elsewhere theorem. Once you claim a target, "
        f"stage it and run at least 1 `fleet_compile` attempt on real Lean code before releasing (skip obvious "
        f"unsolved walls during `fleet_next_targets` without claiming)."
        if harness == "antigravity"
        else ""
    )
    header = (
        f"<!-- Generated by `lts-fleet prompts` for worker `{worker}` (pool `{pool_name}`, harness `{harness}`) -->\n"
        f"> **Ready-to-paste prompt for Solver `{worker}`** | Workspace: `{cfg.paths.root}` | "
        f"Mode: `{cfg.aggressiveness}` | Fleet: `{len(workers)}` worker(s)\n"
        f"> **Pool Assignment:** Pool `{pool_name}` | Harness: `{harness}` | Model: `{model}` | "
        f"Effort: `{effort}` | Tier: `{tier}` | Claim warn: `{claim_warn}m`\n"
        f"> **MCP Workflow:** Prefer attached `lts-fleet` MCP tools (`lts-fleet mcp`: "
        f"`fleet_next_targets` (check `kind='tree'` for nearly-finished trees & open rescues first, "
        f"then `kind='root'` fallback), `fleet_claim`, `fleet_stage`, `fleet_compile`, `fleet_handoff`, "
        f"`fleet_release` (with `rescue=True`), `fleet_inline`) in `{harness}` when available, or run the equivalent "
        f"`lts-fleet` CLI commands directly."
        f"{agy_note}"
        f"{lease_note}\n"
    )
    return _insert_after_h1(rendered, header)


def _render_overseer_prompt(cfg: FleetConfig, overseer_tpl: str) -> str:
    workers = list(cfg.worker_names)
    active_harnesses = list(cfg.active_harnesses())
    pools = list(cfg.pools)
    pools_summary = ", ".join(
        f"`{p.get('name', 'default')}` ({p.get('harness', 'generic-mcp')}/{p.get('model', 'default')}, "
        f"effort=`{str(p.get('effort') or 'default')}`, tier=`{p.get('tier', 'any')}`, "
        f"workers=`{','.join(p.get('worker_names', []))}`)"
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
    return _insert_after_h1(overseer_tpl, overseer_header)


def _render_harness_overseer_prompt(cfg: FleetConfig, overseer_tpl: str, harness: str) -> str:
    from .harnesses.dispatch import _resolve_overseer_model_effort

    ov_model, ov_effort = _resolve_overseer_model_effort(cfg, harness)
    active_harnesses = list(cfg.active_harnesses())
    pools = list(cfg.pools)
    h_pools = [p for p in pools if str(p.get("harness") or "generic-mcp").strip().lower() == harness]
    h_workers = [w for p in h_pools for w in p.get("worker_names", [])]
    other_harnesses = [oh for oh in active_harnesses if oh != harness]
    h_pools_desc = ", ".join(
        f"`{p.get('name', 'default')}` (model=`{p.get('model', 'default')}`, "
        f"effort=`{str(p.get('effort') or 'default')}`, tier=`{p.get('tier', 'any')}`, "
        f"workers=`{','.join(p.get('worker_names', []))}`)"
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
        f"> **Overseer Runtime:** model=`{ov_model}`, effort=`{ov_effort}` "
        "(configured independently of solver pools)\n"
        f"> **Owned Pools & Workers (`{len(h_workers)}`):** {h_pools_desc}\n"
        f"> **Harness-Local Standing Authority:** You hold full standing authority across all phases to audit, "
        f"spot-check primary `.lean` artifacts, systematize recurring friction (`claims/systematization_ledger.jsonl`, "
        f"`docs/LOCAL_PATTERNS.md`, `docs/LOCAL_SOP_NOTES.md`, `docs/LOCAL_ANTI_PATTERNS.md`, `claims/skip_targets.jsonl`; keep `docs/FLEET_SOP.md`, `docs/LEAN4_PATTERNS.md`, and `docs/ANTI_PATTERNS.md` Cargo-Pack-managed), and directly nudge or redirect workers in your `{harness}` "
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
    return _insert_after_h1(overseer_tpl, h_header)


def render_prompt_text(cfg: FleetConfig, name: str) -> str:
    """Render a single ready prompt in memory with zero temp files or disk writes."""
    clean = str(name or "").strip()
    if clean.endswith(".md"):
        clean = clean[:-3]
    workers = list(cfg.worker_names)
    lease_note = (
        f"\n> **Fleet note ({len(workers)} configured workers):** LeftToSolve.com caps active server desk "
        f"leases at {SERVER_LEASE_CAP} per GitHub handle. If `--lease` reports lease-cap contention, "
        "proceed lease-free — your local `lts-fleet claim` lock and live race checks still protect your work "
        "and `/api/submit` awards full realized points.\n"
        if len(workers) > SERVER_LEASE_CAP
        else ""
    )
    if clean == "overseer":
        return _render_overseer_prompt(cfg, _load_prompt_template(cfg, "OVERSEER_PROMPT.md"))
    if clean.startswith("overseer-"):
        harness = clean[len("overseer-") :].strip().lower()
        if harness not in cfg.active_harnesses():
            raise ValueError(f"Unknown or inactive harness prompt: {clean!r}")
        return _render_harness_overseer_prompt(cfg, _load_prompt_template(cfg, "OVERSEER_PROMPT.md"), harness)
    if clean.startswith("solver-"):
        worker = clean[len("solver-") :].strip().lower()
        if worker not in workers:
            raise ValueError(f"Unknown solver prompt worker: {clean!r}")
        return _render_solver_prompt(
            cfg,
            _load_prompt_template(cfg, "SOLVER_PROMPT.md"),
            worker,
            workers=workers,
            lease_note=lease_note,
        )
    raise ValueError(f"Unknown prompt name: {name!r}")


def generate_ready_prompts(cfg: FleetConfig, *, out_dir: str | Path | None = None) -> dict[str, Any]:
    """Generate ready-to-paste per-worker solver prompts, overseer.md, and per-harness overseer-<harness>.md."""
    solver_tpl = _load_prompt_template(cfg, "SOLVER_PROMPT.md")
    overseer_tpl = _load_prompt_template(cfg, "OVERSEER_PROMPT.md")

    if out_dir is None:
        target_dir = cfg.paths.ready_prompts_dir
        if _has_link_under_root(target_dir, cfg.paths.root):
            raise ValueError(f"Refusing to write ready prompts through symlink/junction: {target_dir}")
        target_dir.mkdir(parents=True, exist_ok=True)
    else:
        raw_out = Path(out_dir).expanduser()
        if is_link_or_junction(raw_out):
            raise ValueError(f"Refusing to write ready prompts to symlink/junction: {raw_out}")
        target_dir = raw_out.resolve()
        if is_link_or_junction(target_dir):
            raise ValueError(f"Refusing to write ready prompts to symlink/junction: {target_dir}")
        target_dir.mkdir(parents=True, exist_ok=True)

    def _safe_write_prompt(dst: Path, content: str) -> None:
        if out_dir is None and _has_link_under_root(dst, cfg.paths.root):
            raise ValueError(f"Refusing to write prompt through symlink/junction: {dst}")
        if is_link_or_junction(dst):
            raise ValueError(f"Refusing to overwrite symlink/junction prompt: {dst}")
        atomic_write_text(dst, content)

    workers = list(cfg.worker_names)
    active_harnesses = list(cfg.active_harnesses())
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
        rendered = _render_solver_prompt(cfg, solver_tpl, w, workers=workers, lease_note=lease_note)
        fname = f"solver-{w}.md"
        expected_solver_names.add(fname)
        dst = target_dir / fname
        _safe_write_prompt(dst, rendered)
        solver_files.append(str(dst))

    overseer_rendered = _render_overseer_prompt(cfg, overseer_tpl)
    overseer_dst = target_dir / "overseer.md"
    _safe_write_prompt(overseer_dst, overseer_rendered)

    # Generate per-harness overseer-<harness>.md prompts with standing authority & provider-boundary isolation
    overseer_harness_files: list[str] = []
    overseer_by_harness: dict[str, str] = {}
    expected_overseer_names: set[str] = set()
    for harness in active_harnesses:
        h_rendered = _render_harness_overseer_prompt(cfg, overseer_tpl, harness)
        h_fname = f"overseer-{harness}.md"
        expected_overseer_names.add(h_fname)
        h_dst = target_dir / h_fname
        _safe_write_prompt(h_dst, h_rendered)
        overseer_harness_files.append(str(h_dst))
        overseer_by_harness[harness] = str(h_dst)

    # Prune stale solver-*.md and overseer-*.md files when workers or harnesses change (never touch symlinks or overseer.md)
    pruned_stale: list[str] = []
    for existing in sorted(target_dir.glob("solver-*.md")):
        if existing.name in expected_solver_names or is_link_or_junction(existing) or not existing.is_file():
            continue
        try:
            existing.unlink()
            pruned_stale.append(existing.name)
        except OSError:
            pass
    for existing in sorted(target_dir.glob("overseer-*.md")):
        if existing.name in expected_overseer_names or is_link_or_junction(existing) or not existing.is_file():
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
    heartbeat_cb: Callable[[float], None] | None = None,
    heartbeat_interval_sec: float = 5.0,
    timeout_sec: float | None = None,
    stall_timeout_sec: float | None = None,
    lock_cleanup_repos: Sequence[Path] = (),
    lock_cleanup_boundary: Path | None = None,
) -> int:
    """Run a command in an isolated process group / Win32 Job Object, streaming merged output when `log_cb` is set."""
    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError("Provisioning cancelled.")

    popen_kwargs: dict[str, Any] = {
        "cwd": str(cwd) if cwd else None,
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }

    job_lock = threading.Lock()
    job: Any = None

    def close_job_once() -> None:
        nonlocal job
        with job_lock:
            handle = job
            job = None
        if handle:
            close_h = getattr(_resources_mod, "_close_win_handle", None)
            if callable(close_h):
                try:
                    close_h(handle)
                except Exception:
                    pass

    if sys.platform == "win32":
        popen_kwargs["creationflags"] = int(
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        ) | int(
            getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
        mk_job = getattr(_resources_mod, "_create_win_kill_on_close_job", None)
        if callable(mk_job):
            job = mk_job()
    else:
        popen_kwargs["start_new_session"] = True

    child_start_wall = time.time()
    try:
        proc: subprocess.Popen[Any] = subprocess.Popen(cmd, **popen_kwargs)
    except BaseException:
        close_job_once()
        raise
    proc_start = process_start_id(proc.pid)
    if job:
        assign_job = getattr(_resources_mod, "_assign_win_job", None)
        if callable(assign_job):
            with job_lock:
                h_assign = job
            if h_assign:
                try:
                    assign_job(h_assign, proc.pid)
                except Exception:
                    pass

    if proc_hook is not None:
        try:
            proc_hook(proc)
        except Exception:
            pass

    done_ev = threading.Event()
    cancelled = False
    timed_out = False
    stalled = False
    has_timeout = timeout_sec is not None and timeout_sec > 0
    has_stall_timeout = stall_timeout_sec is not None and stall_timeout_sec > 0
    t0 = time.monotonic()
    last_out = [t0]
    watcher: threading.Thread | None = None
    hb_thread: threading.Thread | None = None
    if cancel_event is not None or has_timeout or has_stall_timeout:
        def _watch_cancel_or_timeout() -> None:
            nonlocal cancelled, timed_out, stalled
            while not done_ev.is_set():
                if cancel_event is not None:
                    if cancel_event.wait(0.1):
                        if not done_ev.is_set():
                            cancelled = True
                            if proc.poll() is None:
                                terminate_process_tree(proc.pid, expected_start_id=proc_start)
                                try:
                                    proc.kill()
                                except OSError:
                                    pass
                            if sys.platform == "win32":
                                close_job_once()
                        return
                elif done_ev.wait(0.1):
                    return
                now_w = time.monotonic()
                if has_stall_timeout and stall_timeout_sec is not None and (now_w - last_out[0]) >= stall_timeout_sec:
                    if not done_ev.is_set():
                        timed_out = True
                        stalled = True
                        if log_cb is not None:
                            try:
                                log_cb(f"[timeout] No output for {int(stall_timeout_sec)}s; terminated.")
                            except Exception:
                                pass
                        if proc.poll() is None:
                            terminate_process_tree(proc.pid, expected_start_id=proc_start)
                            try:
                                proc.kill()
                            except OSError:
                                pass
                        if sys.platform == "win32":
                            close_job_once()
                    return
                if has_timeout and timeout_sec is not None and (now_w - t0) >= timeout_sec:
                    if not done_ev.is_set():
                        timed_out = True
                        if log_cb is not None:
                            try:
                                log_cb(f"[timeout] Command exceeded {int(timeout_sec)}s; terminated.")
                            except Exception:
                                pass
                        if proc.poll() is None:
                            terminate_process_tree(proc.pid, expected_start_id=proc_start)
                            try:
                                proc.kill()
                            except OSError:
                                pass
                        if sys.platform == "win32":
                            close_job_once()
                    return

        watcher = threading.Thread(target=_watch_cancel_or_timeout, name="lts-prov-cancel", daemon=True)
        watcher.start()

    if heartbeat_cb is not None:
        hb_interval = max(0.2, float(heartbeat_interval_sec))

        def _watch_heartbeat() -> None:
            while not done_ev.wait(hb_interval):
                now_h = time.monotonic()
                if (now_h - last_out[0]) >= hb_interval:
                    try:
                        heartbeat_cb(now_h - t0)
                    except Exception:
                        pass

        hb_thread = threading.Thread(target=_watch_heartbeat, name="lts-prov-hb", daemon=True)
        hb_thread.start()

    tail: list[str] = []
    prog_re = re.compile(
        r"^\s*(?:remote:\s*)?(?:Enumerating|Counting|Compressing|Receiving|Resolving|Updating|Checking out)\s+.*\b(\d{1,3})%"
    )
    last_prog_emit = 0.0
    try:
        if proc.stdout is not None:
            for raw_line in proc.stdout:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    if proc.poll() is None:
                        terminate_process_tree(proc.pid, expected_start_id=proc_start)
                    if sys.platform == "win32":
                        close_job_once()
                    break
                if timed_out:
                    break
                line = raw_line.rstrip()
                if not line:
                    continue
                last_out[0] = time.monotonic()
                safe_line = _scrub_stream_line(line)
                pm = prog_re.match(safe_line)
                if pm is not None and int(pm.group(1)) < 100 and "done." not in safe_line.lower():
                    now_m = time.monotonic()
                    if (now_m - last_prog_emit) < 1.0:
                        continue
                    last_prog_emit = now_m
                if log_cb is not None:
                    log_cb(safe_line)
                elif sys.stdout is not None:
                    try:
                        sys.stdout.write(safe_line + "\n")
                        sys.stdout.flush()
                    except OSError:
                        pass
                tail.append(safe_line)
                if len(tail) > 20:
                    tail.pop(0)
        rc = proc.wait()
    except BaseException:
        try:
            if proc.poll() is None:
                terminate_process_tree(proc.pid, expected_start_id=proc_start)
                try:
                    proc.kill()
                except OSError:
                    pass
                close_job_once()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
            else:
                close_job_once()
        finally:
            close_job_once()
        raise
    finally:
        done_ev.set()
        if watcher is not None:
            watcher.join(timeout=1.0)
        if hb_thread is not None:
            hb_thread.join(timeout=1.0)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        if proc.poll() is None:
            terminate_process_tree(proc.pid, expected_start_id=proc_start)
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
        if proc_hook is not None:
            try:
                proc_hook(None)
            except Exception:
                pass
        close_job_once()

    if (cancelled or timed_out or (cancel_event is not None and cancel_event.is_set())) and lock_cleanup_repos:
        for lrepo in lock_cleanup_repos:
            gdir = _resolve_git_dir(lrepo, boundary_root=lock_cleanup_boundary)
            if gdir is None:
                continue
            for rel_lf in ("index.lock", "HEAD.lock", "shallow.lock"):
                lf = gdir / rel_lf
                if is_link_or_junction(lf) or not lf.is_file():
                    continue
                try:
                    if lf.stat().st_mtime >= (child_start_wall - 1.0):
                        lf.unlink(missing_ok=True)
                except OSError:
                    pass
    if cancelled or (cancel_event is not None and cancel_event.is_set()):
        raise RuntimeError("Provisioning cancelled.")
    if timed_out:
        eff_to = stall_timeout_sec if (stalled and stall_timeout_sec is not None) else timeout_sec
        if check and eff_to is not None:
            raise subprocess.TimeoutExpired(cmd, eff_to, output="\n".join(tail))
        return 124
    if check and rc != 0:
        raise subprocess.CalledProcessError(rc, cmd, output="\n".join(tail))
    return rc


def _sync_fc_to_pinned_commit(
    git_bin: str,
    fc_root: Path,
    want_commit: str,
    *,
    cfg: FleetConfig | None = None,
    allow_network: bool = True,
    force: bool = True,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
) -> bool:
    emit = log_cb or print
    if not want_commit:
        return True
    try:
        want_commit = validate_git_sha(want_commit)
    except ValueError:
        emit(f"[pin] Refusing invalid formal-conjectures commit SHA: {want_commit!r}")
        return False
    boundary = cfg.paths.root if cfg is not None else None
    _clear_stale_git_locks(fc_root, max_age_sec=_stale_git_lock_age_sec(cfg), boundary_root=boundary)
    have = _git_rev_parse(git_bin, fc_root, "HEAD", boundary_root=boundary)
    if have == want_commit and _fc_checkout_is_complete(fc_root):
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
    if not has_local and not allow_network:
        emit(f"[pin] Skipping formal-conjectures alignment (commit {want_commit[:12]} not local and network disabled).")
        return False
    git_env = _github_git_env(cfg) if allow_network else _plain_git_env(cfg)
    if not has_local:
        is_shallow = _repo_is_shallow(fc_root, boundary_root=boundary)
        fallback_main = [
            git_bin, *_git_win_flags(), "-C", str(fc_root), "fetch", "--filter=blob:none", "--no-tags", "--progress",
            *(["--unshallow"] if is_shallow else []),
            "origin", "main",
        ]
        fetch_attempts = (
            [git_bin, *_git_win_flags(), "-C", str(fc_root), "fetch", "--depth", "1", "--filter=blob:none", "--no-tags", "--progress", "origin", want_commit],
            [git_bin, *_git_win_flags(), "-C", str(fc_root), "fetch", "--depth", "1", "--no-tags", "--progress", "origin", want_commit],
            fallback_main,
        )
        rate_backoffs = (20.0, 45.0, 60.0)
        net_backoffs = (3.0, 8.0, 15.0)
        fetched_ok = False
        for idx_cmd, fetch_cmd in enumerate(fetch_attempts):
            if fetched_ok:
                break
            last_err_blob = ""
            last_rc = 1
            for attempt in range(1, 5):
                fetch_lines: list[str] = []

                def _f_cb(line: str) -> None:
                    fetch_lines.append(line)
                    if log_cb is not None:
                        log_cb(line)
                    elif sys.stdout is not None:
                        try:
                            sys.stdout.write(line + "\n")
                            sys.stdout.flush()
                        except OSError:
                            pass

                try:
                    rc_fetch = _run_maybe_streamed(
                        fetch_cmd,
                        env=git_env,
                        check=False,
                        log_cb=_f_cb,
                        cancel_event=cancel_event,
                        proc_hook=proc_hook,
                        heartbeat_cb=lambda el: emit(f"[pin] Still fetching pinned commit ({int(el)}s elapsed)..."),
                        stall_timeout_sec=120.0,
                        timeout_sec=240.0,
                        lock_cleanup_repos=(fc_root,),
                        lock_cleanup_boundary=boundary,
                    )
                except subprocess.TimeoutExpired:
                    rc_fetch = 124
                last_rc = rc_fetch
                if rc_fetch == 0:
                    fetched_ok = True
                    break
                err_blob = "\n".join(fetch_lines)
                last_err_blob = err_blob
                is_rate = bool(_GIT_RATE_LIMIT_RE.search(err_blob))
                is_transient = rc_fetch == 124 or bool(_TRANSIENT_GIT_CLONE_RE.search(err_blob))
                eff_attempts = 4 if is_rate else 3
                if is_transient and attempt < eff_attempts:
                    sched = rate_backoffs if is_rate else net_backoffs
                    wait_s = sched[min(attempt - 1, len(sched) - 1)]
                    emit(
                        f"[pin] {'HTTP 429 rate limit' if is_rate else 'Transient fetch error'}; "
                        f"retrying in {int(wait_s)}s (attempt {attempt}/{eff_attempts})..."
                    )
                    if cancel_event is not None:
                        if cancel_event.wait(timeout=wait_s):
                            raise RuntimeError("Provisioning cancelled.")
                    else:
                        time.sleep(wait_s)
                    continue
                break
            if not fetched_ok:
                err_low = last_err_blob.lower()
                is_rate_or_timeout = last_rc == 124 or bool(_GIT_RATE_LIMIT_RE.search(last_err_blob))
                is_auth_err = any(tok in err_low for tok in ("authentication failed", "permission denied", "could not read username", "401", "403"))
                if is_rate_or_timeout or is_auth_err:
                    break
                if idx_cmd == 0 and "filter" not in err_low:
                    # Only fall back to non-filtered fetch on partial-clone filter errors unless commit is unreachable
                    is_unreachable = any(
                        tok in err_low for tok in ("not our ref", "couldn't find remote ref", "unadvertised object", "upload-pack: not our ref")
                    )
                    if not is_unreachable:
                        break
                if idx_cmd == 1:
                    is_unreachable = any(
                        tok in err_low for tok in ("not our ref", "couldn't find remote ref", "unadvertised object", "shallow")
                    )
                    if not is_unreachable:
                        break
        if not fetched_ok:
            emit(f"[pin] Failed to fetch pinned formal-conjectures commit {want_commit[:12]}.")
            return False

    co_flags = ["--force", "--detach"] if force else ["--detach"]
    co_rate_backoffs = (20.0, 45.0)
    co_net_backoffs = (3.0, 8.0)

    def _run_co() -> tuple[int, str]:
        co_lines: list[str] = []

        def _co_cb(line: str) -> None:
            co_lines.append(line)
            if log_cb is not None:
                log_cb(line)
            elif sys.stdout is not None:
                try:
                    sys.stdout.write(line + "\n")
                    sys.stdout.flush()
                except OSError:
                    pass

        rc = _run_maybe_streamed(
            [git_bin, *_git_win_flags(), "-C", str(fc_root), "checkout", *co_flags, want_commit],
            env=git_env,
            check=False,
            log_cb=_co_cb,
            cancel_event=cancel_event,
            proc_hook=proc_hook,
            stall_timeout_sec=120.0,
            timeout_sec=300.0,
            lock_cleanup_repos=(fc_root,),
            lock_cleanup_boundary=boundary,
        )
        return rc, "\n".join(co_lines)

    rc_co = 1
    co_out = ""
    for co_attempt in range(1, 4):
        rc_co, co_out = _run_co()
        if rc_co == 0:
            break
        is_rate_co = bool(_GIT_RATE_LIMIT_RE.search(co_out))
        is_trans_co = rc_co == 124 or bool(_TRANSIENT_GIT_CLONE_RE.search(co_out))
        if is_trans_co and co_attempt < 3:
            wait_s = (co_rate_backoffs if is_rate_co else co_net_backoffs)[min(co_attempt - 1, 1)]
            emit(
                f"[pin] {'HTTP 429 rate limit' if is_rate_co else 'Transient checkout error'}; "
                f"retrying in {int(wait_s)}s (attempt {co_attempt}/3)..."
            )
            if cancel_event is not None:
                if cancel_event.wait(timeout=wait_s):
                    raise RuntimeError("Provisioning cancelled.")
            else:
                time.sleep(wait_s)
            continue
        break
    if rc_co != 0:
        tail_diag = redact_text_secrets("\n".join(co_out.splitlines()[-8:]).strip())
        if tail_diag:
            emit(f"[pin] Checkout failed (rc={rc_co}): {tail_diag}")
        return False
    return (
        _git_rev_parse(git_bin, fc_root, "HEAD", boundary_root=boundary) == want_commit
        and _fc_checkout_is_complete(fc_root)
    )


def _fetch_upstream_main_locked(
    git_bin: str,
    repo: Path,
    *,
    cfg: FleetConfig | None = None,
    timeout_sec: float = 90.0,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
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
        boundary = cfg.paths.root if cfg is not None else None
        _clear_stale_git_locks(repo, max_age_sec=_stale_git_lock_age_sec(cfg), boundary_root=boundary)
        git_env = _github_git_env(cfg)
        hb_cb = (
            (lambda el: log_cb(f"[remote] Still syncing upstream/main ({int(el)}s elapsed)..."))
            if log_cb is not None
            else None
        )

        def _do_fetch(fetch_args: list[str]) -> tuple[int, str]:
            lines: list[str] = []

            def _cb(line: str) -> None:
                lines.append(line)
                if log_cb is not None:
                    log_cb(line)

            rc = _run_maybe_streamed(
                [git_bin, *_git_win_flags(), "-C", str(repo), "fetch", *fetch_args],
                env=git_env,
                check=False,
                log_cb=_cb,
                cancel_event=cancel_event,
                proc_hook=proc_hook,
                heartbeat_cb=hb_cb,
                timeout_sec=timeout_sec,
            )
            return rc, "\n".join(lines).strip()

        rc_fetch, err_txt = _do_fetch(
            ["--depth=1", "--filter=blob:none", "--no-tags", "--progress", "upstream", "+refs/heads/main:refs/remotes/upstream/main"]
        )
        if rc_fetch != 0 and "filter" in err_txt.lower():
            rc_fetch, err_txt = _do_fetch(
                ["--depth=1", "--no-tags", "--progress", "upstream", "+refs/heads/main:refs/remotes/upstream/main"]
            )
        if (
            rc_fetch != 0
            and not _repo_is_shallow(repo)
            and any(tok in err_txt.lower() for tok in ("depth", "shallow"))
        ):
            rc_fetch, err_txt = _do_fetch(
                ["--no-tags", "--progress", "upstream", "+refs/heads/main:refs/remotes/upstream/main"]
            )
        if rc_fetch == 124:
            warn_msg = f"[warn] Fetching upstream/main timed out after {int(timeout_sec)}s."
            if log_cb is not None:
                log_cb(warn_msg)
            else:
                print(warn_msg, file=sys.stderr)
            if warnings is not None:
                warnings.append(warn_msg)
            return bool(_git_rev_parse(git_bin, repo, "refs/remotes/upstream/main"))
        if rc_fetch != 0:
            warn_msg = f"[warn] Could not fetch upstream/main: {err_txt[:200]}"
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
    skip_fetch_if_seeded: bool = False,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
    warnings: list[str] | None = None,
) -> None:
    """Configure `origin` -> user's writable fork (when handle valid) and `upstream` -> official repo."""
    emit = log_cb or print
    emit("[remote] Configuring fork and upstream remotes...")
    # Ensure `upstream` points to official repo
    r_up = _run([git_bin, "-C", str(oma_root), "remote", "get-url", "upstream"], check=False, capture=True, timeout=15)
    if r_up.returncode != 0:
        _run([git_bin, "-C", str(oma_root), "remote", "add", "upstream", OMA_UPSTREAM_URL], check=False, capture=True, timeout=15)
    elif r_up.stdout.strip() != OMA_UPSTREAM_URL:
        _run([git_bin, "-C", str(oma_root), "remote", "set-url", "upstream", OMA_UPSTREAM_URL], check=False, capture=True, timeout=15)

    # Point `origin` at user's fork if handle is valid and distinct from upstream org
    if is_valid_github_handle(github_handle) and github_handle.lower() != "lefttosolve2":
        fork_url = f"https://github.com/{github_handle}/open-math-agents.git"
        r_orig = _run([git_bin, *_git_win_flags(), "-C", str(oma_root), "remote", "get-url", "origin"], check=False, capture=True, timeout=15)
        cur_origin = r_orig.stdout.strip() if r_orig.returncode == 0 else ""
        hdl_low = github_handle.lower()
        already_user_fork = _github_repo_slug(cur_origin) == f"{hdl_low}/open-math-agents"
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
                        fork_err_clean = redact_text_secrets((r_fork.stderr or r_fork.stdout).strip()[:200])
                        warn_msg = (
                            f"[warn] Could not create fork {github_handle}/open-math-agents via gh "
                            f"(rc={r_fork.returncode}): {fork_err_clean}. "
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

    # Seed refs/remotes/upstream/main from fresh clone HEAD to avoid an immediate redundant network fetch
    if skip_fetch_if_seeded:
        head_sha = _git_rev_parse(git_bin, oma_root, "HEAD")
        if head_sha:
            _run(
                [git_bin, *_git_win_flags(), "-C", str(oma_root), "update-ref", "refs/remotes/upstream/main", head_sha],
                check=False,
                capture=True,
                timeout=15,
            )
            return

    # Skip blocking network fetch during setup when upstream/main is already synced (refresher updates it later)
    existing_up = _git_rev_parse(git_bin, oma_root, "refs/remotes/upstream/main")
    if existing_up:
        emit(f"[remote] upstream/main already synced ({existing_up[:12]}) — skipping redundant network fetch.")
        return

    # Shallow blobless fetch of upstream/main serialized via claims/send.lock with hard timeout
    fetched_ok = _fetch_upstream_main_locked(
        git_bin,
        oma_root,
        cfg=cfg,
        timeout_sec=60.0,
        log_cb=log_cb,
        cancel_event=cancel_event,
        proc_hook=proc_hook,
        warnings=warnings,
    )
    if not fetched_ok:
        head_sha = _git_rev_parse(git_bin, oma_root, "HEAD")
        if head_sha:
            _run(
                [git_bin, *_git_win_flags(), "-C", str(oma_root), "update-ref", "refs/remotes/upstream/main", head_sha],
                check=False,
                capture=True,
                timeout=15,
            )
            warn_msg = (
                f"[warn] Seeded refs/remotes/upstream/main from local HEAD ({head_sha[:12]}) "
                "after upstream sync failed so setup can proceed cleanly."
            )
            if log_cb is not None:
                log_cb(warn_msg)
            else:
                print(warn_msg, file=sys.stderr)
            if warnings is not None:
                warnings.append(warn_msg)


def _strip_elan_bin_from_path(env: dict[str, str], cfg: FleetConfig) -> dict[str, str]:
    """Remove `<elan_home>/bin` entries from `PATH` for bash probes that never execute Lean/Lake."""
    out = dict(env)
    raw_path = out.get("PATH")
    if not isinstance(raw_path, str) or not raw_path:
        return out

    protected_sys_dirs: set[str] = {
        os.path.normcase(os.path.normpath(d)).rstrip("\\/")
        for d in ("/bin", "/usr/bin", "/sbin", "/usr/sbin", "/usr/local/bin")
    }
    if sys.platform == "win32":
        sys_root = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
        for sub in ("", "System32", "SysWOW64"):
            p = Path(sys_root) / sub if sub else Path(sys_root)
            protected_sys_dirs.add(os.path.normcase(os.path.normpath(str(p))).rstrip("\\/"))

    raw_cands: list[str] = []
    for raw_v in (out.get("ELAN_HOME"), os.environ.get("ELAN_HOME")):
        s = str(raw_v or "").strip()
        if s:
            raw_cands.append(s)
    tools_d = cfg.data.get("tools") if isinstance(cfg.data, dict) and isinstance(cfg.data.get("tools"), dict) else {}
    cfg_elan = str(tools_d.get("elan_home") or "").strip()
    if cfg_elan:
        raw_cands.append(cfg_elan)
    raw_cands.append(str(Path.home() / ".elan"))

    elan_bins: set[str] = set()
    for raw in raw_cands:
        try:
            p = Path(os.path.expandvars(raw)).expanduser()
        except Exception:
            continue
        bases = [p]
        try:
            bases.append(p.resolve())
        except OSError:
            pass
        for base in bases:
            cands = [base / "bin"]
            if base.name.lower() == "bin":
                cands.append(base)
            for b in cands:
                norm_b = os.path.normcase(os.path.normpath(str(b))).rstrip("\\/")
                if norm_b and norm_b not in protected_sys_dirs:
                    elan_bins.add(norm_b)

    if elan_bins:
        kept = [
            part
            for part in raw_path.split(os.pathsep)
            if part and os.path.normcase(os.path.normpath(part)).rstrip("\\/") not in elan_bins
        ]
        out["PATH"] = os.pathsep.join(kept)
    return out


def _resolve_doctor_oma_env(cfg: FleetConfig, bash_bin: str, td: Path | None) -> dict[str, str]:
    """Build `oma.sh` probe env using `shim_dir=td` when provided without mutating workspace shims."""
    params = inspect.signature(cfg.resolve_oma_env).parameters
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    supports_shim_dir = "shim_dir" in params or has_varkw
    supports_create_shims = "create_shims" in params or has_varkw
    if td is not None:
        if supports_shim_dir:
            env = cfg.resolve_oma_env(cfg.paths.fc_root, bash_bin=bash_bin, shim_dir=td)
            return _strip_elan_bin_from_path(env, cfg)
        orig_bin = cfg.paths.bin_dir
        cfg.paths.bin_dir = td
        try:
            env = cfg.resolve_oma_env(cfg.paths.fc_root, bash_bin=bash_bin)
            return _strip_elan_bin_from_path(env, cfg)
        finally:
            cfg.paths.bin_dir = orig_bin
    if supports_create_shims:
        env = cfg.resolve_oma_env(cfg.paths.fc_root, bash_bin=bash_bin, create_shims=False)
        return _strip_elan_bin_from_path(env, cfg)
    env = cfg.resolve_oma_env(cfg.paths.fc_root, bash_bin=bash_bin)
    return _strip_elan_bin_from_path(env, cfg)


def _probe_backend_health(be: Any, *, timeout_sec: float = 8.0) -> dict[str, Any]:
    """Call `be.health_check()` via `lts_fleet.backend.probe_backend_health()` passing `timeout_sec` when supported."""
    hc_fn = getattr(be, "health_check", None)
    if callable(hc_fn):
        try:
            params = inspect.signature(hc_fn).parameters
            has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            if "timeout_sec" in params or has_varkw:
                class _TimeoutAdapter:
                    name = getattr(be, "name", "unknown")

                    def health_check(self) -> Any:
                        return hc_fn(timeout_sec=timeout_sec)

                return probe_backend_health(_TimeoutAdapter(), timeout_sec=timeout_sec)
        except (TypeError, ValueError):
            pass
    return probe_backend_health(be, timeout_sec=timeout_sec)


def _set_git_remote_url(git_bin: str, repo: Path, remote_name: str, url: str) -> bool:
    chk = _run([git_bin, *_git_win_flags(), "-C", str(repo), "remote", "get-url", remote_name], check=False, capture=True, timeout=5)
    if chk.returncode == 0:
        if chk.stdout.strip() == url:
            return True
        res = _run([git_bin, *_git_win_flags(), "-C", str(repo), "remote", "set-url", remote_name, url], check=False, capture=True, timeout=5)
    else:
        res = _run([git_bin, *_git_win_flags(), "-C", str(repo), "remote", "add", remote_name, url], check=False, capture=True, timeout=5)
    return res.returncode == 0


def auto_heal_workspace(
    cfg: FleetConfig,
    *,
    git_bin: str | None = None,
    allow_network: bool = False,
    nonblocking: bool = True,
    skip_git_locks: bool = False,
    errors_out: list[str] | None = None,
) -> list[str]:
    """Safely auto-heal mechanically fixable workspace issues without touching live work or blocking on network."""
    if not cfg.paths.root.is_dir() or not cfg.config_path.is_file():
        return []

    healed: list[str] = []
    heal_errors: list[str] = errors_out if errors_out is not None else []

    def _record_err(context: str, exc: BaseException) -> None:
        msg = f"{context}: {type(exc).__name__}: {exc}"
        heal_errors.append(msg)
        if errors_out is None:
            print(f"[warn] auto_heal: {msg}", file=sys.stderr)

    lock_timeout = 0.0 if nonblocking else 5.0
    try:
        lock_ctx = _workspace_provision_lock(cfg, timeout_sec=lock_timeout)
        with lock_ctx:
            # 1. Temp artifacts, stale git locks, missing/dangling .lake/packages links, corrupt config with valid .json.bak
            try:
                rec = recover_interrupted_workspace(
                    cfg,
                    repair_corrupt_config=True,
                    include_broken_repos=False,
                    ignore_own_lock=True,
                )
                healed.extend(rec.get("cleaned") or [])
                healed.extend(rec.get("fixed") or [])
                for r_err in rec.get("errors") or []:
                    heal_errors.append(str(r_err))
                    if errors_out is None:
                        print(f"[warn] auto_heal: {r_err}", file=sys.stderr)
                if cfg.load_error or any("fleet.config.json" in s for s in (rec.get("fixed") or [])):
                    reloaded = FleetConfig.load(explicit_path=cfg.config_path, allow_corrupt=True)
                    cfg.data = reloaded.data
                    cfg.load_error = reloaded.load_error
                    cfg.paths = reloaded.paths
                    cfg._stat_key = reloaded._stat_key
            except Exception as exc:
                _record_err("recover_interrupted_workspace", exc)

            # 1b. Reap stale managed daemon PID records (core + pool_* + overseer_*)
            try:
                removed_recs = cleanup_stale_daemon_records(
                    cfg,
                    include_core=True,
                    include_pools=True,
                    include_overseers=True,
                )
                for rec_name in removed_recs:
                    healed.append(f"Cleared stale daemon record: {rec_name}")
            except Exception as exc:
                _record_err("cleanup_stale_daemon_records", exc)

            resolved_git = git_bin or cfg.tool_bin("git_bin", ("git",))
            if not resolved_git:
                return healed

            git_lock_max_age = _stale_git_lock_age_sec(cfg)
            handle = cfg.github_handle if is_valid_github_handle(cfg.github_handle) else ""
            oma_repos: list[tuple[Path, str, bool]] = []
            if (cfg.paths.oma_root / ".git").exists():
                oma_repos.append((cfg.paths.oma_root, "open-math-agents", (cfg.paths.oma_root / ".git").is_dir()))
            for sname in cfg.submitter_names:
                s_oma = cfg.paths.submitter_oma(sname)
                if (s_oma / ".git").exists():
                    oma_repos.append((s_oma, f"submitter-{sname}", (s_oma / ".git").is_dir()))

            # 2. Inspect git identity outside send.lock; acquire send.lock only when writing repairs
            ws_root = cfg.paths.root
            gh_bin = cfg.tool_bin("gh_bin", _gh_bin_names()) if allow_network else None
            pending_id: dict[Path, tuple[bool, bool]] = {}
            if handle:
                for repo, label, is_standalone in oma_repos:
                    if not is_standalone:
                        continue
                    try:
                        r_id, err_id = _doctor_probe_run(
                            [resolved_git, *_git_win_flags(), "-C", str(repo), "config", "--get-regexp", r"^user\.(name|email)$"],
                            timeout=5,
                        )
                        if err_id or r_id is None or r_id.returncode not in (0, 1):
                            continue
                        seen_keys: set[str] = set()
                        for ln in (r_id.stdout or "").splitlines():
                            parts = ln.split(" ", 1)
                            if len(parts) == 2 and parts[1].strip():
                                seen_keys.add(parts[0].strip().lower())
                        un_missing = "user.name" not in seen_keys
                        em_missing = "user.email" not in seen_keys
                        if un_missing or em_missing:
                            pending_id[repo] = (un_missing, em_missing)
                    except Exception as exc:
                        _record_err(f"read git identity {label}", exc)

            need_oma_repair = bool(pending_id)
            if not need_oma_repair and oma_repos:
                for repo, _label, is_standalone in oma_repos:
                    if not skip_git_locks:
                        need_oma_repair = True
                        break
                    if is_standalone and not _read_git_ref_fast(repo, "refs/remotes/upstream/main", boundary_root=ws_root):
                        need_oma_repair = True
                        break
                    if is_standalone and handle and handle.lower() != "lefttosolve2" and allow_network and gh_bin:
                        orig_fast = _read_git_origin_url_fast(repo, boundary_root=ws_root)
                        if not orig_fast or _github_repo_slug(orig_fast) == "lefttosolve2/open-math-agents":
                            need_oma_repair = True
                            break

            send_tok: str | None = None
            if need_oma_repair and oma_repos and not _is_send_lock_live(cfg):
                try:
                    send_tok = _acquire_send_lock(cfg, "auto-heal")
                except Exception as exc:
                    _record_err("acquire send.lock", exc)
                    send_tok = None
            if send_tok is not None:
                try:
                    for repo, label, is_standalone in oma_repos:
                        if _has_live_batch_lock(repo, cfg=cfg):
                            continue
                        try:
                            if not skip_git_locks:
                                cleared = _clear_stale_git_locks(
                                    repo,
                                    max_age_sec=git_lock_max_age,
                                    force_static=False,
                                    boundary_root=ws_root,
                                )
                                for rel_lf in cleared:
                                    healed.append(f"Cleared stale git lock: {label}/.git/{rel_lf}")
                            if not is_standalone:
                                continue

                            if not _git_rev_parse(resolved_git, repo, "refs/remotes/upstream/main", boundary_root=ws_root):
                                _set_git_remote_url(resolved_git, repo, "upstream", OMA_UPSTREAM_URL)
                                seed = (
                                    _git_rev_parse(resolved_git, repo, "refs/remotes/origin/main", boundary_root=ws_root)
                                    or _git_rev_parse(resolved_git, repo, "HEAD", boundary_root=ws_root)
                                )
                                if seed:
                                    upd = _run(
                                        [resolved_git, *_git_win_flags(), "-C", str(repo), "update-ref", "refs/remotes/upstream/main", seed],
                                        check=False,
                                        capture=True,
                                        timeout=5,
                                    )
                                    if upd.returncode == 0:
                                        healed.append(f"Restored refs/remotes/upstream/main on {label} ({seed[:12]})")

                            if handle and handle.lower() != "lefttosolve2" and allow_network and gh_bin:
                                orig_url = _read_git_origin_url_fast(repo, boundary_root=ws_root)
                                if not orig_url:
                                    r_orig, err_orig = _doctor_probe_run(
                                        [resolved_git, *_git_win_flags(), "-C", str(repo), "remote", "get-url", "origin"],
                                        timeout=5,
                                    )
                                    orig_url = r_orig.stdout.strip() if (not err_orig and r_orig is not None and r_orig.returncode == 0) else ""
                                if _github_repo_slug(orig_url) == "lefttosolve2/open-math-agents":
                                    chk_fork, err_fork = _doctor_probe_run(
                                        [gh_bin, "repo", "view", f"{handle}/open-math-agents"],
                                        timeout=10,
                                    )
                                    if not err_fork and chk_fork is not None and chk_fork.returncode == 0:
                                        fork_url = f"https://github.com/{handle}/open-math-agents.git"
                                        _set_git_remote_url(resolved_git, repo, "upstream", OMA_UPSTREAM_URL)
                                        if _set_git_remote_url(resolved_git, repo, "origin", fork_url):
                                            healed.append(f"Pointed {label} origin to fork {fork_url}")

                            if repo in pending_id:
                                un_missing, em_missing = pending_id[repo]
                                if un_missing:
                                    res_un = _run(
                                        [resolved_git, *_git_win_flags(), "-C", str(repo), "config", "--local", "user.name", handle],
                                        check=False,
                                        capture=True,
                                        timeout=5,
                                    )
                                    if res_un.returncode == 0:
                                        healed.append(f"Set repo-local git user.name={handle} on {label}")
                                if em_missing:
                                    email = f"{handle}@users.noreply.github.com"
                                    res_em = _run(
                                        [resolved_git, *_git_win_flags(), "-C", str(repo), "config", "--local", "user.email", email],
                                        check=False,
                                        capture=True,
                                        timeout=5,
                                    )
                                    if res_em.returncode == 0:
                                        healed.append(f"Set repo-local git user.email={email} on {label}")
                        except Exception as exc:
                            _record_err(f"oma repo {label}", exc)
                            continue
                finally:
                    try:
                        _release_send_lock(cfg, send_tok)
                    except Exception as exc:
                        _record_err("release send.lock", exc)

            # 3. Align drifted formal-conjectures commit pins only when idle and clean (no network unless allow_network=True)
            want_fc = _read_pinned_fc_commit(cfg.paths.oma_root) if (cfg.paths.oma_root / ".git").exists() else ""
            if want_fc:
                compiles_active = _has_active_compile_slots(cfg)
                send_busy = _is_send_lock_live(cfg)
                running_subs: set[str] = set()
                subs_check_ok = True
                try:
                    dstat = daemon_status(cfg, only="submitter")
                    running_subs = {str(d.get("name")) for d in dstat.get("daemons", []) if d.get("running")}
                except Exception as exc:
                    subs_check_ok = False
                    _record_err("daemon_status", exc)

                if subs_check_ok and not compiles_active and not send_busy and not running_subs:
                    def _is_clean_worktree(fc_dir: Path) -> bool:
                        st, err = _doctor_probe_run(
                            [resolved_git, *_git_win_flags(), "-C", str(fc_dir), "status", "--porcelain", "--", ".", ":!OMAStatements", ":!OMAReductions", ":!.lake"],
                            timeout=10,
                        )
                        return not err and st is not None and st.returncode == 0 and not st.stdout.strip()

                    fc_root = cfg.paths.fc_root
                    ws_root = cfg.paths.root
                    if (fc_root / ".git").exists():
                        try:
                            have_fc = _git_rev_parse(resolved_git, fc_root, "HEAD", boundary_root=ws_root)
                            if have_fc and have_fc != want_fc and _is_clean_worktree(fc_root):
                                if _sync_fc_to_pinned_commit(
                                    resolved_git,
                                    fc_root,
                                    want_fc,
                                    cfg=cfg,
                                    allow_network=allow_network,
                                    force=False,
                                    log_cb=lambda _m: None,
                                ):
                                    healed.append(f"Aligned formal-conjectures pin to {want_fc[:12]}")
                        except Exception as exc:
                            _record_err("align formal-conjectures", exc)

                    bwrap_needed = _needs_self_contained_bwrap_checkout(cfg)
                    sub_names = set(cfg.submitter_names)
                    fc_children: list[tuple[str, Path, bool]] = [
                        (f"worker-{w}", cfg.paths.worker_fc(w), False) for w in cfg.worker_names
                    ] + [
                        (f"submitter-{s}", cfg.paths.submitter_fc(s), bwrap_needed and s in sub_names)
                        for s in cfg.submitter_names
                    ]
                    for label, w_fc, is_sc in fc_children:
                        if not (w_fc / ".git").exists():
                            continue
                        try:
                            have_w = _git_rev_parse(resolved_git, w_fc, "HEAD", boundary_root=ws_root)
                            if have_w and have_w != want_fc and _is_clean_worktree(w_fc):
                                if _sync_w_fc_commit(
                                    resolved_git,
                                    w_fc,
                                    fc_root,
                                    want_fc,
                                    self_contained=is_sc,
                                    cfg=cfg,
                                    allow_network=allow_network,
                                    force=False,
                                    max_lock_age_sec=git_lock_max_age,
                                ):
                                    healed.append(f"Aligned {label} formal-conjectures pin to {want_fc[:12]}")
                        except Exception as exc:
                            _record_err(f"align {label} formal-conjectures", exc)

            # 4. Create or refresh missing/stale claims/.bin/* tool shims (skip symlink/junction dirs/files)
            claims_dir = cfg.paths.claims_dir
            bin_dir = cfg.paths.bin_dir
            if (
                claims_dir.is_dir()
                and not is_link_or_junction(claims_dir)
                and not is_link_or_junction(bin_dir)
            ):
                try:
                    before_shims: dict[str, bytes] = {}
                    if bin_dir.is_dir():
                        for se in bin_dir.iterdir():
                            if not is_link_or_junction(se) and se.is_file():
                                before_shims[se.name] = se.read_bytes()
                    cfg.ensure_tool_shims(create=True)
                    after_shims: dict[str, bytes] = {}
                    if bin_dir.is_dir() and not is_link_or_junction(bin_dir):
                        for se in bin_dir.iterdir():
                            if not is_link_or_junction(se) and se.is_file():
                                after_shims[se.name] = se.read_bytes()
                    changed_shims = sorted(
                        name for name, content in after_shims.items()
                        if before_shims.get(name) != content
                    )
                    if changed_shims:
                        healed.append(f"Created/refreshed claims/.bin shim(s): {', '.join(changed_shims)}")
                except Exception as exc:
                    _record_err("refresh tool shims", exc)
    except RuntimeError:
        # Provision lock held by another active operation; skip cleanly
        return []
    except Exception as exc:
        _record_err("auto_heal_workspace", exc)

    return healed


def collect_doctor_report(
    cfg: FleetConfig,
    *,
    host: HostSnapshot | None = None,
    auto_heal: bool = False,
    allow_network: bool = False,
    toolchain_only: bool = False,
    backend_health: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run structured preflight diagnostics reused by `lts-fleet doctor` and the GUI/wizard (read-only by default)."""
    healed: list[str] = []
    auto_heal_errors: list[str] = []
    if auto_heal and not toolchain_only and cfg.paths.root.is_dir() and cfg.config_path.is_file():
        try:
            healed = auto_heal_workspace(
                cfg,
                allow_network=allow_network,
                nonblocking=True,
                errors_out=auto_heal_errors,
            )
        except Exception as exc:
            auto_heal_errors.append(f"auto_heal_workspace: {type(exc).__name__}: {exc}")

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

    if healed:
        preview = "; ".join(healed[:3])
        extra = f" (+{len(healed) - 3} more)" if len(healed) > 3 else ""
        add("ok", "auto_healed", "workspace", f"Auto-healed {len(healed)} issue(s): {preview}{extra}")
    if auto_heal_errors:
        preview = "; ".join(auto_heal_errors[:3])
        extra = f" (+{len(auto_heal_errors) - 3} more)" if len(auto_heal_errors) > 3 else ""
        add("warn", "auto_heal_errors", "workspace", f"Auto-heal hit {len(auto_heal_errors)} error(s): {preview}{extra}")

    if backend_health is None:
        backend_health_out: dict[str, Any] | None = None
    else:
        backend_health_out = dict(backend_health)
    backend_health_cached = backend_health_out
    backend_health = None
    blocked_external_msg = ""
    is_local_backend = True
    readiness: dict[str, Any] = {
        "has_config": cfg.config_path.is_file(),
        "is_local_backend": True,
        "oma_present": False,
        "fc_present": False,
        "mathlib_present": False,
        "bwrap_needed": False,
        "ready_workers": [],
        "missing_workers": [],
        "ready_submitters": [],
        "missing_submitters": [],
        "bwrap_incompatible_submitters": [],
        "initialized": False,
    }
    interrupted_artifacts: list[str] = []

    if not toolchain_only:
        if cfg.load_error:
            add("err", "config_parse", "config", cfg.load_error, "Fix fleet.config.json or run Setup Wizard.")

        disk_v1_info = _load_raw_v1_config_if_present(cfg.config_path)
        disk_v1_obj = disk_v1_info[1] if disk_v1_info is not None else None
        disk_legacy_keys = (
            [k for k in ("worker_count", "worker_names", "submitter_count") if k in disk_v1_obj]
            if disk_v1_obj is not None
            else []
        )

        # 0a. Schema version & pool validity checks
        sv = disk_v1_obj.get("schema_version") if disk_v1_obj is not None else cfg.data.get("schema_version")
        if disk_v1_obj is None and sv == CONFIG_SCHEMA_VERSION:
            add("ok", "schema_version", "config", f"Config schema_version: {sv}")
        else:
            add(
                "err",
                "schema_version",
                "config",
                f"Config schema_version is {sv!r}, expected {CONFIG_SCHEMA_VERSION}",
                "Run `lts-fleet init` to migrate fleet.config.json to schema_version 2 (writes a raw .v1.bak backup).",
            )

        legacy_keys = sorted(
            set(k for k in ("worker_count", "worker_names", "submitter_count") if k in cfg.data)
            | set(disk_legacy_keys)
        )
        if legacy_keys:
            add(
                "err",
                "legacy_config_keys",
                "config",
                f"Legacy v1 config key(s) present: {', '.join(legacy_keys)}",
                "Run `lts-fleet init` to migrate fleet.config.json to schema_version 2 (writes a raw .v1.bak backup).",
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

        # 0a-2. Surface overseer.validate_config() and declarative schema validation errors/warnings
        seen_val_errs: set[str] = set()
        seen_val_warns: set[str] = set()
        val_errors: list[str] = []
        val_warnings: list[str] = []
        try:
            from . import overseer as _overseer_mod

            ov_res = _overseer_mod.validate_config(cfg)
            for msg in ov_res.get("errors") or []:
                ms = str(msg)
                if ms.startswith("config_load_error:") and cfg.load_error:
                    continue
                if ms not in seen_val_errs:
                    seen_val_errs.add(ms)
                    val_errors.append(ms)
            for msg in ov_res.get("warnings") or []:
                ms = str(msg)
                if ms not in seen_val_warns:
                    seen_val_warns.add(ms)
                    val_warnings.append(ms)
        except Exception as exc:
            ms = f"overseer.validate_config failed: {type(exc).__name__}: {exc}"
            if ms not in seen_val_errs:
                seen_val_errs.add(ms)
                val_errors.append(ms)

        try:
            dc_errs, dc_warns = validate_config_data(cfg.data, require_schema_version=False)
            for ms in dc_errs:
                if ms not in seen_val_errs:
                    seen_val_errs.add(ms)
                    val_errors.append(ms)
            for ms in dc_warns:
                if ms not in seen_val_warns:
                    seen_val_warns.add(ms)
                    val_warnings.append(ms)
        except Exception as exc:
            ms = f"validate_config_data failed: {type(exc).__name__}: {exc}"
            if ms not in seen_val_errs:
                seen_val_errs.add(ms)
                val_errors.append(ms)

        for idx_e, err_msg in enumerate(val_errors):
            add(
                "err",
                f"config_validate_err_{idx_e}",
                "config",
                err_msg,
                "Fix fleet.config.json or run `lts-fleet overseer check-config`.",
            )
        for idx_w, warn_msg in enumerate(val_warnings):
            add("warn", f"config_validate_warn_{idx_w}", "config", warn_msg)

        # 0b. Backend plugin validation & live health check
        bcfg_raw = cfg.data.get("backend") if isinstance(cfg.data.get("backend"), dict) else {}
        configured_prov = str(bcfg_raw.get("provider") or "local").strip().lower()
        is_local_backend = backend_uses_local_compute(cfg)
        try:
            be = load_backend(cfg)
            is_local_backend = (be.name == "local") or backend_uses_local_compute(cfg)
            backend_health = (
                dict(backend_health_cached)
                if isinstance(backend_health_cached, dict)
                else _probe_backend_health(be, timeout_sec=8.0)
            )
            if not isinstance(backend_health, dict):
                add(
                    "err",
                    "backend",
                    "backend",
                    f"Compute backend: {be.name} (err: health_check() returned no valid status)",
                    "Verify backend node connectivity/toolchain and check `backend` in fleet.config.json.",
                )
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
                if len(nodes) > 1 or (len(nodes) == 1 and be.name != "local"):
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
        except PermissionError as exc:
            add(
                "warn",
                "backend",
                "backend",
                f"Custom backend plugin '{configured_prov}' skipped during passive doctor check: {exc}",
                "Trust this workspace via trust_workspace_plugins() (~/.lts-fleet/trusted_plugins.json) or add its root to LTS_FLEET_TRUSTED_PLUGIN_ROOTS to enable workspace plugins.",
            )
        except Exception as exc:
            add("err", "backend", "backend", f"Configured backend.provider failed to load: {exc}")

        # 0c. External blocker flag check (read-only)
        if cfg.paths.blocked_external_flag.is_file():
            try:
                blocked_external_msg = redact_text_secrets(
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

    # 2. Core binaries (run independent probes concurrently)
    git_bin = cfg.tool_bin("git_bin", ("git",))
    gh_bin = cfg.tool_bin("gh_bin", _gh_bin_names())
    curl_bin = cfg.tool_bin("curl_bin", _curl_bin_names())
    bash_bin = cfg.resolve_bash()

    def _probe_git() -> tuple[bool, list[tuple[str, str, str, str, str]]]:
        items: list[tuple[str, str, str, str, str]] = []
        if not git_bin:
            items.append(("err", "git", "toolchain", "git not found in PATH", "Install Git (on Windows: Git for Windows)."))
            return False, items
        ver_res, ver_err = _doctor_probe_run([git_bin, "--version"], timeout=5)
        if ver_err or ver_res is None or ver_res.returncode != 0:
            detail = ver_err or sanitize_error_for_client(
                (ver_res.stderr or ver_res.stdout or f"exit {ver_res.returncode}").strip()
                if ver_res is not None
                else "no output",
                max_len=160,
            )
            items.append((
                "err",
                "git",
                "toolchain",
                f"git probe failed ({git_bin}): {detail}",
                "Verify tools.git_bin points to a working git executable.",
            ))
            return False, items
        if toolchain_only:
            items.append(("ok", "git", "toolchain", f"git: {git_bin}", ""))
            return True, items
        id_prefix = (
            [git_bin, *_git_win_flags(), "-C", str(cfg.paths.oma_root)]
            if (cfg.paths.oma_root / ".git").exists()
            else [git_bin, *_git_win_flags()]
        )
        r_id, err_id = _doctor_probe_run(
            [*id_prefix, "config", "--get-regexp", r"^user\.(name|email)$"],
            timeout=5,
        )
        id_blob = ((r_id.stderr or "") + "\n" + (r_id.stdout or "")) if r_id is not None else ""
        dubious = r_id is not None and (r_id.returncode == 128 or "dubious ownership" in id_blob.lower())
        bad_rc = r_id is not None and r_id.returncode not in (0, 1)
        if err_id:
            items.append((
                "err",
                "git",
                "toolchain",
                f"git probe failed ({git_bin}): {err_id}",
                "Verify tools.git_bin points to a working git executable.",
            ))
            return False, items
        if dubious:
            items.append((
                "err",
                "git",
                "toolchain",
                f"git reported repository ownership error (safe.directory) on {cfg.paths.oma_root}",
                f'Run `git config --global --add safe.directory "{cfg.paths.oma_root.as_posix()}"`.',
            ))
            return False, items
        if bad_rc:
            bad_detail = sanitize_error_for_client(
                ((r_id.stderr or r_id.stdout or "") if r_id is not None else "").strip(),
                max_len=160,
            )
            rc_num = r_id.returncode if r_id is not None else "?"
            items.append((
                "err",
                "git",
                "toolchain",
                f"git config probe failed (rc={rc_num}): {bad_detail or 'unexpected error'}",
                "Verify tools.git_bin and repository permissions.",
            ))
            return False, items
        items.append(("ok", "git", "toolchain", f"git: {git_bin}", ""))
        u_name = ""
        u_email = ""
        for ln in (r_id.stdout or "").splitlines() if (r_id is not None and r_id.returncode == 0) else []:
            parts = ln.split(" ", 1)
            if len(parts) == 2:
                k_low = parts[0].strip().lower()
                if k_low == "user.name":
                    u_name = parts[1].strip()
                elif k_low == "user.email":
                    u_email = parts[1].strip()
        if u_name and u_email:
            items.append(("ok", "git_identity", "toolchain", f"git identity configured: {u_name} <{u_email}>", ""))
        else:
            items.append((
                "warn",
                "git_identity",
                "toolchain",
                "git user.name or user.email is unset (needed by upstream oma.sh PR fallback commits)",
                'Run `git config --global user.name "Your Name"` and `git config --global user.email "you@example.com"`.',
            ))
        return True, items

    def _probe_gh() -> list[tuple[str, str, str, str, str]]:
        if not gh_bin:
            return [(
                "err",
                "gh",
                "toolchain",
                "gh CLI not found — install GitHub CLI and run `gh auth login` (required by tools/oma.sh in both site and pr modes)",
                "Install GitHub CLI (https://cli.github.com) and run `gh auth login`.",
            )]
        if toolchain_only:
            return [("ok", "gh", "toolchain", f"gh: {gh_bin}", "")]
        if not allow_network:
            tok_res, tok_err = _doctor_probe_run([gh_bin, "auth", "token", "--hostname", "github.com"], timeout=5)
            if not tok_err and tok_res is not None and tok_res.returncode == 0 and (tok_res.stdout or "").strip():
                return [(
                    "ok",
                    "gh",
                    "toolchain",
                    f"gh token present locally (offline check): {gh_bin}",
                    "",
                )]
            return [(
                "warn",
                "gh",
                "toolchain",
                f"gh found ({gh_bin}), but live auth verification was skipped (offline doctor) and no local token was detected",
                "Run `lts-fleet doctor --online` or `gh auth login --hostname github.com`.",
            )]
        res, gh_err = _doctor_probe_run([gh_bin, "auth", "status", "--hostname", "github.com"], timeout=10)
        if gh_err:
            return [(
                "err",
                "gh",
                "toolchain",
                f"gh auth status failed ({gh_bin}): {gh_err}",
                "Verify network/keyring access and `gh auth status --hostname github.com` in your terminal, then refresh.",
            )]
        if res is not None and res.returncode == 0:
            return [("ok", "gh", "toolchain", f"gh authenticated: {gh_bin}", "")]
        gh_detail = sanitize_error_for_client(
            ((res.stderr or res.stdout or "") if res is not None else "").strip(),
            max_len=160,
        )
        detail_low = gh_detail.lower()
        is_net_err = any(tok in detail_low for tok in ("timeout", "could not resolve", "connection refused", "network", "tls", "eof", "502", "503", "504", "429"))
        if is_net_err:
            return [(
                "warn",
                "gh",
                "toolchain",
                f"gh auth check hit network/API error ({gh_detail or 'unreachable'})",
                "Retry `lts-fleet doctor --online` once network connectivity to github.com is restored.",
            )]
        detail_suffix = f" ({gh_detail})" if gh_detail else ""
        return [(
            "err",
            "gh",
            "toolchain",
            f"gh found ({gh_bin}) but github.com auth check failed{detail_suffix} — run `gh auth login --hostname github.com` (required by tools/oma.sh in both site and pr modes)",
            f"Run `gh auth login --hostname github.com` in your terminal and refresh.{f' Details: {gh_detail}' if gh_detail else ''}",
        )]

    def _probe_bash() -> list[tuple[str, str, str, str, str]]:
        if not bash_bin:
            tools_raw = cfg.data.get("tools") if isinstance(cfg.data.get("tools"), dict) else {}
            explicit_bash = str(tools_raw.get("bash_bin") or "").strip()
            if sys.platform == "win32" and explicit_bash:
                if is_wsl_bash_path(explicit_bash):
                    return [(
                        "err",
                        "bash",
                        "toolchain",
                        "WSL bash.exe (System32/SysWOW64/WindowsApps) is incompatible with tools/oma.sh; set tools.bash_bin to Git\\bin\\bash.exe.",
                        "Install Git for Windows and leave tools.bash_bin blank (or point it at Git\\bin\\bash.exe).",
                    )]
                return [(
                    "err",
                    "bash",
                    "toolchain",
                    f"Configured tools.bash_bin is invalid or missing: {explicit_bash}",
                    "Leave tools.bash_bin blank to auto-detect Git Bash, or point it at Git\\bin\\bash.exe.",
                )]
            wsl_rejected = False
            if sys.platform == "win32":
                which_b = which_no_cwd("bash")
                if which_b and is_wsl_bash_path(which_b):
                    wsl_rejected = True
            if wsl_rejected:
                return [(
                    "err",
                    "bash",
                    "toolchain",
                    "WSL bash.exe (System32/SysWOW64/WindowsApps) is incompatible with tools/oma.sh; install Git for Windows Bash and set tools.bash_bin to its bin\\bash.exe.",
                    "Install Git for Windows and leave tools.bash_bin blank (or point it at Git\\bin\\bash.exe).",
                )]
            return [(
                "err",
                "bash",
                "toolchain",
                "bash not found (required by upstream tools/oma.sh). On Windows, install Git for Windows.",
                "Install Git for Windows or ensure bash is on PATH.",
            )]
        items: list[tuple[str, str, str, str, str]] = [("ok", "bash", "toolchain", f"bash: {bash_bin}", "")]
        tools_raw = cfg.data.get("tools") if isinstance(cfg.data.get("tools"), dict) else {}
        explicit_bash = str(tools_raw.get("bash_bin") or "").strip()
        if sys.platform == "win32" and explicit_bash and is_wsl_bash_path(explicit_bash):
            items.append((
                "warn",
                "bash_override",
                "toolchain",
                f"Configured tools.bash_bin ({explicit_bash}) points to WSL bash.exe and was overridden with {bash_bin}.",
                "Leave tools.bash_bin blank or set it to Git\\bin\\bash.exe.",
            ))
        with contextlib.ExitStack() as stack:
            td_path: Path | None = None
            existing_shims: Path | None = None
            try:
                existing_shims = cfg.ensure_tool_shims(create=False)
            except OSError:
                existing_shims = None
            if existing_shims is None:
                td_path = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="lts_doc_shims_")))
            try:
                oma_env = _resolve_doctor_oma_env(cfg, bash_bin, td_path)
            except OSError:
                td_path = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="lts_doc_shims_")))
                oma_env = _resolve_doctor_oma_env(cfg, bash_bin, td_path)
            oma_env = _strip_elan_bin_from_path(oma_env, cfg)

            probe_script = (
                "python3 -c 'import sys; assert sys.version_info >= (3, 10)' >/dev/null 2>&1 "
                "&& echo __LTS_PY_OK__ || echo __LTS_PY_FAIL__; "
                'to_p="$(command -v timeout 2>/dev/null || true)"; '
                'to_norm="$(printf "%s" "$to_p" | tr "\\\\" "/")"; '
                'case "$to_norm" in '
                '""|*[Ss][Yy][Ss][Tt][Ee][Mm]32/timeout*|*[Ss][Yy][Ss][Ww][Oo][Ww]64/timeout*|*[Ss][Yy][Ss][Nn][Aa][Tt][Ii][Vv][Ee]/timeout*) '
                "echo __LTS_TO_FAIL__ ;; "
                "*) timeout 5 true >/dev/null 2>&1 && echo __LTS_TO_OK__ || echo __LTS_TO_FAIL__ ;; "
                "esac"
            )
            rt_res, rt_err = _doctor_probe_run([bash_bin, "-c", probe_script], env=oma_env, timeout=15)
            if rt_err or rt_res is None:
                items.append((
                    "err",
                    "bash_runtime",
                    "toolchain",
                    f"bash runtime probe failed ({bash_bin}): {rt_err or 'no output'}",
                    "Ensure tools.bash_bin points to a working bash executable.",
                ))
            else:
                out_lines = {ln.strip() for ln in (rt_res.stdout or "").splitlines()}
                py_ok = "__LTS_PY_OK__" in out_lines
                to_ok = "__LTS_TO_OK__" in out_lines
                if py_ok and to_ok:
                    items.append(("ok", "bash_runtime", "toolchain", "bash runtime has python3 >= 3.10 and timeout (required by oma.sh/check.sh)", ""))
                else:
                    if not py_ok:
                        py_hint = (
                            "Ensure Python >= 3.10 is available as `python3` in bash PATH "
                            "(or use the portable release bundle / standard Python 3.10+)."
                        )
                        items.append((
                            "err",
                            "bash_runtime_python3",
                            "toolchain",
                            f"bash runtime missing working python3 >= 3.10 ({py_hint})",
                            py_hint,
                        ))
                    if not to_ok:
                        to_hint = (
                            "Install Homebrew coreutils (`brew install coreutils` for gtimeout)"
                            if sys.platform == "darwin"
                            else "Install GNU coreutils so GNU `timeout` (not Windows System32/timeout.exe) is available in bash PATH"
                        )
                        items.append((
                            "err",
                            "bash_runtime_timeout",
                            "toolchain",
                            f"bash runtime missing working GNU `timeout` command ({to_hint})",
                            to_hint,
                        ))
        return items

    with ThreadPoolExecutor(max_workers=4) as _probe_pool:
        f_git = _probe_pool.submit(_probe_git)
        f_gh = _probe_pool.submit(_probe_gh)
        f_bash = _probe_pool.submit(_probe_bash)
        git_ok, git_items = f_git.result()
        gh_items = f_gh.result()
        bash_items = f_bash.result()

    for tup in git_items:
        add(*tup)
    for tup in gh_items:
        add(*tup)
    if curl_bin:
        add("ok", "curl", "toolchain", f"curl: {curl_bin}")
    else:
        add("warn", "curl", "toolchain", "curl not found; falling back to Python urllib (may hit Cloudflare challenges on lefttosolve.com)")
    for tup in bash_items:
        add(*tup)

    env = cfg.resolve_elan_env()
    lake_bin = cfg.resolve_lake(env)
    if lake_bin:
        add("ok", "lake", "toolchain", f"lake/elan: {lake_bin}")
    elif is_local_backend:
        add(
            "err",
            "lake",
            "toolchain",
            "lake not found — install Lean 4 via elan (https://lean-lang.org/install/)",
            "Install Lean 4 via https://lean-lang.org/install/, or locate an existing elan folder.",
        )
    else:
        add("ok", "lake", "toolchain", "local lake not needed (remote backend handles compilation)")

    sub_cfg = _sub_cfg(cfg)
    sub_mode = str(sub_cfg.get("mode", "site")).strip().lower()
    if toolchain_only:
        if sub_mode == "site":
            skg = cfg.resolve_ssh_keygen()
            if skg:
                add("ok", "ssh_keygen", "toolchain", f"ssh-keygen: {skg}")
            else:
                add(
                    "err",
                    "ssh_keygen",
                    "toolchain",
                    "ssh-keygen not found (required by oma.sh for OMA_SUBMIT=site signing)",
                    "Install OpenSSH or Git for Windows so ssh-keygen is available.",
                )
        toolchain_errors = sum(1 for c in checks if c["category"] == "toolchain" and c["status"] == "err")
        return {
            "ts": utc_now_iso(),
            "schema_version": cfg.data.get("schema_version"),
            "pools": cfg.pools,
            "active_harnesses": cfg.active_harnesses(),
            "backend_health": None,
            "blocked_external": None,
            "interrupted_artifacts": [],
            "healed": healed,
            "auto_heal_errors": auto_heal_errors,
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
            "has_config": cfg.config_path.is_file(),
            "initialized": False,
            "prerequisites_ok": toolchain_errors == 0,
            "missing_workers": [],
            "missing_submitters": [],
            "bwrap_incompatible_submitters": [],
            "errors": errors,
            "warnings": warns,
            "ok": errors == 0,
            "checks": checks,
        }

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
        else:
            bw_ok, bw_err = _bwrap_is_usable()
            if not bw_ok:
                add(
                    "err",
                    "oma_sandbox",
                    "submission",
                    f"submission.oma_sandbox='on' is enabled, but `bwrap` (bubblewrap) failed functional probe: {bw_err}",
                    "Install bubblewrap / enable unprivileged user namespaces, or set submission.oma_sandbox to 'auto'/'off'.",
                )
            else:
                add("ok", "oma_sandbox", "submission", "Linux bwrap sandbox passed functional probe for submission.oma_sandbox='on'")

    want_fc = ""
    ws_root = cfg.paths.root
    shared_pkgs = cfg.paths.fc_root / ".lake" / "packages"
    oma_present = readiness["oma_present"]
    if oma_present:
        add("ok", "oma_repo", "repos", f"open-math-agents clone present: {cfg.paths.oma_root}")
        want_fc = _read_pinned_fc_commit(cfg.paths.oma_root)
        if git_ok and git_bin:
            up_sha = _git_rev_parse(git_bin, cfg.paths.oma_root, "refs/remotes/upstream/main", boundary_root=ws_root)
            if up_sha:
                add("ok", "oma_upstream", "repos", f"upstream/main ref present ({up_sha[:12]})")
            else:
                add("err", "oma_upstream", "repos", "open-math-agents missing refs/remotes/upstream/main — re-run `lts-fleet init`")

            orig_url = _read_git_origin_url_fast(cfg.paths.oma_root, boundary_root=ws_root)
            if not orig_url:
                r_orig, err_orig = _doctor_probe_run([git_bin, *_git_win_flags(), "-C", str(cfg.paths.oma_root), "remote", "get-url", "origin"], timeout=5)
                orig_url = r_orig.stdout.strip() if (not err_orig and r_orig is not None and r_orig.returncode == 0) else ""
            safe_orig_url = redact_text_secrets(redact_url_userinfo(orig_url)) if orig_url else ""
            if _github_repo_slug(orig_url) == "lefttosolve2/open-math-agents":
                msg = (
                    f"open-math-agents origin points to read-only upstream ({safe_orig_url}). "
                    "Point origin to your writable fork https://github.com/<handle>/open-math-agents.git"
                )
                if sub_mode == "pr":
                    add("err", "oma_origin", "repos", msg)
                else:
                    add("warn", "oma_origin", "repos", msg + " (required for PR fallback and --allow-shorter)")
            elif orig_url:
                add("ok", "oma_origin", "repos", f"open-math-agents origin fork: {safe_orig_url}")

            if _repo_is_shallow(cfg.paths.oma_root, boundary_root=ws_root):
                add("ok", "oma_shallow", "repos", "open-math-agents uses lightweight shallow clone (--depth 1)")

            # Check for stale git locks (refs, index.lock, HEAD.lock, shallow.lock) across root & child repos
            all_lock_hits: list[Path] = []
            seen_lock_paths: set[str] = set()
            repos_to_scan: list[tuple[Path, bool, bool]] = [(cfg.paths.oma_root, True, True)]
            if readiness["fc_present"]:
                repos_to_scan.append((cfg.paths.fc_root, False, True))
            for w in cfg.worker_names:
                repos_to_scan.append((cfg.paths.worker_oma(w), True, False))
                repos_to_scan.append((cfg.paths.worker_fc(w), False, False))
            for sn in cfg.submitter_names:
                repos_to_scan.append((cfg.paths.submitter_oma(sn), True, False))
                repos_to_scan.append((cfg.paths.submitter_fc(sn), False, False))
            for lr, is_oma_r, is_root_r in repos_to_scan:
                if not os.path.lexists(str(lr / ".git")):
                    continue
                for lp in _find_stale_git_locks(
                    lr,
                    max_age_sec=0.0,
                    boundary_root=ws_root,
                    include_oma_refs=is_oma_r,
                    include_worktrees=is_root_r,
                ):
                    lp_s = str(lp)
                    if lp_s not in seen_lock_paths:
                        seen_lock_paths.add(lp_s)
                        all_lock_hits.append(lp)
            relevant_locks = [
                p for p in all_lock_hits
                if "refs" in p.parts or p.name in ("index.lock", "HEAD.lock", "shallow.lock")
            ]
            if relevant_locks:
                add(
                    "warn",
                    "git_ref_locks",
                    "repos",
                    f"Git lockfile(s) detected: {[p.name for p in relevant_locks[:6]]}",
                    "Verify no git operation is active; run `lts-fleet repair` if locks are stale.",
                )
    else:
        add("warn", "oma_repo", "repos", f"open-math-agents not cloned/complete at {cfg.paths.oma_root} (run `lts-fleet init`)")

    fc_present = readiness["fc_present"]
    if fc_present:
        add("ok", "fc_repo", "repos", f"formal-conjectures clone present: {cfg.paths.fc_root}")
        if git_ok and git_bin and want_fc:
            have_fc = _git_rev_parse(git_bin, cfg.paths.fc_root, "HEAD", boundary_root=ws_root)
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
            add("ok", "mathlib_cache", "repos", "Shared Mathlib .lake/packages cache warmed and verified")
        elif is_local_backend:
            add("err", "mathlib_cache", "repos", "Shared Mathlib cache missing or incomplete at formal-conjectures/.lake/packages/mathlib — run `lake exe cache get` or `lts-fleet init`")
    else:
        add("warn", "fc_repo", "repos", f"formal-conjectures not cloned yet at {cfg.paths.fc_root} (run `lts-fleet init`)")

    # Worker worktree checks
    good_workers = list(readiness["ready_workers"])
    bad_workers = list(readiness["missing_workers"])
    for w in good_workers:
        w_fc = cfg.paths.worker_fc(w)
        if git_ok and git_bin and want_fc and (w_fc / ".git").exists():
            wh = _git_rev_parse(git_bin, w_fc, "HEAD", boundary_root=ws_root)
            if wh and wh != want_fc:
                add("err", f"worker_{w}_fc_pin", "worktrees", f"worker-{w} formal-conjectures at {wh[:12]}, expected {want_fc[:12]}")
    for w in bad_workers:
        w_fc = cfg.paths.worker_fc(w)
        if is_local_backend and (w_fc / ".git").exists() and readiness["mathlib_present"]:
            if not _packages_link_is_valid(w_fc, shared_pkgs, self_contained=False, require_mathlib_olean=True):
                add(
                    "err",
                    f"worker_{w}_pkgs_link",
                    "worktrees",
                    f"worker-{w} .lake/packages link is missing, dangling, or points outside this workspace — run `lts-fleet repair`",
                )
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
        base_present = (
            _resolve_git_dir(s_oma, boundary_root=ws_root) is not None
            and (s_oma / "tools" / "oma.sh").is_file()
            and _resolve_git_dir(s_fc, boundary_root=ws_root) is not None
        )
        if base_present:
            if sname not in missing_submitters:
                add("ok", f"submitter_{sname}", "worktrees", f"Submitter '{sname}' checkout ready: {s_oma}")
            else:
                add("warn", f"submitter_{sname}", "worktrees", f"Submitter '{sname}' checkout incomplete: {s_oma} (re-run `lts-fleet init`)")
            if git_ok and git_bin and want_fc:
                sh = _git_rev_parse(git_bin, s_fc, "HEAD", boundary_root=ws_root)
                if sh and sh != want_fc:
                    add("err", f"submitter_{sname}_fc_pin", "worktrees", f"submitter '{sname}' formal-conjectures at {sh[:12]}, expected {want_fc[:12]}")
            if is_local_backend and not _packages_link_is_valid(
                s_fc,
                shared_pkgs,
                self_contained=bwrap_needed,
                require_mathlib_olean=True,
            ):
                add("err", f"submitter_{sname}_mathlib", "worktrees", f"submitter '{sname}' .lake/packages/mathlib missing, invalid, or misdirected — re-run `lts-fleet init`")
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
                        s_up = _git_rev_parse(git_bin, s_oma, "refs/remotes/upstream/main", boundary_root=ws_root)
                        if not s_up:
                            add(
                                "err",
                                f"submitter_{sname}_upstream",
                                "worktrees",
                                f"Self-contained submitter '{sname}' missing refs/remotes/upstream/main — re-run `lts-fleet init`",
                            )
                        s_orig = _read_git_origin_url_fast(s_oma, boundary_root=ws_root)
                        if not s_orig:
                            r_so, err_so = _doctor_probe_run(
                                [git_bin, *_git_win_flags(), "-C", str(s_oma), "remote", "get-url", "origin"],
                                timeout=5,
                            )
                            s_orig = r_so.stdout.strip() if (not err_so and r_so is not None and r_so.returncode == 0) else ""
                        safe_s_orig = redact_text_secrets(redact_url_userinfo(s_orig)) if s_orig else ""
                        if _github_repo_slug(s_orig) == "lefttosolve2/open-math-agents":
                            add(
                                "err" if sub_mode == "pr" else "warn",
                                f"submitter_{sname}_origin",
                                "worktrees",
                                f"Self-contained submitter '{sname}' origin points to read-only upstream ({safe_s_orig}) — re-run `lts-fleet init`",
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

    # SSH key & ssh-keygen checks for site mode (never dereference leaf or ancestor links)
    if sub_mode == "site":
        raw_ssh_cfg = str(sub_cfg.get("ssh_key_path") or "").strip()
        ssh_key: Path | None = None
        ssh_unsafe_err = ""
        if raw_ssh_cfg:
            safe_ok, safe_err = is_safe_ssh_key_path(raw_ssh_cfg)
            if not safe_ok:
                ssh_unsafe_err = safe_err
            else:
                expanded = Path(os.path.expandvars(raw_ssh_cfg)).expanduser()
                cand_key = expanded if expanded.is_absolute() else (cfg.paths.root / expanded)
                safe_ok2, safe_err2 = is_safe_ssh_key_path(cand_key)
                if not safe_ok2:
                    ssh_unsafe_err = safe_err2
                else:
                    ssh_key = cand_key
        ssh_valid = False
        ssh_empty = False
        if ssh_key is not None and not ssh_unsafe_err and not is_link_or_junction(ssh_key) and ssh_key.is_file():
            try:
                if ssh_key.stat().st_size > 0:
                    ssh_valid = True
                else:
                    ssh_empty = True
            except OSError:
                ssh_empty = True
        if ssh_unsafe_err:
            add(
                "err" if has_config else "warn",
                "ssh_key",
                "submission",
                f"submission.ssh_key_path rejected: {ssh_unsafe_err}",
                "Set submission.ssh_key_path to a regular file path inside ~/.ssh or the workspace with no symlink/junction components.",
            )
        elif ssh_valid:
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

    # Interrupted/partial workspace artifact check (skip redundant dry-run scan right after clean auto_heal)
    interrupted_artifacts: list[str] = []
    if not (auto_heal and not auto_heal_errors):
        try:
            rec_probe = recover_interrupted_workspace(cfg, include_broken_repos=False, dry_run=True)
            interrupted_artifacts = list(rec_probe.get("cleaned") or []) + list(rec_probe.get("fixed") or [])
        except Exception:
            interrupted_artifacts = []
    if interrupted_artifacts:
        preview = ", ".join(interrupted_artifacts[:3])
        extra = f" (+{len(interrupted_artifacts) - 3} more)" if len(interrupted_artifacts) > 3 else ""
        add(
            "warn",
            "interrupted_artifacts",
            "workspace",
            f"Found {len(interrupted_artifacts)} interrupted/temporary workspace artifact(s): {preview}{extra}",
            "Run `lts-fleet repair` or re-run the Setup Wizard to safely clean up or fix them.",
        )

    toolchain_errors = sum(1 for c in checks if c["category"] == "toolchain" and c["status"] == "err")
    return {
        "ts": utc_now_iso(),
        "schema_version": cfg.data.get("schema_version"),
        "pools": cfg.pools,
        "active_harnesses": cfg.active_harnesses(),
        "backend_health": backend_health,
        "blocked_external": blocked_external_msg or None,
        "interrupted_artifacts": interrupted_artifacts,
        "healed": healed,
        "auto_heal_errors": auto_heal_errors,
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


def run_doctor(cfg: FleetConfig, *, auto_heal: bool = False) -> int:
    """Preflight diagnostic verifying OS resources, toolchain, backend plugin, clones, worktrees, and submission config."""
    rep = collect_doctor_report(cfg, auto_heal=auto_heal)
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


_OMA_WORKER_SPARSE_PATTERNS: tuple[str, ...] = (
    "/tools/",
    "/data/catalog.json",
    "/data/twins.json",
    "/data/placeholders.json",
    "/data/extra.json",
    "/data/extra2.json",
    "/data/extra3.json.gz",
    "/data/cs_lean.json",
    "/content/physics/",
    "/content/biology/",
    "/content/cs/",
)
_OMA_ROOT_EXTRA_SPARSE_PATTERNS: tuple[str, ...] = (
    "/data/settled_elsewhere.json",
    "/data/settled_elsewhere/",
    "/content/open_review.json",
)


def _configure_sparse_oma(
    git_bin: str,
    repo: Path,
    *,
    include_content_dirs: bool = False,
    include_root_content: bool = False,
    do_checkout: bool = True,
    cfg: FleetConfig | None = None,
    env: dict[str, str] | None = None,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
    heartbeat_cb: Callable[[float], None] | None = None,
    max_attempts: int = 3,
) -> None:
    patterns = list(_OMA_WORKER_SPARSE_PATTERNS)
    if include_root_content:
        patterns.extend(_OMA_ROOT_EXTRA_SPARSE_PATTERNS)
    if include_content_dirs:
        patterns.extend(["/statements/", "/reductions/"])
    emit = log_cb or print
    git_env = _strip_git_trace_env(dict(env)) if env is not None else _github_git_env(cfg)
    attempts = max(1, int(max_attempts))
    rate_attempts = max(attempts, 5)
    rate_backoffs = (20.0, 45.0, 60.0, 75.0)
    net_backoffs = (3.0, 8.0, 15.0)

    def _run_with_retry(cmd: list[str], label: str, *, allow_non_transient_skip: bool = False) -> None:
        for attempt in range(1, rate_attempts + 1):
            try:
                _run_maybe_streamed(
                    cmd,
                    env=git_env,
                    check=True,
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                    heartbeat_cb=heartbeat_cb,
                    stall_timeout_sec=120.0,
                    timeout_sec=600.0,
                )
                return
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                if isinstance(exc, subprocess.TimeoutExpired):
                    err_blob = f"timed out after {int(exc.timeout or 120)}s"
                    is_transient = True
                    is_rate = False
                else:
                    err_blob = f"{exc.output or ''}\n{exc.stderr or ''}"
                    is_transient = bool(_TRANSIENT_GIT_CLONE_RE.search(err_blob))
                    is_rate = bool(_GIT_RATE_LIMIT_RE.search(err_blob))
                eff_attempts = rate_attempts if is_rate else attempts
                if attempt < eff_attempts and is_transient:
                    sched = rate_backoffs if is_rate else net_backoffs
                    wait_s = sched[min(attempt - 1, len(sched) - 1)]
                    if is_rate:
                        emit(
                            f"[{label}] GitHub is rate-limiting requests (HTTP 429 — nothing you did); "
                            f"retrying in {int(wait_s)}s (attempt {attempt}/{eff_attempts})..."
                        )
                    else:
                        emit(
                            f"[{label}] Transient git network/stall error "
                            f"(attempt {attempt}/{eff_attempts}); retrying in {int(wait_s)}s..."
                        )
                    if cancel_event is not None:
                        if cancel_event.wait(timeout=wait_s):
                            raise RuntimeError("Provisioning cancelled.")
                    else:
                        time.sleep(wait_s)
                    continue
                if allow_non_transient_skip and not is_transient and (repo / "tools" / "oma.sh").is_file():
                    return
                raise

    if log_cb is not None:
        scope_lbl = "tools, core data, review index" if include_root_content else "tools, core data"
        if include_content_dirs:
            scope_lbl += ", statements, reductions"
        log_cb(f"[sparse] Configuring lean checkout ({scope_lbl})...")

    _run_with_retry(
        [git_bin, *_git_win_flags(), "-C", str(repo), "sparse-checkout", "set", "--no-cone", *patterns],
        "sparse",
        allow_non_transient_skip=True,
    )
    need_co = do_checkout and (
        not (repo / "tools" / "oma.sh").is_file()
        or (include_root_content and not (repo / "data" / "catalog.json").is_file())
    )
    if need_co:
        if log_cb is not None:
            log_cb("[sparse] Checking out required files...")
        _run_with_retry(
            [git_bin, *_git_win_flags(), "-C", str(repo), "checkout", "--progress", "--force", "HEAD"],
            "sparse",
            allow_non_transient_skip=False,
        )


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
    boundary = cfg.paths.root if cfg is not None else None
    r_orig = _run([git_bin, *_git_win_flags(), "-C", str(oma_root), "remote", "get-url", "origin"], check=False, capture=True, timeout=15)
    orig_u = r_orig.stdout.strip() if r_orig.returncode == 0 else ""
    if orig_u:
        r_cur = _run([git_bin, *_git_win_flags(), "-C", str(w_oma), "remote", "get-url", "origin"], check=False, capture=True, timeout=15)
        if r_cur.returncode != 0:
            _run([git_bin, *_git_win_flags(), "-C", str(w_oma), "remote", "add", "origin", orig_u], check=False, capture=True, timeout=15)
        elif r_cur.stdout.strip() != orig_u:
            _run([git_bin, *_git_win_flags(), "-C", str(w_oma), "remote", "set-url", "origin", orig_u], check=False, capture=True, timeout=15)

    r_up = _run([git_bin, *_git_win_flags(), "-C", str(w_oma), "remote", "get-url", "upstream"], check=False, capture=True, timeout=15)
    if r_up.returncode != 0:
        _run([git_bin, *_git_win_flags(), "-C", str(w_oma), "remote", "add", "upstream", OMA_UPSTREAM_URL], check=False, capture=True, timeout=15)
    elif r_up.stdout.strip() != OMA_UPSTREAM_URL:
        _run([git_bin, *_git_win_flags(), "-C", str(w_oma), "remote", "set-url", "upstream", OMA_UPSTREAM_URL], check=False, capture=True, timeout=15)

    # First try local fast fetch from oma_root's refs/remotes/upstream/main (serialized with claims/send.lock)
    root_up = _git_rev_parse(git_bin, oma_root, "refs/remotes/upstream/main", boundary_root=boundary)
    cur_up = _git_rev_parse(git_bin, w_oma, "refs/remotes/upstream/main", boundary_root=boundary)
    if root_up and cur_up == root_up:
        return

    local_ok = False
    if root_up:
        if _has_live_batch_lock(w_oma):
            warn_msg = f"[warn] Skipping local upstream/main sync for {w_oma.name}: active batch lock."
            if log_cb is not None:
                log_cb(warn_msg)
            if warnings is not None:
                warnings.append(warn_msg)
            return
        send_tok: str | None = None
        if cfg is not None:
            deadline = time.monotonic() + 15.0
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise RuntimeError("Provisioning cancelled.")
                send_tok = _acquire_send_lock(cfg, "provision-bwrap-sync")
                if send_tok is not None:
                    break
                if time.monotonic() >= deadline:
                    warn_msg = f"[warn] Deferred local upstream/main sync for {w_oma.name}: claims/send.lock busy."
                    if log_cb is not None:
                        log_cb(warn_msg)
                    if warnings is not None:
                        warnings.append(warn_msg)
                    return
                time.sleep(0.2)
        try:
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
            local_ok = r_loc.returncode == 0 and bool(_git_rev_parse(git_bin, w_oma, "refs/remotes/upstream/main", boundary_root=boundary))
        finally:
            if cfg is not None and send_tok is not None:
                _release_send_lock(cfg, send_tok)
    if not local_ok:
        _fetch_upstream_main_locked(
            git_bin,
            w_oma,
            cfg=cfg,
            log_cb=log_cb,
            cancel_event=cancel_event,
            warnings=warnings,
        )
    if not _git_rev_parse(git_bin, w_oma, "refs/remotes/upstream/main", boundary_root=boundary):
        warn_msg = f"[warn] Self-contained checkout {w_oma} still lacks refs/remotes/upstream/main after sync."
        if log_cb is not None:
            log_cb(warn_msg)
        else:
            print(warn_msg, file=sys.stderr)
        if warnings is not None:
            warnings.append(warn_msg)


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
    cfg: FleetConfig | None = None,
    allow_network: bool = True,
    force: bool = True,
    max_lock_age_sec: float = _DEFAULT_GIT_LOCK_MIN_AGE_SEC,
) -> bool:
    """Align a worker/submitter `formal-conjectures` checkout to `want_fc_commit` and verify HEAD."""
    if not want_fc_commit:
        return True
    try:
        want_fc_commit = validate_git_sha(want_fc_commit, allow_head=(want_fc_commit == "HEAD"))
    except ValueError:
        return False
    boundary = cfg.paths.root if cfg is not None else None
    _clear_stale_git_locks(w_fc, max_age_sec=max_lock_age_sec, boundary_root=boundary)
    expected_sha = want_fc_commit if want_fc_commit != "HEAD" else (_git_rev_parse(git_bin, fc_root, "HEAD", boundary_root=boundary) or "")
    if (
        expected_sha
        and _git_rev_parse(git_bin, w_fc, "HEAD", boundary_root=boundary) == expected_sha
        and _fc_checkout_is_complete(w_fc, fc_root)
    ):
        return True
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
        if not has_local and allow_network:
            git_env = _github_git_env(cfg)
            r_up = _run(
                [git_bin, *_git_win_flags(), "-C", str(w_fc), "fetch", "--depth=1", "--filter=blob:none", "--no-tags", FC_UPSTREAM_URL, want_fc_commit],
                env=git_env,
                check=False,
                capture=True,
                timeout=120,
            )
            if r_up.returncode != 0:
                r_orig, err_orig = _doctor_probe_run(
                    [git_bin, *_git_win_flags(), "-C", str(w_fc), "remote", "get-url", "origin"],
                    timeout=5,
                )
                orig_url = r_orig.stdout.strip() if (not err_orig and r_orig is not None and r_orig.returncode == 0) else ""
                orig_env = git_env if _is_github_https_url(orig_url) else _plain_git_env(cfg)
                _run(
                    [git_bin, *_git_win_flags(), "-C", str(w_fc), "fetch", "--depth=1", "--no-tags", "origin", want_fc_commit],
                    env=orig_env,
                    check=False,
                    capture=True,
                    timeout=120,
                )
    if not has_local and not allow_network:
        return False

    co_flags = ["--force", "--detach"] if force else ["--detach"]
    r_co = _run(
        [git_bin, *_git_win_flags(), "-C", str(w_fc), "checkout", *co_flags, want_fc_commit],
        check=False,
        capture=True,
        timeout=120,
    )
    if r_co.returncode != 0:
        return False
    if not expected_sha:
        return True
    return _git_rev_parse(git_bin, w_fc, "HEAD", boundary_root=boundary) == expected_sha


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
        pid = _extract_pid_from_temp_name(cand.name, (prefix,), suffix="", pid_from_end=True)
        if pid is None or not _is_temp_dir_safe_to_remove(cand, pid):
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


def _repair_worktree_after_move(
    git_bin: str,
    root_repo: Path,
    wt_dir: Path,
    *,
    boundary_root: Path | None = None,
) -> bool:
    """Update git worktree admin metadata after atomically renaming a staged worktree into its final path."""
    dot_git = wt_dir / ".git"
    if is_link_or_junction(dot_git) or not dot_git.is_file():
        return False
    root_gdir = _resolve_git_dir(root_repo, boundary_root=boundary_root)
    if root_gdir is None:
        return False
    admin_dir = _resolve_git_dir(wt_dir, boundary_root=boundary_root)
    if admin_dir is None:
        return False
    try:
        wt_admin_root = (root_gdir / "worktrees").resolve()
        admin_res = admin_dir.resolve()
        admin_res.relative_to(wt_admin_root)
    except (OSError, ValueError):
        return False
    gitdir_file = admin_res / "gitdir"
    if is_link_or_junction(gitdir_file):
        return False
    res = _run(
        [git_bin, *_git_win_flags(), "-C", str(root_repo), "worktree", "repair", "--", str(wt_dir)],
        check=False,
        capture=True,
        timeout=30,
    )
    if res.returncode == 0:
        return True
    if gitdir_file.is_file() and not is_link_or_junction(gitdir_file):
        try:
            atomic_write_text(gitdir_file, dot_git.resolve().as_posix() + "\n")
            return True
        except OSError:
            return False
    return False


def _repair_detached_staging_worktrees(
    cfg: FleetConfig,
    git_bin: str | None,
    worker_dirs: Sequence[Path],
    *,
    dry_run: bool = False,
) -> list[str]:
    """Repair worktree admin back-pointers orphaned between staging rename and `worktree repair` before pruning."""
    results: list[str] = []
    ws_root = cfg.paths.root
    repo_pairs = (
        ("open-math-agents", cfg.paths.oma_root),
        ("formal-conjectures", cfg.paths.fc_root),
    )
    for w_dir in worker_dirs:
        if is_link_or_junction(w_dir) or not w_dir.is_dir():
            continue
        for sub_name, root_repo in repo_pairs:
            wt_dir = w_dir / sub_name
            dot_git = wt_dir / ".git"
            if is_link_or_junction(dot_git) or not dot_git.is_file():
                continue
            root_gdir = _resolve_git_dir(root_repo, boundary_root=ws_root)
            admin_dir = _resolve_git_dir(wt_dir, boundary_root=ws_root)
            if root_gdir is None or admin_dir is None:
                continue
            try:
                admin_dir.resolve().relative_to((root_gdir / "worktrees").resolve())
            except (OSError, ValueError):
                continue
            gitdir_file = admin_dir / "gitdir"
            if is_link_or_junction(gitdir_file) or not gitdir_file.is_file():
                continue
            try:
                recorded = gitdir_file.read_text(encoding="utf-8", errors="replace").strip()
                expected = dot_git.resolve().as_posix()
            except OSError:
                continue
            norm_rec = os.path.normcase(os.path.normpath(recorded)) if recorded else ""
            norm_exp = os.path.normcase(os.path.normpath(expected))
            if norm_rec == norm_exp:
                continue
            rec_exists = False
            if recorded and not is_unc_or_network_path(recorded):
                try:
                    rec_exists = os.path.lexists(recorded)
                except OSError:
                    rec_exists = False
            if "_staging_" not in recorded and rec_exists:
                continue
            rel_wt = f"workers/{w_dir.name}/{sub_name}"
            if dry_run:
                results.append(f"Detached staging worktree metadata: {rel_wt}")
                continue
            repaired = False
            if git_bin:
                repaired = _repair_worktree_after_move(
                    git_bin, root_repo, wt_dir, boundary_root=ws_root
                )
            elif not is_link_or_junction(gitdir_file):
                try:
                    atomic_write_text(gitdir_file, expected + "\n")
                    repaired = True
                except OSError:
                    repaired = False
            if repaired:
                results.append(f"Repaired detached worktree metadata: {rel_wt}")
    return results


def _populate_worktree_dir(
    cfg: FleetConfig,
    base: Path,
    name: str,
    git_bin: str,
    fc_packages_target: Path | None,
    *,
    is_submitter: bool = False,
    want_fc_commit: str = "",
    skip_prune: bool = False,
    root_locks: dict[str, threading.Lock] | None = None,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
    warnings: list[str] | None = None,
) -> None:
    emit = log_cb or print
    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError("Provisioning cancelled.")
    if want_fc_commit:
        want_fc_commit = validate_git_sha(want_fc_commit)

    ws_root = cfg.paths.root
    w_oma = base / "open-math-agents"
    w_fc = base / "formal-conjectures"
    w_scratch = base / "scratch"
    base.mkdir(parents=True, exist_ok=True)
    w_scratch.mkdir(parents=True, exist_ok=True)

    self_contained = is_submitter and _needs_self_contained_bwrap_checkout(cfg)
    if is_link_or_junction(w_fc):
        raise _ManualReviewError(f"Refusing symlink/junction checkout directory: {w_fc}")
    w_fc_lake = w_fc / ".lake"
    w_fc_pkgs = w_fc_lake / "packages"
    if os.path.lexists(_win_long_path(w_fc_lake)) and is_link_or_junction(w_fc_lake):
        raise _ManualReviewError(f"Refusing symlink/junction .lake directory: {w_fc_lake}")
    converting_oma = self_contained and (w_oma / ".git").is_file()
    converting_fc = self_contained and (cfg.paths.fc_root / ".git").exists() and (w_fc / ".git").is_file()
    converting_pkgs = self_contained and is_link_or_junction(w_fc_pkgs)
    rebuilding_missing_pkgs = (
        self_contained
        and bool(fc_packages_target and (fc_packages_target / "mathlib").is_dir())
        and (w_fc / ".git").exists()
        and (not os.path.lexists(_win_long_path(w_fc_pkgs)))
    )
    deconverting_pkgs = (
        is_submitter
        and (not self_contained)
        and os.path.lexists(_win_long_path(w_fc_pkgs))
        and (not is_link_or_junction(w_fc_pkgs))
    )

    oma_lock = (root_locks or {}).get("oma") or contextlib.nullcontext()
    fc_lock = (root_locks or {}).get("fc") or contextlib.nullcontext()
    plain_env = _plain_git_env(cfg)
    _lazy_gh_env: list[dict[str, str] | None] = [None]

    def _get_git_env() -> dict[str, str]:
        if _lazy_gh_env[0] is None:
            _lazy_gh_env[0] = _github_git_env(cfg, base_env=plain_env)
        return _lazy_gh_env[0]

    def _prune_root(root_repo: Path, lock_ctx: Any) -> None:
        if skip_prune:
            return
        with lock_ctx:
            _run([git_bin, *_git_win_flags(), "-C", str(root_repo), "worktree", "prune"], check=False, capture=True, timeout=30)

    # Guard live submitters, batch locks, and active compiles before converting/deconverting submitter layouts
    if converting_oma or converting_fc or converting_pkgs or deconverting_pkgs or rebuilding_missing_pkgs:
        dstat = daemon_status(cfg, only="submitter")
        running_subs = [str(d.get("name")) for d in dstat.get("daemons", []) if d.get("running")]
        if running_subs:
            action_lbl = "replace self-contained packages for" if deconverting_pkgs else "convert"
            raise RuntimeError(
                f"Cannot {action_lbl} submitter '{name}' while submitter "
                f"daemon(s) are running ({', '.join(running_subs)}). "
                "Stop submitters first with `lts-fleet down --only submitter` and re-run `lts-fleet init`."
            )
        if _has_live_batch_lock(w_oma, cfg=cfg):
            raise RuntimeError(
                f"Cannot convert submitter '{name}' while an active oma.sh batch lock exists in {w_oma / '.oma' / 'batch'}. "
                "Stop submitters first with `lts-fleet down --only submitter` and wait for active sends to finish."
            )
        if _has_active_compile_slots(cfg):
            raise RuntimeError(
                f"Cannot convert submitter '{name}' while local Lean compile slots are active. "
                "Wait for active compiles to finish and re-run `lts-fleet init`."
            )

    # 1. open-math-agents checkout (self-contained local clone for Linux bwrap submitters; worktree otherwise)
    oma_ready = (
        _resolve_git_dir(w_oma, boundary_root=ws_root) is not None
        and (w_oma / "tools" / "oma.sh").is_file()
        and (
            not (cfg.paths.oma_root / "tools" / "lint.py").is_file()
            or (w_oma / "tools" / "lint.py").is_file()
        )
    )
    shared_pkgs = cfg.paths.fc_root / ".lake" / "packages"
    pkg_stamp = _compute_packages_stamp(cfg.paths.fc_root, want_fc_commit) if (self_contained and fc_packages_target) else ""

    def _self_contained_oma_healthy() -> bool:
        if not (self_contained and oma_ready and not converting_oma):
            return False
        root_up = _git_rev_parse(git_bin, cfg.paths.oma_root, "refs/remotes/upstream/main", boundary_root=ws_root)
        cur_up = _git_rev_parse(git_bin, w_oma, "refs/remotes/upstream/main", boundary_root=ws_root)
        if not cur_up or (root_up and cur_up != root_up):
            return False
        ro_u = _read_git_origin_url_fast(cfg.paths.oma_root, boundary_root=ws_root)
        if not ro_u:
            r_ro, _ = _doctor_probe_run([git_bin, *_git_win_flags(), "-C", str(cfg.paths.oma_root), "remote", "get-url", "origin"], timeout=5)
            ro_u = r_ro.stdout.strip() if (r_ro is not None and r_ro.returncode == 0) else ""
        wo_u = _read_git_origin_url_fast(w_oma, boundary_root=ws_root)
        if not wo_u:
            r_wo, _ = _doctor_probe_run([git_bin, *_git_win_flags(), "-C", str(w_oma), "remote", "get-url", "origin"], timeout=5)
            wo_u = r_wo.stdout.strip() if (r_wo is not None and r_wo.returncode == 0) else ""
        if ro_u and wo_u != ro_u:
            return False
        return True

    def _fc_healthy_for_fast_skip() -> bool:
        if not (cfg.paths.fc_root / ".git").exists():
            return True
        if (
            _resolve_git_dir(w_fc, boundary_root=ws_root) is None
            or not _fc_checkout_is_complete(w_fc, cfg.paths.fc_root)
            or (want_fc_commit and _git_rev_parse(git_bin, w_fc, "HEAD", boundary_root=ws_root) != want_fc_commit)
        ):
            return False
        if fc_packages_target and (fc_packages_target / "mathlib").is_dir():
            if not _packages_link_is_valid(w_fc, shared_pkgs, self_contained=self_contained, require_mathlib_olean=False):
                return False
            if self_contained:
                stamp_p = w_fc / ".lake" / "packages" / _PACKAGES_STAMP_FILE
                try:
                    if not (stamp_p.is_file() and stamp_p.read_text(encoding="utf-8", errors="replace").strip() == pkg_stamp):
                        return False
                except OSError:
                    return False
        return True

    # Fast-skip already-healthy worker/submitter checkout (including self-contained bwrap submitters)
    if (
        oma_ready
        and not converting_oma
        and not converting_fc
        and not converting_pkgs
        and not deconverting_pkgs
        and (not self_contained or _self_contained_oma_healthy())
        and _fc_healthy_for_fast_skip()
    ):
        return
    if converting_oma:
        _sweep_stale_tmp_dirs(base, f".{w_oma.name}.bwrap.")
        _sweep_stale_tmp_dirs(base, f".{w_oma.name}.old.")
        tmp_oma = base / f".{w_oma.name}.bwrap.{os.getpid()}.tmp"
        _rmtree_safe(tmp_oma)
        try:
            emit(f"  [clone-bwrap] Converting {w_oma} to self-contained checkout (preserving .oma/proofs/reductions/statements)...")
            _run_maybe_streamed(
                [git_bin, *_git_win_flags(), "clone", "--local", "--no-checkout", str(cfg.paths.oma_root), str(tmp_oma)],
                env=plain_env,
                log_cb=log_cb,
                cancel_event=cancel_event,
                proc_hook=proc_hook,
                stall_timeout_sec=120.0,
                timeout_sec=600.0,
            )
            _configure_sparse_oma(
                git_bin,
                tmp_oma,
                include_content_dirs=False,
                cfg=cfg,
                env=_get_git_env(),
                log_cb=log_cb,
                cancel_event=cancel_event,
                proc_hook=proc_hook,
            )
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
            _prune_root(cfg.paths.oma_root, oma_lock)
        except BaseException:
            try:
                _rmtree_safe(tmp_oma)
            except OSError:
                pass
            raise
    elif not oma_ready:
        guard_msg = _check_oma_replace_guard(
            cfg,
            w_oma,
            f"workers/{name}/open-math-agents",
            git_bin=git_bin,
        )
        if guard_msg:
            raise _ManualReviewError(guard_msg)
        if os.path.lexists(str(w_oma)):
            _rmtree_safe(w_oma)
        _prune_root(cfg.paths.oma_root, oma_lock)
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
                        "--no-checkout",
                        str(cfg.paths.oma_root),
                        str(tmp_oma),
                    ],
                    env=plain_env,
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                    stall_timeout_sec=120.0,
                    timeout_sec=600.0,
                )
                _configure_sparse_oma(
                    git_bin,
                    tmp_oma,
                    include_content_dirs=False,
                    cfg=cfg,
                    env=_get_git_env(),
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                )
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
            with oma_lock:
                _run_maybe_streamed(
                    [git_bin, *_git_win_flags(), "-C", str(cfg.paths.oma_root), "worktree", "add", "--no-checkout", "--detach", "--", str(w_oma), "HEAD"],
                    env=_plain_git_env(cfg),
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                    stall_timeout_sec=120.0,
                    timeout_sec=300.0,
                )
            _configure_sparse_oma(
                git_bin,
                w_oma,
                include_content_dirs=False,
                include_root_content=False,
                do_checkout=True,
                cfg=cfg,
                env=_get_git_env(),
                log_cb=log_cb,
                cancel_event=cancel_event,
                proc_hook=proc_hook,
            )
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
                    [git_bin, *_git_win_flags(), "clone", "--local", "--no-checkout", str(cfg.paths.fc_root), str(tmp_fc)],
                    env=plain_env,
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                    stall_timeout_sec=120.0,
                    timeout_sec=600.0,
                )
                target_ref = want_fc_commit or "HEAD"
                if not _sync_w_fc_commit(
                    git_bin, tmp_fc, cfg.paths.fc_root, target_ref, self_contained=True, cfg=cfg
                ):
                    raise RuntimeError(f"Failed to align self-contained {w_fc} to commit {target_ref}.")
                if not _fc_checkout_is_complete(tmp_fc, cfg.paths.fc_root):
                    raise RuntimeError(f"Self-contained checkout {w_fc} is missing required Lean project files.")
                _configure_git_repo_win(git_bin, tmp_fc)
                _swap_dir_into_place(tmp_fc, w_fc)
                _prune_root(cfg.paths.fc_root, fc_lock)
            except BaseException:
                try:
                    _rmtree_safe(tmp_fc)
                except OSError:
                    pass
                raise
        else:
            # Detect damaged partial w_fc checkouts (e.g. only .git without lean-toolchain/lakefile)
            if _resolve_git_dir(w_fc, boundary_root=ws_root) is not None and not _fc_checkout_is_complete(w_fc, cfg.paths.fc_root):
                _clear_stale_git_locks(w_fc, boundary_root=ws_root)
                target_repair = want_fc_commit or "HEAD"
                _sync_w_fc_commit(git_bin, w_fc, cfg.paths.fc_root, target_repair, self_contained=self_contained, cfg=cfg)
                if not _fc_checkout_is_complete(w_fc, cfg.paths.fc_root):
                    _rmtree_safe(w_fc)
                    _prune_root(cfg.paths.fc_root, fc_lock)

            if _resolve_git_dir(w_fc, boundary_root=ws_root) is None:
                if os.path.lexists(str(w_fc)):
                    _rmtree_safe(w_fc)
                _prune_root(cfg.paths.fc_root, fc_lock)
                target_ref = want_fc_commit or "HEAD"
                if self_contained:
                    _sweep_stale_tmp_dirs(base, f".{w_fc.name}.bwrap.")
                    tmp_fc = base / f".{w_fc.name}.bwrap.{os.getpid()}.tmp"
                    _rmtree_safe(tmp_fc)
                    try:
                        emit(f"  [clone-bwrap] Creating self-contained {w_fc}...")
                        _run_maybe_streamed(
                            [git_bin, *_git_win_flags(), "clone", "--local", "--no-checkout", str(cfg.paths.fc_root), str(tmp_fc)],
                            env=plain_env,
                            log_cb=log_cb,
                            cancel_event=cancel_event,
                            proc_hook=proc_hook,
                            stall_timeout_sec=120.0,
                            timeout_sec=600.0,
                        )
                        if not _sync_w_fc_commit(
                            git_bin, tmp_fc, cfg.paths.fc_root, target_ref, self_contained=True, cfg=cfg
                        ):
                            raise RuntimeError(f"Failed to align self-contained {w_fc} to commit {target_ref}.")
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
                    with fc_lock:
                        _run_maybe_streamed(
                            [git_bin, *_git_win_flags(), "-C", str(cfg.paths.fc_root), "worktree", "add", "--detach", "--", str(w_fc), target_ref],
                            log_cb=log_cb,
                            cancel_event=cancel_event,
                            proc_hook=proc_hook,
                            stall_timeout_sec=120.0,
                            timeout_sec=300.0,
                        )
                    if want_fc_commit and _git_rev_parse(git_bin, w_fc, "HEAD", boundary_root=ws_root) != want_fc_commit:
                        raise RuntimeError(f"Failed to align worktree {w_fc} to commit {want_fc_commit}.")
                    if not _fc_checkout_is_complete(w_fc, cfg.paths.fc_root):
                        raise RuntimeError(f"Worktree checkout {w_fc} is incomplete (missing lean-toolchain/lakefile).")
            elif want_fc_commit:
                _clear_stale_git_locks(w_fc, boundary_root=ws_root)
                cur_h = _git_rev_parse(git_bin, w_fc, "HEAD", boundary_root=ws_root)
                if cur_h != want_fc_commit:
                    if not _sync_w_fc_commit(
                        git_bin, w_fc, cfg.paths.fc_root, want_fc_commit, self_contained=self_contained, cfg=cfg
                    ):
                        raise RuntimeError(
                            f"Failed to align {w_fc} to pinned upstreamCommit {want_fc_commit} "
                            f"(HEAD is {_git_rev_parse(git_bin, w_fc, 'HEAD', boundary_root=ws_root) or 'unknown'})."
                        )
                if not _fc_checkout_is_complete(w_fc, cfg.paths.fc_root):
                    raise RuntimeError(f"Checkout {w_fc} is incomplete (missing lean-toolchain/lakefile).")

    if w_fc.is_dir():
        if is_link_or_junction(w_fc):
            raise _ManualReviewError(f"Refusing symlink/junction checkout directory: {w_fc}")
        (w_fc / "OMAStatements").mkdir(parents=True, exist_ok=True)
        (w_fc / "OMAReductions").mkdir(parents=True, exist_ok=True)
        if fc_packages_target and (fc_packages_target / "mathlib").is_dir():
            dst_lake = w_fc / ".lake"
            dst_pkgs = dst_lake / "packages"
            if is_link_or_junction(dst_lake):
                raise _ManualReviewError(f"Refusing symlink/junction .lake directory: {dst_lake}")
            if _has_link_under_root(dst_lake, ws_root):
                raise _ManualReviewError(f"Refusing linked ancestor for packages directory: {dst_pkgs}")
            if self_contained:
                _hardlink_or_copy_tree(
                    fc_packages_target,
                    dst_pkgs,
                    stamp=pkg_stamp,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                    log_cb=log_cb,
                )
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
    skip_prune: bool = False,
    root_locks: dict[str, threading.Lock] | None = None,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
    warnings: list[str] | None = None,
) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError("Provisioning cancelled.")

    ws_root = cfg.paths.root
    workers_dir = cfg.paths.workers_dir
    workers_dir.mkdir(parents=True, exist_ok=True)
    oma_lock = (root_locks or {}).get("oma") or contextlib.nullcontext()
    fc_lock = (root_locks or {}).get("fc") or contextlib.nullcontext()
    if _sweep_stale_staging_dirs(workers_dir, f"_staging_{name}.") and not skip_prune:
        if (cfg.paths.oma_root / ".git").exists():
            with oma_lock:
                _run([git_bin, *_git_win_flags(), "-C", str(cfg.paths.oma_root), "worktree", "prune"], check=False, capture=True, timeout=30)
        if (cfg.paths.fc_root / ".git").exists():
            with fc_lock:
                _run([git_bin, *_git_win_flags(), "-C", str(cfg.paths.fc_root), "worktree", "prune"], check=False, capture=True, timeout=30)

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
                skip_prune=skip_prune,
                root_locks=root_locks,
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
            with oma_lock:
                with fc_lock:
                    _swap_dir_into_place(staging, base)
                    oma_wt = base / "open-math-agents"
                    fc_wt = base / "formal-conjectures"
                    if (oma_wt / ".git").is_file() and not is_link_or_junction(oma_wt / ".git"):
                        if not _repair_worktree_after_move(git_bin, cfg.paths.oma_root, oma_wt, boundary_root=ws_root):
                            raise RuntimeError(f"Failed to repair moved git worktree metadata for {oma_wt}")
                    if (fc_wt / ".git").is_file() and not is_link_or_junction(fc_wt / ".git"):
                        if not _repair_worktree_after_move(git_bin, cfg.paths.fc_root, fc_wt, boundary_root=ws_root):
                            raise RuntimeError(f"Failed to repair moved git worktree metadata for {fc_wt}")
        except BaseException:
            try:
                _rmtree_safe(staging)
            except OSError:
                pass
            if base.is_dir() and not is_link_or_junction(base):
                try:
                    _repair_detached_staging_worktrees(cfg, git_bin, [base], dry_run=False)
                except Exception:
                    pass
            if (cfg.paths.oma_root / ".git").exists():
                with oma_lock:
                    _run([git_bin, *_git_win_flags(), "-C", str(cfg.paths.oma_root), "worktree", "prune"], check=False, capture=True, timeout=30)
            if (cfg.paths.fc_root / ".git").exists():
                with fc_lock:
                    _run([git_bin, *_git_win_flags(), "-C", str(cfg.paths.fc_root), "worktree", "prune"], check=False, capture=True, timeout=30)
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
        skip_prune=skip_prune,
        root_locks=root_locks,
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
    atomic_write_text(cfg.paths.submit_env, "\n".join(lines) + "\n", mode=0o600)


_TRANSIENT_GIT_CLONE_RE = re.compile(
    r"HTTP\s+(?:429|500|502|503|504)|error:\s*429\b|too many requests|rate limit|"
    r"Operation too slow|RPC failed|early EOF|"
    r"Connection reset|Could not resolve host|Recv failure|TLS|GnuTLS|timed out",
    re.I,
)
_GIT_RATE_LIMIT_RE = re.compile(
    r"HTTP\s+429\b|error:\s*429\b|too many requests|rate limit",
    re.I,
)


def _atomic_clone(
    git_bin: str,
    args: list[str],
    dst: Path,
    *,
    cfg: FleetConfig | None = None,
    env: dict[str, str] | None = None,
    max_attempts: int = 3,
    fallback_urls: tuple[str, ...] = (),
    on_rate_limit_fallback: Callable[[str], None] | None = None,
    on_fallback_succeeded: Callable[[str], None] | None = None,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
    heartbeat_cb: Callable[[float], None] | None = None,
) -> None:
    """Clone into a sibling .tmp directory and atomically move into place so interrupted clones never poison init.

    Uses upfront GitHub CLI authentication (when available via process-only `GIT_CONFIG_*` env) so
    public GitHub clones do not hit anonymous IP-shared HTTP 429 rate limits, and retries transient
    HTTP/network/stall failures with bounded backoff (rotating to `fallback_urls` on HTTP 429 when provided).
    """
    emit = log_cb or print
    dst.parent.mkdir(parents=True, exist_ok=True)
    _sweep_stale_tmp_dirs(dst.parent, f".{dst.name}.clone.")
    tmp = dst.parent / f".{dst.name}.clone.{os.getpid()}.tmp"
    plain_env = _plain_git_env(cfg, base_env=env)
    github_env: dict[str, str] | None = None
    attempts = max(1, int(max_attempts))
    rate_attempts = max(attempts, 5)
    rate_backoffs = (20.0, 45.0, 60.0, 75.0)
    net_backoffs = (3.0, 8.0, 15.0)

    primary_args = list(args)
    primary_url = primary_args[-1] if primary_args else ""
    base_args = primary_args[:-1] if primary_args else []
    remaining_fallbacks = [u for u in fallback_urls if u and u != primary_url]
    cur_url = primary_url
    using_fallback = False

    if dst.name == "open-math-agents" and os.path.lexists(str(dst)):
        guard_msg = _check_oma_replace_guard(cfg, dst, git_bin=git_bin)
        if guard_msg:
            raise _ManualReviewError(guard_msg)

    try:
        attempt = 1
        while attempt <= rate_attempts:
            _rmtree_safe(tmp)
            cur_args = [*base_args, cur_url] if primary_args else []
            if _is_github_https_url(cur_url):
                if github_env is None:
                    github_env = _strip_git_trace_env(dict(env)) if env is not None else _github_git_env(cfg)
                clone_env = github_env
            else:
                clone_env = plain_env
            try:
                _run_maybe_streamed(
                    [git_bin, *_git_win_flags(), "clone", *cur_args, str(tmp)],
                    env=clone_env,
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                    heartbeat_cb=heartbeat_cb,
                    stall_timeout_sec=180.0,
                    timeout_sec=900.0,
                )
                break
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                if isinstance(exc, subprocess.TimeoutExpired):
                    err_blob = f"timed out after {int(exc.timeout or 180)}s"
                    is_transient = True
                    is_rate = False
                else:
                    err_blob = f"{exc.output or ''}\n{exc.stderr or ''}"
                    is_transient = bool(_TRANSIENT_GIT_CLONE_RE.search(err_blob))
                    is_rate = bool(_GIT_RATE_LIMIT_RE.search(err_blob))
                if using_fallback and not is_transient:
                    # Drop unusable fallback mirror and immediately retry primary without wasting attempt budget
                    emit(f"[clone] Fallback mirror unavailable; returning to primary URL...")
                    _rmtree_safe(tmp)
                    cur_url = primary_url
                    using_fallback = False
                    continue
                if is_rate and not using_fallback and remaining_fallbacks:
                    fb_url = remaining_fallbacks.pop(0)
                    emit(f"[clone] GitHub rate-limited upstream (HTTP 429); trying fallback mirror {fb_url}...")
                    if on_rate_limit_fallback is not None:
                        try:
                            on_rate_limit_fallback(fb_url)
                        except Exception:
                            pass
                    _rmtree_safe(tmp)
                    cur_url = fb_url
                    using_fallback = True
                    continue
                eff_attempts = rate_attempts if is_rate else attempts
                if attempt < eff_attempts and is_transient:
                    sched = rate_backoffs if is_rate else net_backoffs
                    wait_s = sched[min(attempt - 1, len(sched) - 1)]
                    if is_rate:
                        emit(
                            f"[clone] GitHub is rate-limiting requests to this repository "
                            f"(HTTP 429 — nothing you did); retrying in {int(wait_s)}s "
                            f"(attempt {attempt}/{eff_attempts})..."
                        )
                    else:
                        emit(
                            f"[clone] Transient git network/stall error "
                            f"(attempt {attempt}/{eff_attempts}); retrying in {int(wait_s)}s..."
                        )
                    _rmtree_safe(tmp)
                    if cancel_event is not None:
                        if cancel_event.wait(timeout=wait_s):
                            raise RuntimeError("Provisioning cancelled.")
                    else:
                        time.sleep(wait_s)
                    if using_fallback:
                        cur_url = primary_url
                        using_fallback = False
                    attempt += 1
                    continue
                raise
        _configure_git_repo_win(git_bin, tmp)
        if dst.name == "open-math-agents" and os.path.lexists(str(dst)):
            guard_msg = _check_oma_replace_guard(cfg, dst, git_bin=git_bin)
            if guard_msg:
                raise _ManualReviewError(guard_msg)
        _swap_dir_into_place(tmp, dst)
        if using_fallback and on_fallback_succeeded is not None:
            try:
                on_fallback_succeeded(cur_url)
            except Exception:
                pass
    except BaseException:
        try:
            _rmtree_safe(tmp)
        except OSError:
            pass
        raise


def _is_provision_lock_live(cfg: FleetConfig, *, ignore_own_pid: bool = False) -> tuple[bool, Path, bool]:
    """Return `(is_live, lock_path, exists)` for `claims/.provision.lock`."""
    lock_path = cfg.paths.claims_dir / ".provision.lock"
    if not os.path.lexists(str(lock_path)):
        return False, lock_path, False
    if is_link_or_junction(lock_path) or not lock_path.is_file():
        return False, lock_path, True
    try:
        st = lock_path.stat()
        age = time.time() - st.st_mtime
        raw = lock_path.read_text(encoding="utf-8", errors="replace").strip()
        if raw.startswith("{"):
            holder = json.loads(raw)
            if isinstance(holder, dict):
                if ignore_own_pid and holder.get("pid") == os.getpid():
                    return False, lock_path, True
                return bool(lock_owner_is_alive(holder)), lock_path, True
        return age <= 15.0, lock_path, True
    except (OSError, json.JSONDecodeError, ValueError):
        try:
            age = time.time() - lock_path.stat().st_mtime
            return age <= 15.0, lock_path, True
        except OSError:
            return False, lock_path, False


def _git_dir_is_valid(
    git_bin: str,
    repo_dir: Path,
    *,
    boundary_root: Path | None = None,
) -> bool:
    if not os.path.lexists(str(repo_dir / ".git")):
        return False
    if boundary_root is not None:
        gdir = _resolve_git_dir(repo_dir, boundary_root=boundary_root)
        if gdir is None:
            return False
        cdir_fn = getattr(_config_mod, "_resolve_git_common_dir_confined", None)
        if callable(cdir_fn) and cdir_fn(gdir, boundary_root=boundary_root) is None:
            return False
    try:
        r = _run(
            [git_bin, *_git_win_flags(), "-C", str(repo_dir), "rev-parse", "--git-dir"],
            check=False,
            capture=True,
            timeout=5,
        )
        return r.returncode == 0
    except Exception:
        return False


def _has_user_work_in_oma(
    oma_dir: Path,
    *,
    git_bin: str | None = None,
    boundary_root: Path | None = None,
) -> bool:
    """Return True if an `open-math-agents` directory holds queued submissions or local proofs."""
    if not oma_dir.is_dir() or is_link_or_junction(oma_dir):
        return False
    batch_dir = oma_dir / ".oma" / "batch"
    for nm in ("queue.tsv", "sending.tsv"):
        bf = batch_dir / nm
        try:
            if bf.is_file() and bf.stat().st_size > 0:
                return True
        except OSError:
            return True
    files_dir = batch_dir / "files"
    if files_dir.is_dir() and not is_link_or_junction(files_dir):
        try:
            if any(files_dir.iterdir()):
                return True
        except OSError:
            return True

    content_dirs = [d for d in ("proofs", "reductions", "statements") if (oma_dir / d).is_dir()]
    if not content_dirs:
        return False
    if git_bin and _git_dir_is_valid(git_bin, oma_dir, boundary_root=boundary_root):
        try:
            st = _run(
                [git_bin, *_git_win_flags(), "-C", str(oma_dir), "status", "--porcelain", "--", *content_dirs],
                check=False,
                capture=True,
                timeout=10,
            )
            if st.returncode == 0:
                return bool((st.stdout or "").strip())
        except Exception:
            pass
    # Conservative fallback when git is unavailable or repo metadata is broken: preserve any non-empty .lean file
    for sub in content_dirs:
        sdir = oma_dir / sub
        if is_link_or_junction(sdir):
            continue
        try:
            for root_p, _dirs, files in os.walk(str(sdir), followlinks=False):
                for fn in files:
                    if not fn.endswith(".lean"):
                        continue
                    try:
                        if (Path(root_p) / fn).stat().st_size > 0:
                            return True
                    except OSError:
                        return True
        except OSError:
            return True
    return False


def _check_oma_replace_guard(
    cfg: FleetConfig | None,
    oma_dir: Path,
    label: str = "",
    *,
    git_bin: str | None = None,
) -> str:
    """Return a manual-review reason string if replacing `oma_dir` would lose work or touch live submitters."""
    if not os.path.lexists(str(oma_dir)) or is_link_or_junction(oma_dir):
        return ""
    lbl = label or str(oma_dir)
    if _has_live_batch_lock(oma_dir):
        return f"Refusing to replace {lbl}: active oma.sh batch lock detected in {oma_dir / '.oma' / 'batch'}."
    if _has_user_work_in_oma(oma_dir, git_bin=git_bin, boundary_root=(cfg.paths.root if cfg is not None else None)):
        return (
            f"Refusing to replace {lbl}: contains local proofs, reductions, statements, "
            "or queued submissions (.oma/batch). Move or back up that work first."
        )
    if cfg is not None:
        try:
            dstat = daemon_status(cfg, only="submitter")
            running_subs = [str(d.get("name")) for d in dstat.get("daemons", []) if d.get("running")]
        except Exception as exc:
            return (
                f"Refusing to replace {lbl}: could not verify running submitter daemons "
                f"({sanitize_error_for_client(exc, max_len=120)})."
            )
        if running_subs:
            try:
                norm_target = os.path.normcase(os.path.normpath(str(oma_dir)))
            except Exception:
                norm_target = ""
            sub_paths = {
                os.path.normcase(os.path.normpath(str(cfg.paths.oma_root))),
                *(
                    os.path.normcase(os.path.normpath(str(cfg.paths.submitter_oma(s))))
                    for s in running_subs
                ),
            }
            if norm_target in sub_paths or oma_dir.parent.name in running_subs:
                return (
                    f"Refusing to replace {lbl}: submitter daemon(s) currently running "
                    f"({', '.join(running_subs)}). Stop submitters first with `lts-fleet down --only submitter`."
                )
    return ""


def _find_stale_git_locks(
    repo: Path,
    *,
    max_age_sec: float = _DEFAULT_GIT_LOCK_MIN_AGE_SEC,
    boundary_root: Path | None = None,
    include_oma_refs: bool = True,
    include_worktrees: bool = True,
) -> list[Path]:
    """Read-only confined probe for stale `.git/*.lock` files without following symlinks or junctions."""
    gdir = _resolve_git_dir(repo, boundary_root=boundary_root)
    if gdir is None:
        return []
    bound_res: Path | None = None
    if boundary_root is not None:
        try:
            bound_res = boundary_root.resolve()
        except (OSError, RuntimeError):
            return []
    try:
        gdir_res = gdir.resolve()
    except (OSError, RuntimeError):
        return []

    def _walk_locks_nofollow(root: Path, max_depth: int = 8) -> list[Path]:
        found: list[Path] = []
        if is_link_or_junction(root) or not root.is_dir():
            return found
        stack: list[tuple[Path, int]] = [(root, 0)]
        while stack:
            cur, depth = stack.pop()
            if depth > max_depth:
                continue
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        ep = Path(entry.path)
                        if is_link_or_junction(ep):
                            continue
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append((ep, depth + 1))
                            elif entry.name.endswith(".lock") and entry.is_file(follow_symlinks=False):
                                found.append(ep)
                        except OSError:
                            continue
            except OSError:
                continue
        return found

    def _is_confined_lock(cand: Path) -> bool:
        if is_link_or_junction(cand):
            return False
        try:
            rel_parts = cand.relative_to(gdir).parts
        except ValueError:
            return False
        cur = gdir
        for part in rel_parts:
            cur = cur / part
            if is_link_or_junction(cur):
                return False
        try:
            res = cand.resolve()
        except (OSError, RuntimeError):
            return False
        if not res.is_relative_to(gdir_res):
            return False
        if bound_res is not None and not res.is_relative_to(bound_res):
            return False
        try:
            return stat.S_ISREG(os.lstat(cand).st_mode)
        except OSError:
            return False

    candidates: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        if not _is_confined_lock(p):
            return
        try:
            rp = p.resolve()
        except (OSError, RuntimeError):
            return
        if rp not in seen:
            seen.add(rp)
            candidates.append(p)

    for rel in _STATIC_GIT_LOCK_RELS:
        _add(gdir / rel)
    if include_oma_refs:
        for tree_rel in ("refs/remotes/upstream", "refs/oma"):
            tdir = gdir / tree_rel
            if not is_link_or_junction(tdir) and tdir.is_dir():
                for lf in _walk_locks_nofollow(tdir):
                    _add(lf)
    else:
        up_dir = gdir / "refs/remotes/upstream"
        if not is_link_or_junction(up_dir) and up_dir.is_dir():
            for lf in _walk_locks_nofollow(up_dir, max_depth=1):
                _add(lf)
    if include_worktrees:
        wt_root = gdir / "worktrees"
        if not is_link_or_junction(wt_root) and wt_root.is_dir():
            try:
                with os.scandir(wt_root) as it:
                    for entry in it:
                        wt_d = Path(entry.path)
                        if is_link_or_junction(wt_d) or not entry.is_dir(follow_symlinks=False):
                            continue
                        for lf in _walk_locks_nofollow(wt_d, max_depth=1):
                            _add(lf)
                        info_d = wt_d / "info"
                        if not is_link_or_junction(info_d) and info_d.is_dir():
                            for lf in _walk_locks_nofollow(info_d, max_depth=0):
                                _add(lf)
            except OSError:
                pass

    now = time.time()
    stale_paths: list[Path] = []
    for lf in candidates:
        try:
            st = os.lstat(lf)
            stale = (now - st.st_mtime) > max_age_sec
            if not stale and 0 < st.st_size < 4096:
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
            if stale:
                stale_paths.append(lf)
        except OSError:
            continue
    return stale_paths


def _has_unrecognized_user_files(repo_dir: Path, *, repo_kind: str) -> bool:
    """Return True if a non-git or damaged repo directory holds files outside known empty remnants."""
    if not repo_dir.is_dir() or is_link_or_junction(repo_dir):
        return False
    allowed_empty_dirs = {".lake", "OMAStatements", "OMAReductions"} if repo_kind == "fc" else set()
    try:
        entries = list(os.scandir(str(repo_dir)))
    except OSError:
        return True
    for entry in entries:
        nm = entry.name
        if nm == ".git":
            continue
        ep = Path(entry.path)
        if is_link_or_junction(ep):
            return True
        try:
            if entry.is_file(follow_symlinks=False):
                return True
            if entry.is_dir(follow_symlinks=False):
                if nm in allowed_empty_dirs:
                    if _has_unrecognized_user_files(ep, repo_kind=repo_kind):
                        return True
                else:
                    return True
        except OSError:
            return True
    return False


def _invalidate_mathlib_cache_stamp(fc_root: Path) -> None:
    """Remove `.lake/.lts_cache_commit` safely if it is a regular non-link file."""
    stamp = fc_root / ".lake" / _CACHE_STAMP_FILE
    if is_link_or_junction(stamp) or is_link_or_junction(stamp.parent):
        return
    try:
        if os.path.lexists(str(stamp)):
            stamp.unlink(missing_ok=True)
    except OSError:
        pass


def _matches_temp_patterns(name: str, prefixes: tuple[str, ...], suffix: str = ".tmp") -> bool:
    return any(name.startswith(pref) and name.endswith(suffix) for pref in prefixes)


def _preserve_corrupt_config_copy(cfg_path: Path) -> Path:
    """Atomically save a corrupt config file to a collision-safe `.corrupt.<ts>` sibling (mode 0o600)."""
    if is_link_or_junction(cfg_path):
        raise ValueError(f"Refusing to preserve symlink/junction config file: {cfg_path}")
    raw_corrupt = cfg_path.read_bytes()
    ts_tag = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    base_name = f"{cfg_path.name}.corrupt.{ts_tag}"
    corrupt_copy = cfg_path.with_name(base_name)
    if os.path.lexists(str(corrupt_copy)):
        for idx in range(1, 100):
            cand = cfg_path.with_name(f"{base_name}.{idx}")
            if not os.path.lexists(str(cand)):
                corrupt_copy = cand
                break
        else:
            corrupt_copy = cfg_path.with_name(f"{base_name}.{secrets.token_hex(4)}")
    if is_link_or_junction(corrupt_copy):
        raise ValueError(f"Refusing to write corrupt backup through symlink/junction: {corrupt_copy}")
    atomic_write_bytes(corrupt_copy, raw_corrupt, mode=0o600)
    return corrupt_copy


def _read_repo_remote_url(
    git_bin: str,
    repo_dir: Path,
    remote_name: str,
    *,
    boundary_root: Path | None = None,
) -> str:
    """Read a repository remote URL safely (fast-pathing `origin` without spawning git when possible)."""
    if remote_name == "origin":
        fast = _read_git_origin_url_fast(repo_dir, boundary_root=boundary_root)
        if fast:
            return fast
    try:
        r = _run(
            [git_bin, *_git_win_flags(), "-C", str(repo_dir), "remote", "get-url", remote_name],
            check=False,
            capture=True,
            timeout=5,
        )
        if r.returncode == 0:
            return (r.stdout or "").strip()
    except Exception:
        pass
    return ""


def recover_interrupted_workspace(
    cfg: FleetConfig,
    *,
    repair_corrupt_config: bool = False,
    include_broken_repos: bool = False,
    skip_valid_repo_repair: bool = False,
    defer_bwrap_submitter_repair: bool = False,
    ignore_own_lock: bool = False,
    dry_run: bool = False,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
) -> dict[str, Any]:
    """Safely fix or clean up partial, interrupted, or broken workspace artifacts without destroying user work."""
    fixed: list[str] = []
    cleaned: list[str] = []
    manual_review: list[str] = []
    advisory: list[str] = []
    errors: list[str] = []
    ws_root = cfg.paths.root

    def _emit(msg: str) -> None:
        if log_cb is not None:
            log_cb(msg)

    def _rel(p: Path) -> str:
        try:
            return p.relative_to(ws_root).as_posix()
        except ValueError:
            return str(p)

    def _report(*, skipped: bool = False, reason: str = "") -> dict[str, Any]:
        return {
            "ok": not errors,
            "skipped": skipped,
            "reason": reason,
            "dry_run": bool(dry_run),
            "fixed": fixed,
            "cleaned": cleaned,
            "manual_review": manual_review,
            "advisory": advisory,
            "errors": errors,
        }

    if not ws_root.is_dir():
        return _report()
    if is_link_or_junction(ws_root):
        return _report(skipped=True, reason="linked_workspace_root")

    root_prefixes = (
        ".open-math-agents.clone.",
        ".formal-conjectures.clone.",
        ".open-math-agents.old.",
        ".formal-conjectures.old.",
    )
    has_any_state = any(
        os.path.lexists(str(p))
        for p in (
            cfg.config_path,
            cfg.paths.claims_dir,
            cfg.paths.oma_root,
            cfg.paths.fc_root,
            cfg.paths.workers_dir,
        )
    )
    if not has_any_state:
        has_root_tmp = False
        try:
            for entry in ws_root.iterdir():
                if not is_link_or_junction(entry) and _matches_temp_patterns(entry.name, root_prefixes):
                    has_root_tmp = True
                    break
        except OSError:
            has_root_tmp = False
        if not has_root_tmp:
            return _report(skipped=True, reason="empty_workspace")

    # 1. Respect any live provisioning lock; serialize recovery & stale-lock reaping under `.provision.lock`
    lock_info = _is_provision_lock_live(cfg, ignore_own_pid=ignore_own_lock)
    if isinstance(lock_info, tuple):
        lock_live = bool(lock_info[0]) if len(lock_info) >= 1 else False
        lock_exists = (
            bool(lock_info[2])
            if len(lock_info) >= 3
            else os.path.lexists(str(cfg.paths.claims_dir / ".provision.lock"))
        )
    else:
        lock_live = bool(lock_info)
        lock_exists = os.path.lexists(str(cfg.paths.claims_dir / ".provision.lock"))
    if lock_live:
        return _report(skipped=True, reason="provision_in_progress")

    with contextlib.ExitStack() as lock_stack:
        if not dry_run and not ignore_own_lock:
            try:
                lock_stack.enter_context(_workspace_provision_lock(cfg, timeout_sec=0.2))
            except RuntimeError:
                return _report(skipped=True, reason="provision_in_progress")
            if lock_exists:
                msg = "Removed stale claims/.provision.lock"
                cleaned.append(msg)
                _emit(f"[recover] {msg}")
        elif dry_run and lock_exists and not ignore_own_lock:
            cleaned.append("Stale claims/.provision.lock")

        # 2. Orphaned temp, staging, and swap-backup directories (PID-liveness & age-floor guarded)
        tmp_targets: list[Path] = []
        old_backup_groups: dict[tuple[Path, str], list[Path]] = {}
        try:
            for entry in ws_root.iterdir():
                if is_link_or_junction(entry) or not _matches_temp_patterns(entry.name, root_prefixes):
                    continue
                orig_name = _parse_old_backup_name(entry.name)
                if orig_name is not None:
                    old_backup_groups.setdefault((ws_root, orig_name), []).append(entry)
                    continue
                t_pid = _extract_pid_from_temp_name(entry.name, root_prefixes, ".tmp")
                if _is_temp_dir_safe_to_remove(entry, t_pid):
                    tmp_targets.append(entry)
        except OSError as exc:
            errors.append(f"Could not scan workspace root {ws_root}: {exc}")

        fc_lake = cfg.paths.fc_root / ".lake"
        pkg_tmp_prefixes = (".packages.old.", ".packages.")
        if fc_lake.is_dir() and not is_link_or_junction(fc_lake):
            try:
                for entry in fc_lake.iterdir():
                    if is_link_or_junction(entry) or not _matches_temp_patterns(entry.name, pkg_tmp_prefixes):
                        continue
                    orig_name = _parse_old_backup_name(entry.name)
                    if orig_name is not None:
                        old_backup_groups.setdefault((fc_lake, orig_name), []).append(entry)
                        continue
                    t_pid = _extract_pid_from_temp_name(entry.name, pkg_tmp_prefixes, ".tmp")
                    if _is_temp_dir_safe_to_remove(entry, t_pid):
                        tmp_targets.append(entry)
            except OSError:
                pass

        workers_dir = cfg.paths.workers_dir
        worker_prefixes = (
            ".open-math-agents.bwrap.",
            ".formal-conjectures.bwrap.",
            ".open-math-agents.old.",
            ".formal-conjectures.old.",
        )
        worker_child_dirs: list[Path] = []
        if workers_dir.is_dir() and not is_link_or_junction(workers_dir):
            try:
                for child in workers_dir.iterdir():
                    if is_link_or_junction(child):
                        continue
                    if child.name.startswith("_staging_"):
                        st_pid = _extract_pid_from_temp_name(child.name, ("_staging_",), suffix="", pid_from_end=True)
                        if _is_temp_dir_safe_to_remove(child, st_pid):
                            tmp_targets.append(child)
                        continue
                    child_orig = _parse_old_backup_name(child.name)
                    if child_orig is not None:
                        old_backup_groups.setdefault((workers_dir, child_orig), []).append(child)
                        continue
                    if not child.is_dir():
                        continue
                    worker_child_dirs.append(child)
                    try:
                        for entry in child.iterdir():
                            if is_link_or_junction(entry) or not _matches_temp_patterns(entry.name, worker_prefixes):
                                continue
                            orig_name = _parse_old_backup_name(entry.name)
                            if orig_name is not None:
                                old_backup_groups.setdefault((child, orig_name), []).append(entry)
                                continue
                            t_pid = _extract_pid_from_temp_name(entry.name, worker_prefixes, ".tmp")
                            if _is_temp_dir_safe_to_remove(entry, t_pid):
                                tmp_targets.append(entry)
                    except OSError:
                        pass
                    w_lake = child / "formal-conjectures" / ".lake"
                    if w_lake.is_dir() and not is_link_or_junction(w_lake):
                        try:
                            for entry in w_lake.iterdir():
                                if is_link_or_junction(entry) or not _matches_temp_patterns(entry.name, pkg_tmp_prefixes):
                                    continue
                                orig_name = _parse_old_backup_name(entry.name)
                                if orig_name is not None:
                                    old_backup_groups.setdefault((w_lake, orig_name), []).append(entry)
                                    continue
                                t_pid = _extract_pid_from_temp_name(entry.name, pkg_tmp_prefixes, ".tmp")
                                if _is_temp_dir_safe_to_remove(entry, t_pid):
                                    tmp_targets.append(entry)
                        except OSError:
                            pass
            except OSError as exc:
                errors.append(f"Could not scan workers directory {workers_dir}: {exc}")

        fc_pkgs_dir = fc_lake / "packages"
        if fc_pkgs_dir.is_dir() and not is_link_or_junction(fc_pkgs_dir):
            try:
                for entry in fc_pkgs_dir.iterdir():
                    if is_link_or_junction(entry):
                        continue
                    orig_name = _parse_old_backup_name(entry.name)
                    if orig_name is not None:
                        old_backup_groups.setdefault((fc_pkgs_dir, orig_name), []).append(entry)
                        continue
                    if entry.name.startswith(".pkg.") and entry.name.endswith(".tmp"):
                        t_pid = _extract_pid_from_temp_name(entry.name, (".pkg.",), ".tmp", pid_from_end=True)
                        if _is_temp_dir_safe_to_remove(entry, t_pid):
                            tmp_targets.append(entry)
            except OSError:
                pass

        for (bak_parent, orig_name), backups in sorted(
            old_backup_groups.items(),
            key=lambda kv: (len(kv[0][0].parts), str(kv[0][0]), kv[0][1]),
        ):
            if _has_link_under_root(bak_parent, ws_root) or not bak_parent.is_dir():
                for b in backups:
                    msg = f"Kept backup for manual review (unsafe or linked parent): {_rel(b)}"
                    manual_review.append(msg)
                    if not dry_run:
                        _emit(f"[recover] {msg}")
                continue
            dead_backups: list[tuple[int, str, Path]] = []
            skip_group = False
            stat_failed: list[Path] = []
            for b in backups:
                if is_link_or_junction(b):
                    skip_group = True
                    break
                b_pid = _old_backup_pid(b.name)
                if b_pid is None or b_pid == os.getpid() or pid_is_alive(b_pid):
                    skip_group = True
                    break
                try:
                    mtime_ns = os.lstat(str(b)).st_mtime_ns
                except OSError:
                    stat_failed.append(b)
                    continue
                dead_backups.append((mtime_ns, b.name, b))
            if skip_group:
                continue
            if stat_failed:
                for b in [*stat_failed, *(item[2] for item in dead_backups)]:
                    msg = f"Kept backup for manual review (could not inspect mtime): {_rel(b)}"
                    manual_review.append(msg)
                    if not dry_run:
                        _emit(f"[recover] {msg}")
                continue
            if not dead_backups:
                continue
            dst = bak_parent / orig_name
            if not os.path.lexists(str(dst)):
                dead_backups.sort(key=lambda item: (item[0], item[1]), reverse=True)
                newest = dead_backups[0][2]
                extras = [item[2] for item in dead_backups[1:]]
                rel_dst = _rel(dst)
                rel_new = _rel(newest)
                if dry_run:
                    fixed.append(f"Would restore missing {rel_dst} from backup {rel_new}")
                    for extra in extras:
                        manual_review.append(f"Extra backup left for manual review: {_rel(extra)} (missing {rel_dst})")
                    continue
                if _has_link_under_root(bak_parent, ws_root) or is_link_or_junction(newest) or os.path.lexists(str(dst)):
                    manual_review.append(f"Backup left for manual review (state changed before restore): {rel_new}")
                    continue
                try:
                    replace_with_retry(newest, dst)
                    msg = f"Restored missing {rel_dst} from backup {rel_new}"
                    fixed.append(msg)
                    _emit(f"[recover] {msg}")
                    if bak_parent == workers_dir and dst.is_dir() and not is_link_or_junction(dst) and dst not in worker_child_dirs:
                        worker_child_dirs.append(dst)
                except OSError as exc:
                    errors.append(f"Could not restore {rel_dst} from {rel_new}: {exc}")
                    manual_review.append(f"Backup left for manual review after restore failure: {rel_new}")
                for extra in extras:
                    msg = f"Kept extra backup for manual review: {_rel(extra)}"
                    manual_review.append(msg)
                    _emit(f"[recover] {msg}")
                continue
            if _dir_is_empty_stub(dst):
                for _mt, _nm, b in dead_backups:
                    msg = f"Kept backup for manual review because {_rel(dst)} is an empty directory: {_rel(b)}"
                    manual_review.append(msg)
                    if not dry_run:
                        _emit(f"[recover] {msg}")
                continue
            if is_link_or_junction(dst) and not dst.exists():
                for _mt, _nm, b in dead_backups:
                    msg = f"Kept backup for manual review because {_rel(dst)} is a dangling link: {_rel(b)}"
                    manual_review.append(msg)
                    if not dry_run:
                        _emit(f"[recover] {msg}")
                continue
            for _mt, _nm, b in dead_backups:
                b_pid = _old_backup_pid(b.name)
                if _is_temp_dir_safe_to_remove(b, b_pid):
                    tmp_targets.append(b)

        for tmp_p in tmp_targets:
            rel_s = _rel(tmp_p)
            if dry_run:
                cleaned.append(f"Temp directory: {rel_s}")
                continue
            try:
                _rmtree_safe(tmp_p)
                msg = f"Removed leftover temporary directory: {rel_s}"
                cleaned.append(msg)
                _emit(f"[recover] {msg}")
            except OSError as exc:
                errors.append(f"Could not remove {rel_s}: {exc}")

        send_lock_live = _is_send_lock_live(cfg)
        compiles_active = _has_active_compile_slots(cfg)
        now_ts = time.time()

        # Sweep orphaned partial-clone tmp_pack_* files only after age grace and when send/batch/compile locks are idle
        pack_specs: list[tuple[Path, Path | None]] = [
            (cfg.paths.oma_root / ".git" / "objects" / "pack", cfg.paths.oma_root),
            (cfg.paths.fc_root / ".git" / "objects" / "pack", None),
        ]
        if include_broken_repos and fc_pkgs_dir.is_dir() and not is_link_or_junction(fc_pkgs_dir):
            try:
                for pkg_entry in fc_pkgs_dir.iterdir():
                    if pkg_entry.is_dir() and not is_link_or_junction(pkg_entry):
                        pack_specs.append((pkg_entry / ".git" / "objects" / "pack", None))
            except OSError:
                pass
        for pack_dir, oma_owner in pack_specs:
            if not pack_dir.is_dir() or is_link_or_junction(pack_dir):
                continue
            if send_lock_live:
                continue
            if oma_owner is not None:
                if _has_live_batch_lock(oma_owner, cfg=cfg):
                    continue
            elif compiles_active:
                continue
            try:
                pack_entries = list(pack_dir.iterdir())
            except OSError:
                continue
            for tp in pack_entries:
                if not tp.name.startswith("tmp_pack_") or is_link_or_junction(tp) or not tp.is_file():
                    continue
                try:
                    if (now_ts - tp.stat().st_mtime) < _DEFAULT_TMP_MIN_AGE_SEC:
                        continue
                except OSError:
                    continue
                rel_tp = _rel(tp)
                if dry_run:
                    cleaned.append(f"Temp pack file: {rel_tp}")
                    continue
                try:
                    _rmtree_safe(tp)
                    msg = f"Removed leftover partial pack file: {rel_tp}"
                    cleaned.append(msg)
                    _emit(f"[recover] {msg}")
                except OSError as exc:
                    errors.append(f"Could not remove {rel_tp}: {exc}")

        # 2b. Recover dead-PID JSONL rotation temp files (.rot.tmp / .old.tmp) under claims/
        if os.path.lexists(str(cfg.paths.claims_dir)):
            rot_rep = recover_orphaned_jsonl_rotation_temps(cfg.paths.claims_dir, dry_run=dry_run)
            for msg in rot_rep.get("recovered") or []:
                fixed.append(msg)
                if not dry_run:
                    _emit(f"[recover] {msg}")
            for msg in rot_rep.get("removed_old") or []:
                cleaned.append(msg)
                if not dry_run:
                    _emit(f"[recover] {msg}")
            for skipped_item in rot_rep.get("skipped_live") or []:
                msg = f"Skipped active/recent JSONL rotation temp: {skipped_item}"
                advisory.append(msg)
                if not dry_run:
                    _emit(f"[recover] {msg}")
            for w_msg in rot_rep.get("warnings") or []:
                errors.append(w_msg)
                if not dry_run:
                    _emit(f"[recover] {w_msg}")

        # 3. Stale .git/*.lock files across root and standalone worker checkouts (avoid double-scanning linked worktrees)
        git_lock_max_age = _IDLE_PROVISION_GIT_LOCK_MIN_AGE_SEC if (not send_lock_live and not compiles_active) else _stale_git_lock_age_sec(cfg)
        git_repos: list[tuple[Path, bool, bool]] = [(cfg.paths.oma_root, True, True), (cfg.paths.fc_root, False, True)]
        for w_dir in worker_child_dirs:
            w_oma = w_dir / "open-math-agents"
            w_fc = w_dir / "formal-conjectures"
            if (w_oma / ".git").is_dir():
                git_repos.append((w_oma, True, False))
            if (w_fc / ".git").is_dir():
                git_repos.append((w_fc, False, False))

        for repo, is_oma_repo, is_root_repo in git_repos:
            if not os.path.lexists(str(repo / ".git")):
                continue
            if send_lock_live:
                continue
            if is_oma_repo and _has_live_batch_lock(repo, cfg=cfg):
                continue
            if not is_oma_repo and compiles_active:
                continue
            if dry_run:
                for lf in _find_stale_git_locks(
                    repo,
                    max_age_sec=git_lock_max_age,
                    boundary_root=ws_root,
                    include_oma_refs=is_oma_repo,
                    include_worktrees=is_root_repo,
                ):
                    fixed.append(f"Stale git lock: {_rel(lf)}")
            else:
                cleared = _clear_stale_git_locks(
                    repo,
                    max_age_sec=git_lock_max_age,
                    force_static=False,
                    boundary_root=ws_root,
                )
                for rel_lf in cleared:
                    msg = f"Cleared stale git lock: {_rel(repo)}/.git/{rel_lf}"
                    fixed.append(msg)
                    _emit(f"[recover] {msg}")

        # 4. Dangling, missing, incomplete, or misdirected .lake/packages links/junctions (and bwrap submitter checks)
        shared_pkgs = cfg.paths.fc_root / ".lake" / "packages"
        if (shared_pkgs / "mathlib").is_dir():
            bwrap_needed = _needs_self_contained_bwrap_checkout(cfg)
            sub_names = set(cfg.submitter_names)
            active_subs_for_pkgs: set[str] | None = None
            for w_dir in worker_child_dirs:
                fc_dir = w_dir / "formal-conjectures"
                fc_lake_dir = fc_dir / ".lake"
                pkgs = fc_lake_dir / "packages"
                if is_link_or_junction(fc_dir) or is_link_or_junction(fc_lake_dir):
                    msg = f"Kept linked .lake or formal-conjectures directory for manual review: {_rel(fc_lake_dir)}"
                    if dry_run:
                        fixed.append(msg)
                    else:
                        manual_review.append(msg)
                        _emit(f"[recover] {msg}")
                    continue
                if bwrap_needed and w_dir.name in sub_names:
                    is_sc_bad = (
                        (fc_dir / ".git").exists()
                        and (not os.path.lexists(_win_long_path(pkgs)) or is_link_or_junction(pkgs))
                    )
                    if is_sc_bad:
                        rel_p = _rel(pkgs)
                        if defer_bwrap_submitter_repair:
                            defer_msg = (
                                f"Deferred self-contained bwrap submitter {w_dir.name} packages rebuild "
                                f"({rel_p}) to worktree provisioning."
                            )
                            advisory.append(defer_msg)
                            if not dry_run:
                                _emit(f"[recover] {defer_msg}")
                        else:
                            msg = (
                                f"Self-contained bwrap submitter {w_dir.name} is missing or symlinks {rel_p}; "
                                "re-run `lts-fleet init` (after stopping submitters) to rebuild it."
                            )
                            if dry_run:
                                fixed.append(f"Invalid bwrap packages layout: {rel_p}")
                            else:
                                manual_review.append(msg)
                                _emit(f"[recover] {msg}")
                    continue
                is_link = is_link_or_junction(pkgs)
                pkgs_exists_lex = os.path.lexists(_win_long_path(pkgs))
                wrong_target = False
                if pkgs_exists_lex and (pkgs / "mathlib").is_dir():
                    try:
                        wrong_target = pkgs.resolve() != shared_pkgs.resolve()
                    except OSError:
                        wrong_target = True
                is_dangling = is_link and not (pkgs / "mathlib").is_dir()
                is_missing = _resolve_git_dir(fc_dir, boundary_root=ws_root) is not None and not pkgs_exists_lex
                is_empty_or_missing_mathlib_dir = False
                unexpected_non_link = False
                if pkgs_exists_lex and (not is_link) and os.path.isdir(_win_long_path(pkgs)) and not (pkgs / "mathlib").is_dir():
                    try:
                        pkgs_entries = [e.name for e in os.scandir(_win_long_path(pkgs))]
                    except OSError:
                        pkgs_entries = ["<unreadable>"]
                    if not pkgs_entries or all(en.startswith(".") for en in pkgs_entries):
                        is_empty_or_missing_mathlib_dir = True
                    else:
                        unexpected_non_link = True
                if unexpected_non_link:
                    msg = f"Kept non-link packages directory lacking mathlib for manual review: {_rel(pkgs)}"
                    if dry_run:
                        fixed.append(msg)
                    else:
                        manual_review.append(msg)
                        _emit(f"[recover] {msg}")
                    continue
                if is_dangling or is_missing or (is_link and wrong_target) or is_empty_or_missing_mathlib_dir:
                    if is_empty_or_missing_mathlib_dir:
                        if active_subs_for_pkgs is None:
                            try:
                                dstat_p = daemon_status(cfg, only="submitter")
                                active_subs_for_pkgs = {str(d.get("name")) for d in dstat_p.get("daemons", []) if d.get("running")}
                            except Exception:
                                active_subs_for_pkgs = {"*"}
                        if compiles_active or w_dir.name in active_subs_for_pkgs or "*" in active_subs_for_pkgs:
                            msg = f"Skipped repairing non-link packages dir while submitter/compiles active: {_rel(pkgs)}"
                            if not dry_run:
                                manual_review.append(msg)
                                _emit(f"[recover] {msg}")
                            continue
                    rel_p = _rel(pkgs)
                    if dry_run:
                        label = (
                            "Dangling packages link"
                            if is_dangling
                            else (
                                "Misdirected packages link"
                                if wrong_target
                                else ("Incomplete non-link packages dir" if is_empty_or_missing_mathlib_dir else "Missing packages link")
                            )
                        )
                        fixed.append(f"{label}: {rel_p}")
                    else:
                        try:
                            _create_dir_link(pkgs, shared_pkgs)
                            verb = (
                                "Repaired dangling link"
                                if is_dangling
                                else (
                                    "Relinked misdirected link"
                                    if wrong_target
                                    else ("Replaced incomplete packages dir with link" if is_empty_or_missing_mathlib_dir else "Restored missing link")
                                )
                            )
                            msg = f"{verb}: {rel_p}"
                            fixed.append(msg)
                            _emit(f"[recover] {msg}")
                        except Exception as exc:
                            errors.append(f"Could not repair link {rel_p}: {exc}")

        # 5. Corrupt fleet.config.json lossless restore from validated .json.bak (never follow symlinked config)
        if repair_corrupt_config and os.path.lexists(str(cfg.config_path)) and not is_link_or_junction(cfg.config_path) and cfg.config_path.is_file():
            cfg_lock_path = cfg.config_path.with_name(cfg.config_path.name + ".lock")
            with file_lock(cfg_lock_path, timeout_sec=5.0, poll_sec=0.02) as have_cfg_lock:
                if not have_cfg_lock:
                    manual_review.append(f"Skipped corrupt-config check: timed out acquiring {cfg_lock_path.name}")
                elif not is_link_or_junction(cfg.config_path) and cfg.config_path.is_file():
                    cfg_corrupt_exc: Exception | None = None
                    cfg_read_os_exc: OSError | None = None
                    try:
                        raw_txt = cfg.config_path.read_text(encoding="utf-8-sig")
                        raw_obj = json.loads(raw_txt, parse_constant=_config_mod._reject_json_constant)
                        if not isinstance(raw_obj, dict):
                            raise ValueError("fleet.config.json root must be a JSON object")
                        FleetConfig._normalize_data(raw_obj)
                    except OSError as exc:
                        cfg_read_os_exc = exc
                    except (json.JSONDecodeError, ValueError, TypeError) as exc:
                        cfg_corrupt_exc = exc

                    if cfg_read_os_exc is not None:
                        msg = (
                            f"Transient read error checking {cfg.config_path.name} "
                            f"(left untouched without backup rollback): {cfg_read_os_exc}"
                        )
                        errors.append(msg)
                        if not dry_run:
                            _emit(f"[recover] {msg}")
                    elif cfg_corrupt_exc is not None:
                        bak_path = cfg.config_path.with_suffix(".json.bak")
                        bak_valid_bytes: bytes | None = None
                        if bak_path.is_file() and not is_link_or_junction(bak_path):
                            try:
                                cand_bytes = bak_path.read_bytes()
                                cand_obj = json.loads(
                                    cand_bytes.decode("utf-8-sig"),
                                    parse_constant=_config_mod._reject_json_constant,
                                )
                                if isinstance(cand_obj, dict):
                                    FleetConfig._normalize_data(cand_obj)
                                    bak_valid_bytes = cand_bytes
                            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                                bak_valid_bytes = None
                        if bak_valid_bytes is not None:
                            if dry_run:
                                fixed.append(f"Would restore corrupt {cfg.config_path.name} from {bak_path.name}")
                            else:
                                try:
                                    corrupt_copy = _preserve_corrupt_config_copy(cfg.config_path)
                                    atomic_write_bytes(cfg.config_path, bak_valid_bytes, mode=0o600)
                                    msg = (
                                        f"Restored corrupt {cfg.config_path.name} from {bak_path.name} "
                                        f"(saved copy at {corrupt_copy.name})"
                                    )
                                    fixed.append(msg)
                                    _emit(f"[recover] {msg}")
                                except (OSError, ValueError) as exc:
                                    errors.append(f"Could not restore {cfg.config_path.name}: {exc}")
                        else:
                            msg = (
                                f"Corrupt {cfg.config_path.name} ({cfg_corrupt_exc}) and no valid "
                                f"{bak_path.name} backup found — manual review required"
                            )
                            manual_review.append(msg)
                            _emit(f"[recover] {msg}")

        git_bin = cfg.tool_bin("git_bin", ("git",))

        # 5b. Repair worktrees orphaned between staging rename and `worktree repair` BEFORE any prune
        if worker_child_dirs:
            for rep_msg in _repair_detached_staging_worktrees(cfg, git_bin, worker_child_dirs, dry_run=dry_run):
                fixed.append(rep_msg)
                if not dry_run:
                    _emit(f"[recover] {rep_msg}")

        # 6. Broken / partial repos and worker checkouts (only when explicitly requested)
        if include_broken_repos:
            def _repair_or_clean_oma(oma_dir: Path, label: str) -> None:
                if not os.path.lexists(str(oma_dir)):
                    return
                if _resolve_git_dir(oma_dir, boundary_root=ws_root) is not None and (oma_dir / "tools" / "oma.sh").is_file():
                    return
                if git_bin and _git_dir_is_valid(git_bin, oma_dir, boundary_root=ws_root) and _git_rev_parse(git_bin, oma_dir, "HEAD", boundary_root=ws_root):
                    if dry_run:
                        fixed.append(f"Would repair partial {label} checkout in place")
                        return
                    try:
                        _clear_stale_git_locks(oma_dir, max_age_sec=git_lock_max_age, force_static=False, boundary_root=ws_root)
                        git_env = _github_git_env(cfg)
                        _configure_sparse_oma(
                            git_bin,
                            oma_dir,
                            include_content_dirs=False,
                            include_root_content=(oma_dir == cfg.paths.oma_root),
                            do_checkout=True,
                            cfg=cfg,
                            env=git_env,
                            log_cb=log_cb,
                            cancel_event=cancel_event,
                            proc_hook=proc_hook,
                        )
                        if (oma_dir / "tools" / "oma.sh").is_file():
                            msg = f"Repaired partial {label} checkout in place"
                            fixed.append(msg)
                            _emit(f"[recover] {msg}")
                            return
                        msg = f"Kept valid {label} repository after incomplete in-place checkout (tools/oma.sh still missing)"
                        manual_review.append(msg)
                        _emit(f"[recover] {msg}")
                        return
                    except Exception as exc:
                        if cancel_event is not None and cancel_event.is_set():
                            raise RuntimeError("Provisioning cancelled.") from exc
                        errors.append(f"In-place repair failed for {label}: {exc}")
                        msg = f"Kept valid {label} repository for retry/manual review after in-place repair error"
                        manual_review.append(msg)
                        _emit(f"[recover] {msg}")
                        return
                guard_msg = _check_oma_replace_guard(cfg, oma_dir, label, git_bin=git_bin)
                if guard_msg:
                    msg = f"Kept broken {label} for manual review ({guard_msg})"
                    manual_review.append(msg)
                    _emit(f"[recover] {msg}")
                    return
                if _has_unrecognized_user_files(oma_dir, repo_kind="oma"):
                    msg = f"Kept non-git/broken {label} for manual review (contains files outside partial git metadata)"
                    manual_review.append(msg)
                    _emit(f"[recover] {msg}")
                    return
                if dry_run:
                    cleaned.append(f"Would remove unfixable partial {label} directory")
                    return
                try:
                    _rmtree_safe(oma_dir)
                    msg = f"Removed unfixable partial {label} directory"
                    cleaned.append(msg)
                    _emit(f"[recover] {msg}")
                except OSError as exc:
                    errors.append(f"Could not remove broken {label}: {exc}")

            def _repair_or_clean_fc(fc_dir: Path, label: str) -> None:
                if not os.path.lexists(str(fc_dir)):
                    return
                if _resolve_git_dir(fc_dir, boundary_root=ws_root) is not None and _fc_checkout_is_complete(fc_dir):
                    return
                if git_bin and _git_dir_is_valid(git_bin, fc_dir, boundary_root=ws_root) and _git_rev_parse(git_bin, fc_dir, "HEAD", boundary_root=ws_root):
                    if dry_run:
                        fixed.append(f"Would repair partial {label} checkout in place")
                        return
                    try:
                        _clear_stale_git_locks(fc_dir, max_age_sec=git_lock_max_age, force_static=False, boundary_root=ws_root)
                        _run(
                            [git_bin, *_git_win_flags(), "-C", str(fc_dir), "checkout", "--force", "HEAD"],
                            check=False,
                            capture=True,
                            timeout=60,
                        )
                        if _fc_checkout_is_complete(fc_dir):
                            msg = f"Repaired partial {label} checkout in place"
                            fixed.append(msg)
                            _emit(f"[recover] {msg}")
                            return
                        msg = f"Kept valid {label} repository after incomplete in-place checkout (lean-toolchain/lakefile still missing)"
                        manual_review.append(msg)
                        _emit(f"[recover] {msg}")
                        return
                    except Exception as exc:
                        if cancel_event is not None and cancel_event.is_set():
                            raise RuntimeError("Provisioning cancelled.") from exc
                        errors.append(f"In-place repair failed for {label}: {exc}")
                        msg = f"Kept valid {label} repository for retry/manual review after in-place repair error"
                        manual_review.append(msg)
                        _emit(f"[recover] {msg}")
                        return
                if _has_unrecognized_user_files(fc_dir, repo_kind="fc"):
                    msg = f"Kept non-git/broken {label} for manual review (contains user files outside partial git metadata)"
                    manual_review.append(msg)
                    _emit(f"[recover] {msg}")
                    return
                if dry_run:
                    cleaned.append(f"Would remove unfixable partial {label} directory")
                    return
                try:
                    _rmtree_safe(fc_dir)
                    msg = f"Removed unfixable partial {label} directory"
                    cleaned.append(msg)
                    _emit(f"[recover] {msg}")
                except OSError as exc:
                    errors.append(f"Could not remove broken {label}: {exc}")

            if not skip_valid_repo_repair:
                _repair_or_clean_oma(cfg.paths.oma_root, "open-math-agents")
                _repair_or_clean_fc(cfg.paths.fc_root, "formal-conjectures")
            else:
                # Only remove unfixable broken/non-git repos; valid partial repos are synced in Stage 2 with auth/retries
                if os.path.lexists(str(cfg.paths.oma_root)) and not (
                    git_bin and _git_dir_is_valid(git_bin, cfg.paths.oma_root, boundary_root=ws_root)
                ):
                    _repair_or_clean_oma(cfg.paths.oma_root, "open-math-agents")
                if os.path.lexists(str(cfg.paths.fc_root)) and not (
                    git_bin and _git_dir_is_valid(git_bin, cfg.paths.fc_root, boundary_root=ws_root)
                ):
                    _repair_or_clean_fc(cfg.paths.fc_root, "formal-conjectures")

            # Clean empty/partial aborted Lean package clones under formal-conjectures/.lake/packages/*
            if fc_pkgs_dir.is_dir() and not is_link_or_junction(fc_pkgs_dir):
                pkg_subdirs: dict[str, str] = {}
                mf_p = cfg.paths.fc_root / "lake-manifest.json"
                if not is_link_or_junction(mf_p) and mf_p.is_file():
                    try:
                        mf_obj = json.loads(mf_p.read_text(encoding="utf-8"))
                        if isinstance(mf_obj, dict):
                            for pe in mf_obj.get("packages") or []:
                                if isinstance(pe, dict) and pe.get("name"):
                                    pkg_subdirs[str(pe["name"]).strip()] = str(pe.get("subDir") or "").strip()
                    except (OSError, json.JSONDecodeError, ValueError):
                        pass
                try:
                    for pkg_entry in fc_pkgs_dir.iterdir():
                        if (
                            not pkg_entry.is_dir()
                            or is_link_or_junction(pkg_entry)
                            or pkg_entry.name.startswith(".")
                        ):
                            continue
                        try:
                            inner = [e.name for e in pkg_entry.iterdir()]
                        except OSError:
                            continue
                        is_partial_pkg = (
                            inner == [".git"]
                            or (
                                ".git" in inner
                                and pkg_entry.name in pkg_subdirs
                                and not _pkg_dir_has_lake_sentinel(pkg_entry, sub_dir=pkg_subdirs[pkg_entry.name])
                            )
                        )
                        if is_partial_pkg:
                            rel_pkg = _rel(pkg_entry)
                            if dry_run:
                                cleaned.append(f"Incomplete Lean package clone: {rel_pkg}")
                                continue
                            try:
                                _rmtree_safe(pkg_entry)
                                _invalidate_mathlib_cache_stamp(cfg.paths.fc_root)
                                msg = f"Removed incomplete Lean package clone: {rel_pkg}"
                                cleaned.append(msg)
                                _emit(f"[recover] {msg}")
                            except OSError as exc:
                                errors.append(f"Could not remove incomplete package {rel_pkg}: {exc}")
                except OSError:
                    pass

            running_subs: set[str] = set()
            daemon_check_err = ""
            if worker_child_dirs:
                try:
                    dstat = daemon_status(cfg, only="submitter")
                    running_subs = {str(d.get("name")) for d in dstat.get("daemons", []) if d.get("running")}
                except Exception as exc:
                    daemon_check_err = sanitize_error_for_client(exc, max_len=160)

            if daemon_check_err:
                msg = (
                    f"Skipped worker/submitter checkout repairs: could not verify running submitter daemons "
                    f"({daemon_check_err})"
                )
                manual_review.append(msg)
                _emit(f"[recover] {msg}")
            else:
                for w_dir in worker_child_dirs:
                    w_name = w_dir.name
                    w_oma = w_dir / "open-math-agents"
                    w_fc = w_dir / "formal-conjectures"
                    if w_name in running_subs:
                        if (os.path.lexists(str(w_oma)) and not (_resolve_git_dir(w_oma, boundary_root=ws_root) is not None and (w_oma / "tools" / "oma.sh").is_file())) or (
                            os.path.lexists(str(w_fc)) and not (_resolve_git_dir(w_fc, boundary_root=ws_root) is not None and _fc_checkout_is_complete(w_fc))
                        ):
                            msg = f"Skipped {w_name} checkout repair while submitter daemon is running"
                            manual_review.append(msg)
                            _emit(f"[recover] {msg}")
                        continue
                    if _has_live_batch_lock(w_oma, cfg=cfg):
                        if (os.path.lexists(str(w_oma)) and not (_resolve_git_dir(w_oma, boundary_root=ws_root) is not None and (w_oma / "tools" / "oma.sh").is_file())) or (
                            os.path.lexists(str(w_fc)) and not (_resolve_git_dir(w_fc, boundary_root=ws_root) is not None and _fc_checkout_is_complete(w_fc))
                        ):
                            msg = f"Skipped {w_name} checkout repair while batch send lock is active"
                            manual_review.append(msg)
                            _emit(f"[recover] {msg}")
                        continue
                    _repair_or_clean_oma(w_oma, f"workers/{w_name}/open-math-agents")
                    _repair_or_clean_fc(w_fc, f"workers/{w_name}/formal-conjectures")

        # 7. Prune stale git worktree records when anything changed or broken-repo pass ran
        if git_bin and not dry_run and (cleaned or fixed or include_broken_repos):
            for root_repo in (cfg.paths.oma_root, cfg.paths.fc_root):
                if _git_dir_is_valid(git_bin, root_repo, boundary_root=ws_root):
                    try:
                        _run([git_bin, *_git_win_flags(), "-C", str(root_repo), "worktree", "prune"], check=False, capture=True, timeout=15)
                    except Exception:
                        pass

    if not dry_run and (cleaned or fixed):
        invalidate_readiness_cache(ws_root)
    return _report()


def detect_gh_handle(cfg: FleetConfig) -> str:
    """Detect the authenticated GitHub login via `gh api --hostname github.com user -q .login` if available."""
    gh_bin = cfg.tool_bin("gh_bin", _gh_bin_names())
    if not gh_bin:
        return ""
    try:
        out = subprocess.check_output(
            [gh_bin, "api", "--hostname", "github.com", "user", "-q", ".login"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            **hidden_subprocess_kwargs(),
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
    raw_s = os.fspath(raw_path) if isinstance(raw_path, os.PathLike) else str(raw_path)
    ok, reason = is_safe_ssh_key_path(raw_s)
    if not ok:
        raise ValueError(reason)
    p = Path(os.path.expandvars(raw_s)).expanduser()
    if not p.is_absolute():
        p = cfg.paths.root / p
    ok2, reason2 = is_safe_ssh_key_path(p)
    if not ok2:
        raise ValueError(reason2)
    return Path(os.path.normpath(os.path.abspath(str(p))))


def _is_unsafe_ssh_key_location(cfg: FleetConfig, target: Path) -> str:
    """Return an error reason if `target` sits inside `open-math-agents/` or a shared/world-writable dir."""
    norm_t = os.path.normcase(os.path.normpath(str(target)))
    # Block placing SSH keys inside any open-math-agents checkout
    oma_roots: list[Path] = [cfg.paths.oma_root]
    if cfg.paths.workers_dir.is_dir() and not is_link_or_junction(cfg.paths.workers_dir):
        try:
            for ch in cfg.paths.workers_dir.iterdir():
                if not is_link_or_junction(ch) and ch.is_dir():
                    oma_roots.append(ch / "open-math-agents")
        except OSError:
            pass
    for oma_r in oma_roots:
        norm_o = os.path.normcase(os.path.normpath(str(oma_r)))
        if norm_t == norm_o or norm_t.startswith(norm_o + os.sep):
            return f"SSH key path must not be inside open-math-agents/: {target}"

    parent = target.parent
    parent_posix = parent.as_posix().rstrip("/").lower()
    parent_no_drive = re.sub(r"^[a-z]:", "", parent_posix)
    if parent_posix in ("/tmp", "/var/tmp", "/dev/shm") or parent_no_drive in ("/tmp", "/var/tmp", "/dev/shm"):
        return f"SSH key path must not be directly inside shared temp directory: {parent}"
    try:
        sys_tmp = os.path.normcase(os.path.normpath(tempfile.gettempdir()))
        if os.path.normcase(os.path.normpath(str(parent))) == sys_tmp:
            return f"SSH key path must not be directly inside shared temp directory: {parent}"
    except OSError:
        pass
    if sys.platform != "win32":
        check_dir = parent
        while not check_dir.exists() and check_dir != check_dir.parent:
            check_dir = check_dir.parent
        if check_dir.is_dir() and not is_link_or_junction(check_dir):
            try:
                mode = stat.S_IMODE(os.lstat(str(check_dir)).st_mode)
                if mode & stat.S_IWOTH:
                    return f"SSH key parent directory is world-writable ({oct(mode)}): {check_dir}"
                if check_dir == parent and (mode & stat.S_IWGRP):
                    return f"SSH key parent directory is group-writable ({oct(mode)}): {check_dir}"
            except OSError:
                pass
    return ""


def ensure_ssh_key(
    cfg: FleetConfig,
    gh_handle: str,
    key_path: str | Path | None = None,
    *,
    create: bool = False,
    restrict_to_roots: Sequence[Path] | None = None,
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

    def _raw_err(msg: str, p_str: str = "") -> dict[str, Any]:
        return {
            "ok": False,
            "created": False,
            "path": p_str,
            "pub_path": "",
            "public_key": "",
            "error": msg,
        }

    if raw_kp:
        ok_s, err_s = is_safe_ssh_key_path(raw_kp)
        if not ok_s:
            return _raw_err(err_s)
        raw_p = Path(os.path.expandvars(raw_kp)).expanduser()
        if not raw_p.is_absolute():
            raw_p = cfg.paths.root / raw_p
    else:
        raw_cfg = str(_sub_cfg(cfg).get("ssh_key_path") or "")
        if _has_control_chars(raw_cfg):
            return _raw_err("Configured submission.ssh_key_path contains invalid control characters or NUL bytes.")
        raw_cfg = raw_cfg.strip()
        if raw_cfg:
            ok_s, err_s = is_safe_ssh_key_path(raw_cfg)
            if not ok_s:
                return _raw_err(f"Configured submission.ssh_key_path rejected: {err_s}")
            raw_p = Path(os.path.expandvars(raw_cfg)).expanduser()
            if not raw_p.is_absolute():
                raw_p = cfg.paths.root / raw_p
        else:
            raw_p = Path.home() / ".ssh" / "oma_lefttosolve_ed25519"

    ok_full, err_full = is_safe_ssh_key_path(raw_p)
    if not ok_full:
        return _raw_err(err_full)

    raw_pub = raw_p.with_suffix(raw_p.suffix + ".pub") if raw_p.suffix else Path(str(raw_p) + ".pub")

    if restrict_to_roots is not None:
        contained_target: Path | None = None
        contained_pub: Path | None = None
        for root in restrict_to_roots:
            try:
                root_p = Path(root).expanduser()
                ct = ensure_contained_path(raw_p, root_p, allow_missing=True)
                cp = ensure_contained_path(raw_pub, root_p, allow_missing=True)
                contained_target = ct
                contained_pub = cp
                break
            except ValueError:
                continue
        if contained_target is None or contained_pub is None:
            return {
                "ok": False,
                "created": False,
                "path": str(raw_p),
                "pub_path": str(raw_pub),
                "public_key": "",
                "error": "SSH key path must be inside ~/.ssh or the workspace directory.",
            }
        target = contained_target
        pub = contained_pub
    else:
        try:
            target = _resolve_key_path_no_leaf_deref(cfg, raw_p)
        except ValueError as exc:
            return _raw_err(str(exc), str(raw_p))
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

    loc_err = _is_unsafe_ssh_key_location(cfg, target)
    if loc_err:
        return _err_resp(loc_err)

    with _get_ssh_key_lock(target):
        if is_link_or_junction(target):
            return _err_resp(f"Refusing to read or overwrite symlink/junction SSH key path: {target}")
        if is_link_or_junction(pub):
            return _err_resp(f"Refusing to read or overwrite symlink/junction SSH public key path: {pub}")
        if os.path.lexists(str(target)) and target.is_dir():
            return _err_resp(f"SSH key path is a directory, not a regular file: {target}")
        if os.path.lexists(str(pub)) and pub.is_dir():
            return _err_resp(f"SSH public key path is a directory, not a regular file: {pub}")

        def _derive_pubkey_via_keygen() -> tuple[str, str]:
            key_sig: tuple[int, int] | None = None
            pub_sig: tuple[int, int] | None = None
            try:
                kst = os.lstat(str(target))
                key_sig = (kst.st_mtime_ns, kst.st_size)
            except OSError:
                key_sig = None
            try:
                if os.path.lexists(str(pub)):
                    pst = os.lstat(str(pub))
                    pub_sig = (pst.st_mtime_ns, pst.st_size)
            except OSError:
                pub_sig = None
            cache_key = (os.path.normcase(str(target)), key_sig, pub_sig) if key_sig is not None else None
            if cache_key is not None and not create:
                with _SSH_PUBKEY_CACHE_GUARD:
                    cached_pub = _SSH_PUBKEY_CACHE.get(cache_key)
                    if cached_pub:
                        return cached_pub, ""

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
                return "", f"ssh-keygen -y failed: {sanitize_error_for_client(exc, max_len=160)}"
            if yres.returncode != 0:
                detail = sanitize_error_for_client((yres.stderr or yres.stdout).strip(), max_len=200)
                return "", f"ssh-keygen -y failed (rc={yres.returncode}): {detail}"
            derived = (yres.stdout or "").strip()
            if not _is_valid_ssh_pubkey(derived):
                return "", "Derived SSH public key was empty or malformed."
            if cache_key is not None:
                with _SSH_PUBKEY_CACHE_GUARD:
                    _SSH_PUBKEY_CACHE[cache_key] = derived
            if create and not is_link_or_junction(pub):
                pub_missing_or_empty = False
                if not os.path.lexists(str(pub)):
                    pub_missing_or_empty = True
                elif pub.is_file():
                    try:
                        pub_missing_or_empty = pub.stat().st_size == 0
                    except OSError:
                        pub_missing_or_empty = False
                if pub_missing_or_empty:
                    try:
                        atomic_write_text(pub, derived + "\n", mode=0o644)
                    except OSError:
                        pass
            return derived, ""

        if target.is_file():
            try:
                st = target.stat()
                key_size = st.st_size
            except OSError as exc:
                return _err_resp(f"Could not stat SSH key {target}: {exc}")
            if key_size <= 0:
                return _err_resp(f"Existing SSH private key at {target} is empty (0 bytes) or corrupt. Delete it and regenerate.")
            if sys.platform != "win32" and (stat.S_IMODE(st.st_mode) & 0o077):
                if not create:
                    return _err_resp(
                        f"SSH private key at {target} has overly permissive mode "
                        f"{oct(stat.S_IMODE(st.st_mode))}; run `chmod 600` on it."
                    )
                try:
                    head_b = target.read_bytes()[:64]
                except OSError as exc:
                    return _err_resp(f"Could not read SSH key {target}: {exc}")
                if not head_b.startswith(b"-----BEGIN "):
                    return _err_resp(f"File at {target} does not look like an SSH private key; refusing to chmod.")
                try:
                    os.chmod(str(target), 0o600)
                    st2 = target.stat()
                    if stat.S_IMODE(st2.st_mode) & 0o077:
                        return _err_resp(
                            f"SSH private key at {target} has overly permissive mode "
                            f"{oct(stat.S_IMODE(st2.st_mode))} and could not be tightened to 0o600."
                        )
                except OSError as exc:
                    return _err_resp(
                        f"SSH private key at {target} has overly permissive mode "
                        f"{oct(stat.S_IMODE(st.st_mode))} and chmod 0o600 failed: {exc}"
                    )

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

        if os.path.lexists(str(target)):
            return _err_resp(f"Refusing to overwrite existing non-regular file at SSH key path: {target}")
        if os.path.lexists(str(pub)):
            return _err_resp(
                f"Refusing to overwrite existing SSH public key file at {pub} while private key {target} is missing."
            )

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
        pub_installed_by_us = False
        pub_install_err = ""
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
                kg_err = redact_text_secrets((kres.stderr or kres.stdout).strip()[:200])
                return _err_resp(f"ssh-keygen failed (rc={kres.returncode}): {kg_err}")

            if tmp_key.is_file() and tmp_key.stat().st_size > 0:
                if sys.platform != "win32":
                    try:
                        os.chmod(str(tmp_key), 0o600)
                    except OSError as exc:
                        return _err_resp(f"Could not set 0o600 mode on generated SSH private key: {exc}")
                try:
                    os.link(str(tmp_key), str(target))
                    created_by_us = True
                except FileExistsError:
                    # Another process installed the key first — keep theirs intact
                    created_by_us = False
                except OSError:
                    fd = -1
                    created_partial = False
                    try:
                        key_bytes = tmp_key.read_bytes()
                        fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        created_partial = True
                        view = memoryview(key_bytes)
                        while view:
                            written = os.write(fd, view)
                            if written <= 0:
                                raise OSError("short write installing SSH private key")
                            view = view[written:]
                        os.fsync(fd)
                        os.close(fd)
                        fd = -1
                        if sys.platform != "win32":
                            os.chmod(str(target), 0o600)
                        created_by_us = True
                    except FileExistsError:
                        created_by_us = False
                    except OSError as exc:
                        if fd >= 0:
                            try:
                                os.close(fd)
                            except OSError:
                                pass
                        if created_partial:
                            try:
                                target.unlink(missing_ok=True)
                            except OSError:
                                pass
                        return _err_resp(f"Could not install generated SSH private key at {target}: {exc}")
                if created_by_us and tmp_pub.is_file():
                    if is_link_or_junction(pub):
                        pub_install_err = f"Refusing to overwrite symlink/junction SSH public key path: {pub}"
                    elif os.path.lexists(str(pub)):
                        pub_install_err = f"Refusing to overwrite existing SSH public key file at {pub}"
                    else:
                        try:
                            os.link(str(tmp_pub), str(pub))
                            pub_installed_by_us = True
                        except FileExistsError:
                            pub_install_err = f"Refusing to overwrite existing SSH public key file at {pub}"
                        except OSError:
                            pfd = -1
                            p_created = False
                            try:
                                pub_bytes = tmp_pub.read_bytes()
                                pfd = os.open(str(pub), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                                p_created = True
                                pview = memoryview(pub_bytes)
                                while pview:
                                    pw = os.write(pfd, pview)
                                    if pw <= 0:
                                        raise OSError("short write installing SSH public key")
                                    pview = pview[pw:]
                                os.fsync(pfd)
                                os.close(pfd)
                                pfd = -1
                                pub_installed_by_us = True
                            except OSError as exc:
                                if pfd >= 0:
                                    try:
                                        os.close(pfd)
                                    except OSError:
                                        pass
                                if p_created:
                                    try:
                                        pub.unlink(missing_ok=True)
                                    except OSError:
                                        pass
                                pub_install_err = f"Could not install generated SSH public key at {pub}: {exc}"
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

        if pub_install_err:
            if created_by_us:
                try:
                    target.unlink(missing_ok=True)
                except OSError:
                    pass
            return _err_resp(pub_install_err)

        if not target.is_file() or target.stat().st_size <= 0:
            return _err_resp(f"Generated SSH private key at {target} is missing or empty.")

        if sys.platform != "win32":
            try:
                st_new = target.stat()
                if stat.S_IMODE(st_new.st_mode) & 0o077:
                    os.chmod(str(target), 0o600)
                    st_chk = target.stat()
                    if stat.S_IMODE(st_chk.st_mode) & 0o077:
                        return _err_resp(f"Could not tighten SSH private key permissions at {target} to 0o600.")
            except OSError as exc:
                return _err_resp(f"Could not tighten SSH private key permissions at {target} to 0o600: {exc}")

        pub_txt = ""
        if pub.is_file() and not is_link_or_junction(pub):
            try:
                pub_txt = pub.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                pub_txt = ""
        if not _is_valid_ssh_pubkey(pub_txt):
            pub_txt, derive_err = _derive_pubkey_via_keygen()
            if not _is_valid_ssh_pubkey(pub_txt):
                if created_by_us:
                    try:
                        target.unlink(missing_ok=True)
                    except OSError:
                        pass
                if pub_installed_by_us:
                    try:
                        pub.unlink(missing_ok=True)
                    except OSError:
                        pass
                return _err_resp(f"Generated SSH key at {target} has no valid public key ({derive_err or 'invalid .pub'}).")

        return {
            "ok": True,
            "created": created_by_us,
            "path": str(target),
            "pub_path": str(pub),
            "public_key": pub_txt,
            "error": "",
        }


def _is_provision_lock_file_stale(lock_path: Path) -> bool:
    """Return True if `claims/.provision.lock` belongs to a dead owner or is an aged corrupt file."""
    try:
        st = lock_path.stat()
        age = time.time() - st.st_mtime
        raw = lock_path.read_text(encoding="utf-8", errors="replace").strip()
        if raw.startswith("{"):
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                if parsed.get("pid"):
                    return not lock_owner_is_alive(parsed)
                return age > 15.0
        return age > 15.0
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        try:
            return (time.time() - lock_path.stat().st_mtime) > 15.0
        except OSError:
            return False


@contextlib.contextmanager
def _workspace_provision_lock(cfg: FleetConfig, timeout_sec: float = 1.0) -> Iterator[None]:
    """Serialize provisioning across processes via reapable `claims/.provision.lock` guarded by `.guard`."""
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    lock_path = cfg.paths.claims_dir / ".provision.lock"
    token = uuid.uuid4().hex
    my_pid = os.getpid()
    payload = json.dumps(
        {
            "pid": my_pid,
            "boot_id": host_boot_id(),
            "proc_start": process_start_id(my_pid),
            "token": token,
            "ts": utc_now_iso(),
        }
    )
    fd = acquire_reapable_lock(
        lock_path,
        payload=payload,
        is_stale_fn=_is_provision_lock_file_stale,
        timeout_sec=max(0.0, float(timeout_sec)),
        poll_sec=0.05,
        mode=0o600,
    )
    if fd is None:
        hpid: Any = "unknown"
        try:
            raw = lock_path.read_text(encoding="utf-8", errors="replace").strip()
            if raw.startswith("{"):
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and parsed.get("pid"):
                    hpid = parsed.get("pid")
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            pass
        raise RuntimeError(
            f"Workspace provisioning is already in progress (pid={hpid}, lock={lock_path})."
        )

    expected_ino: int | None = None
    try:
        expected_ino = os.fstat(fd).st_ino
    except OSError:
        expected_ino = None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    try:
        yield
    finally:
        release_reapable_lock(
            lock_path,
            expected_token=token,
            expected_ino=expected_ino,
            owner_pid=my_pid,
        )


_SAFE_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _mathlib_cache_is_warm(fc_root: Path, want_rev: str) -> bool:
    """Return True if `.lake/.lts_cache_commit` matches `want_rev`, Mathlib `.olean` is non-empty, and siblings exist."""
    if not want_rev:
        return False
    stamp = fc_root / ".lake" / _CACHE_STAMP_FILE
    if is_link_or_junction(stamp) or is_link_or_junction(stamp.parent) or not stamp.is_file():
        return False
    try:
        recorded = stamp.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return False
    if recorded != want_rev:
        return False
    if not _mathlib_has_nonempty_olean(fc_root):
        return False
    return _manifest_sibling_packages_ok(fc_root)


def _prefetch_lake_manifest_packages(
    cfg: FleetConfig,
    fc_root: Path,
    git_bin: str,
    *,
    env: dict[str, str] | None = None,
    max_workers: int = 4,
    log_cb: Callable[[str], None] | None = None,
    stage_cb: Callable[[str, str, str, float | None], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
) -> dict[str, Any]:
    """Fetch `formal-conjectures/lake-manifest.json` git packages in parallel at `--depth 1`."""
    emit = log_cb or print
    manifest_path = fc_root / "lake-manifest.json"
    if is_link_or_junction(fc_root) or is_link_or_junction(manifest_path) or not manifest_path.is_file():
        return {"ok": True, "total": 0, "ready": 0, "fetched": 0, "skipped": 0, "failed": []}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        emit(f"[deps] Warning: could not parse lake-manifest.json: {exc}")
        return {"ok": False, "total": 0, "ready": 0, "fetched": 0, "skipped": 0, "failed": ["lake-manifest.json"]}
    if not isinstance(manifest, dict):
        emit("[deps] Warning: lake-manifest.json root is not a JSON object.")
        return {"ok": False, "total": 0, "ready": 0, "fetched": 0, "skipped": 0, "failed": ["lake-manifest.json"]}

    lake_dir = fc_root / ".lake"
    default_pkgs_dir = lake_dir / "packages"
    if is_link_or_junction(lake_dir) or is_link_or_junction(default_pkgs_dir):
        emit(f"[deps] Refusing symlink/junction .lake or .lake/packages under {fc_root}.")
        return {"ok": False, "total": 0, "ready": 0, "fetched": 0, "skipped": 0, "failed": []}

    raw_pkgs_dir = str(manifest.get("packagesDir") or ".lake/packages").strip() or ".lake/packages"
    try:
        raw_p = Path(raw_pkgs_dir)
        cand_pkgs_dir = raw_p if raw_p.is_absolute() else (fc_root / raw_p)
        pkgs_dir = ensure_contained_path(cand_pkgs_dir, lake_dir, allow_missing=True)
        if pkgs_dir.resolve() == lake_dir.resolve():
            raise ValueError("packagesDir must be a subdirectory inside .lake/")
    except ValueError as exc:
        emit(f"[deps] Refusing unsafe lake-manifest packagesDir {raw_pkgs_dir!r}: {exc}")
        return {"ok": False, "total": 0, "ready": 0, "fetched": 0, "skipped": 0, "failed": []}
    pkgs_dir.mkdir(parents=True, exist_ok=True)

    # Sweep any stale dead-PID .pkg.*.tmp staging directories
    _sweep_stale_tmp_dirs(pkgs_dir, ".pkg.", ".tmp")

    specs: list[tuple[str, str, str, str, str]] = []
    for pkg in manifest.get("packages") or []:
        if not isinstance(pkg, dict) or pkg.get("type") != "git":
            continue
        name = str(pkg.get("name") or "").strip()
        url = str(pkg.get("url") or "").strip()
        rev = str(pkg.get("rev") or "").strip()
        input_rev = str(pkg.get("inputRev") or "").strip()
        sub_dir = str(pkg.get("subDir") or "").strip()
        if not name or name.startswith(".") or not _SAFE_PKG_NAME_RE.match(name):
            continue
        if not url or url.startswith("-") or _has_control_chars(url) or not url.startswith("https://"):
            continue
        try:
            parsed_url = urllib.parse.urlparse(url)
        except ValueError:
            continue
        if parsed_url.scheme != "https" or not parsed_url.netloc or not parsed_url.hostname:
            continue
        try:
            rev = validate_git_sha(rev)
        except ValueError:
            continue
        if (
            input_rev.startswith("-")
            or _has_control_chars(input_rev)
            or ":" in input_rev
            or ".." in input_rev
            or any(ch.isspace() for ch in input_rev)
        ):
            input_rev = ""
        specs.append((name, url, rev, input_rev, sub_dir))

    total = len(specs)
    if total == 0:
        return {"ok": True, "total": 0, "ready": 0, "fetched": 0, "skipped": 0, "failed": []}

    plain_env = _plain_git_env(cfg)
    non_github_fetch_env = {**plain_env, "GIT_ALLOW_PROTOCOL": "https"}
    has_github_spec = any(_is_github_https_url(u) for _, u, _, _, _ in specs)
    if has_github_spec:
        gh_base = _strip_git_trace_env(dict(env)) if env is not None else _github_git_env(cfg, base_env=plain_env)
        github_fetch_env = {**gh_base, "GIT_ALLOW_PROTOCOL": "https"}
    else:
        github_fetch_env = non_github_fetch_env
    emit(f"[deps] Prefetching {total} Lean package(s) in parallel (shallow pinned revisions)...")
    if stage_cb is not None:
        stage_cb("deps", "running", f"0/{total} Lean packages ready", None)

    def _pkg_is_ready(pkg_dir: Path, want_rev: str, sub_dir: str = "") -> bool:
        if is_link_or_junction(pkg_dir) or not (pkg_dir / ".git").exists():
            return False
        if not _pkg_dir_has_lake_sentinel(pkg_dir, sub_dir=sub_dir):
            return False
        return _git_rev_parse(git_bin, pkg_dir, "HEAD") == want_rev

    counter_lock = threading.Lock()
    rate_lock = threading.Lock()
    rate_limit_until = [0.0]
    done_count = 0
    fetched_count = 0
    skipped_count = 0
    failed_names: list[str] = []

    def _wait_shared_rate_limit(pkg_name: str) -> None:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Provisioning cancelled.")
            with rate_lock:
                rem = rate_limit_until[0] - time.monotonic()
            if rem <= 0.0:
                return
            emit(f"[deps:{pkg_name}] Waiting {int(rem) + 1}s for shared GitHub rate-limit backoff...")
            if cancel_event is not None:
                if cancel_event.wait(timeout=min(rem, 1.0)):
                    raise RuntimeError("Provisioning cancelled.")
            else:
                time.sleep(min(rem, 1.0))

    def _fetch_one(spec: tuple[str, str, str, str, str]) -> tuple[str, str, str]:
        name, url, rev, input_rev, sub_dir = spec
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("Provisioning cancelled.")
        dst_cand = pkgs_dir / name
        if is_link_or_junction(dst_cand):
            return name, "failed", f"refusing symlink/junction package path: {dst_cand}"
        try:
            dst = ensure_contained_path(dst_cand, pkgs_dir, allow_missing=True)
        except ValueError as exc:
            return name, "failed", str(exc)
        if _pkg_is_ready(dst, rev, sub_dir=sub_dir):
            return name, "skipped", ""

        tmp = pkgs_dir / f".pkg.{name}.{os.getpid()}.tmp"
        _rmtree_safe(tmp)
        tmp.mkdir(parents=True, exist_ok=True)
        pkg_log = (lambda ln, _n=name: emit(f"[deps:{_n}] {ln}")) if log_cb is not None else None
        pkg_hb = (
            (lambda el, _n=name: emit(f"[deps:{_n}] Still downloading ({int(el)}s elapsed)..."))
            if log_cb is not None
            else None
        )
        fetch_env = github_fetch_env if _is_github_https_url(url) else non_github_fetch_env
        rate_backoffs = (20.0, 45.0, 60.0, 75.0)
        net_backoffs = (3.0, 8.0, 15.0)
        try:
            _run([git_bin, *_git_win_flags(), "init", "-q", str(tmp)], env=plain_env, check=True, capture=True, timeout=30)
            _run(
                [git_bin, *_git_win_flags(), "-C", str(tmp), "remote", "add", "origin", url],
                env=plain_env,
                check=True,
                capture=True,
                timeout=30,
            )

            def _try_fetch(target_ref: str) -> tuple[bool, bool, str]:
                for attempt in range(1, 6):
                    if _is_github_https_url(url):
                        _wait_shared_rate_limit(name)
                    try:
                        _run_maybe_streamed(
                            [
                                git_bin,
                                *_git_win_flags(),
                                "-c",
                                "protocol.ext.allow=never",
                                "-c",
                                "protocol.file.allow=never",
                                "-C",
                                str(tmp),
                                "fetch",
                                "--depth",
                                "1",
                                "--no-tags",
                                "--progress",
                                "origin",
                                target_ref,
                            ],
                            env=fetch_env,
                            check=True,
                            log_cb=pkg_log,
                            cancel_event=cancel_event,
                            proc_hook=proc_hook,
                            heartbeat_cb=pkg_hb,
                            stall_timeout_sec=120.0,
                            timeout_sec=900.0,
                        )
                        return True, False, ""
                    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                        if isinstance(exc, subprocess.TimeoutExpired):
                            err_blob = f"timed out after {int(exc.timeout or 300)}s"
                            is_transient = True
                            is_rate = False
                        else:
                            err_blob = f"{exc.output or ''}\n{exc.stderr or ''}"
                            is_transient = bool(_TRANSIENT_GIT_CLONE_RE.search(err_blob))
                            is_rate = bool(_GIT_RATE_LIMIT_RE.search(err_blob))
                        eff_attempts = 5 if is_rate else 3
                        if attempt < eff_attempts and is_transient:
                            sched = rate_backoffs if is_rate else net_backoffs
                            wait_s = sched[min(attempt - 1, len(sched) - 1)]
                            if is_rate and _is_github_https_url(url):
                                with rate_lock:
                                    rate_limit_until[0] = max(rate_limit_until[0], time.monotonic() + wait_s)
                            emit(
                                f"[deps:{name}] {'HTTP 429 rate limit' if is_rate else 'Transient network error'}; "
                                f"retrying in {int(wait_s)}s (attempt {attempt}/{eff_attempts})..."
                            )
                            if cancel_event is not None:
                                if cancel_event.wait(timeout=wait_s):
                                    raise RuntimeError("Provisioning cancelled.")
                            else:
                                time.sleep(wait_s)
                            continue
                        return False, is_transient, err_blob.strip()[:200]
                return False, True, "retry limit exhausted"

            ok_fetch, was_transient, err_txt = _try_fetch(rev)
            if not ok_fetch and not was_transient and input_rev:
                ok_fetch, _, err_txt = _try_fetch(input_rev)
                if ok_fetch and _git_rev_parse(git_bin, tmp, "FETCH_HEAD") != rev:
                    ok_fetch = False
                    err_txt = f"inputRev {input_rev} resolved to wrong commit (expected {rev[:12]})"
            if not ok_fetch:
                raise RuntimeError(err_txt or f"failed to fetch {rev[:12]}")

            _run_maybe_streamed(
                [git_bin, *_git_win_flags(), "-C", str(tmp), "checkout", "--force", "--detach", "FETCH_HEAD"],
                env=plain_env,
                check=True,
                log_cb=pkg_log,
                cancel_event=cancel_event,
                proc_hook=proc_hook,
                heartbeat_cb=pkg_hb,
            )
            _configure_git_repo_win(git_bin, tmp)
            if _git_rev_parse(git_bin, tmp, "HEAD") != rev:
                raise RuntimeError(f"HEAD mismatch after checkout (expected {rev[:12]})")

            _swap_dir_into_place(tmp, dst)
            return name, "fetched", ""
        except RuntimeError as exc:
            _rmtree_safe(tmp)
            if cancel_event is not None and cancel_event.is_set():
                raise
            return name, "failed", str(exc)
        except Exception as exc:
            _rmtree_safe(tmp)
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Provisioning cancelled.") from exc
            return name, "failed", str(exc)

    pool_size = max(1, min(int(max_workers), total))
    with ThreadPoolExecutor(max_workers=pool_size) as pool:
        futs = [pool.submit(_fetch_one, sp) for sp in specs]
        for fut in as_completed(futs):
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Provisioning cancelled.")
            name, outcome, err_detail = fut.result()
            with counter_lock:
                done_count += 1
                if outcome == "fetched":
                    fetched_count += 1
                    emit(f"[deps] Ready ({done_count}/{total}): {name}")
                elif outcome == "skipped":
                    skipped_count += 1
                    emit(f"[deps] Already ready ({done_count}/{total}): {name}")
                else:
                    failed_names.append(name)
                    emit(f"[deps] Falling back to lake for {name}: {err_detail[:180]}")
                cur_done = done_count
            if stage_cb is not None:
                stage_cb("deps", "running", f"{cur_done}/{total} Lean packages ready ({name})", None)

    return {
        "ok": not failed_names,
        "total": total,
        "ready": fetched_count + skipped_count,
        "fetched": fetched_count,
        "skipped": skipped_count,
        "failed": failed_names,
    }


def provision_workspace(
    cfg: FleetConfig,
    *,
    skip_clone: bool = False,
    skip_cache: bool = False,
    log_cb: Callable[[str], None] | None = None,
    stage_cb: Callable[[str, str, str, float | None], None] | None = None,
    cancel_event: threading.Event | None = None,
    proc_hook: Callable[[subprocess.Popen[Any] | None], None] | None = None,
    _lock_held: bool = False,
) -> dict[str, Any]:
    """Save config, materialize assets & prompts, clone/pin repos, prefetch Lean deps, warm cache, and provision worktrees."""
    emit = log_cb or print
    warnings: list[str] = []
    prompts_res: dict[str, Any] | None = None
    stage_labels = {
        "config": "Save config & prompts",
        "repos": "Download problem catalog",
        "deps": "Download Lean packages",
        "cache": "Warm Mathlib proof cache",
        "workers": "Prepare solver workspaces",
        "mcp": "Connect AI apps",
    }
    stages_state: dict[str, dict[str, Any]] = {
        sid: {"id": sid, "label": lbl, "status": "pending", "detail": "", "elapsed_sec": None}
        for sid, lbl in stage_labels.items()
    }

    active_stage: list[str | None] = [None]

    def _stage(stage_id: str, status: str, detail: str = "", elapsed: float | None = None) -> None:
        if status == "running":
            active_stage[0] = stage_id
        elif active_stage[0] == stage_id:
            active_stage[0] = None
        rec = stages_state.get(stage_id)
        if rec is not None:
            rec["status"] = status
            rec["detail"] = detail
            if elapsed is not None:
                rec["elapsed_sec"] = round(max(0.0, float(elapsed)), 1)
        if stage_cb is not None:
            try:
                stage_cb(stage_id, status, detail, elapsed)
            except Exception:
                pass

    def _stages_list() -> list[dict[str, Any]]:
        return [dict(v) for v in stages_state.values()]

    def emit_err(msg: str) -> None:
        if log_cb is not None:
            log_cb(msg)
        else:
            print(msg, file=sys.stderr)

    def _fail(err_msg: str, *, manual_review: list[str] | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ok": False,
            "returncode": 1,
            "error": err_msg,
            "warnings": warnings,
            "config_path": str(cfg.config_path),
            "prompts": prompts_res,
            "stages": _stages_list(),
        }
        if manual_review is not None:
            out["manual_review"] = manual_review
        return out

    if cancel_event is not None and cancel_event.is_set():
        return _fail("Provisioning cancelled.")

    try:
        lock_ctx = contextlib.nullcontext() if _lock_held else _workspace_provision_lock(cfg)
        with lock_ctx:
            # Stage 1: config, runtime dirs, assets, prompts
            t_cfg = time.monotonic()
            _stage("config", "running", "Saving configuration & generating prompts...")
            cfg.data["schema_version"] = CONFIG_SCHEMA_VERSION
            for legacy_key in ("worker_count", "worker_names", "submitter_count"):
                cfg.data.pop(legacy_key, None)
            cfg.data["pools"] = normalize_pools(cfg.data.get("pools"))
            if not isinstance(cfg.data.get("submission"), dict):
                cfg.data["submission"] = {}
            raw_sub_n = cfg.data["submission"].get("submitters")
            if isinstance(raw_sub_n, str) and raw_sub_n.strip().lower() == "auto":
                cfg.data["submission"]["submitters"] = "auto"
            else:
                cfg.data["submission"]["submitters"] = cfg.submitter_count

            existing_v1 = _load_raw_v1_config_if_present(cfg.config_path)
            if existing_v1 is not None:
                _backup_raw_v1_config(cfg.config_path, existing_v1[0])

            cfg.save()
            cfg.paths.ensure_runtime_dirs()
            _write_submit_env(cfg)
            asset_errors: list[str] = []
            _materialize_workspace_assets(cfg, errors_out=asset_errors)
            for a_err in asset_errors:
                w_msg = f"[warn] {a_err}"
                emit_err(w_msg)
                warnings.append(w_msg)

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

            mcp_registered_harnesses: list[str] = []
            for h_name in cfg.active_harnesses():
                try:
                    from .harnesses.registry import register_harness_mcp

                    reg_out = register_harness_mcp(
                        cfg,
                        h_name,
                        scope="workspace",
                        dry_run=False,
                        preserve_existing_role=True,
                    )
                    if reg_out.get("ok"):
                        if reg_out.get("written"):
                            emit(f"[ok] Registered {h_name} workspace MCP config")
                            mcp_registered_harnesses.append(h_name)
                        elif reg_out.get("already_registered"):
                            mcp_registered_harnesses.append(h_name)
                except Exception as exc:
                    w_msg = f"[warn] Could not register {h_name} workspace MCP config: {redact_text_secrets(str(exc))}"
                    emit_err(w_msg)
                    warnings.append(w_msg)

            if not cfg.paths.skip_file.exists():
                atomic_write_text(cfg.paths.skip_file, "")

            emit(f"[ok] Saved configuration to {cfg.config_path}")
            _stage("config", "done", "Config & prompts saved", time.monotonic() - t_cfg)

            if skip_clone:
                invalidate_readiness_cache(cfg.paths.root)
                emit("[skip] Skipped cloning repositories (--skip-clone).")
                for sid in ("repos", "deps", "cache", "workers"):
                    _stage(sid, "skipped", "Skipped (--skip-clone)")
                return {
                    "ok": True,
                    "returncode": 0,
                    "error": "",
                    "warnings": warnings,
                    "config_path": str(cfg.config_path),
                    "prompts": prompts_res,
                    "mcp_registered_harnesses": mcp_registered_harnesses,
                    "stages": _stages_list(),
                }

            git_bin = cfg.tool_bin("git_bin", ("git",))
            if not git_bin:
                err = "ERROR: git is required to clone repositories."
                emit_err(err)
                _stage("repos", "error", "git not found")
                return _fail(err)

            gh_bin = cfg.tool_bin("gh_bin", _gh_bin_names())
            gh_handle = str(cfg.data.get("github_handle") or "").strip() or cfg.github_handle

            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Provisioning cancelled.")

            # Stage 2: auto-recover & parallel lightweight repo clones
            t_repos = time.monotonic()
            _stage("repos", "running", "Checking & downloading repositories...")
            rec_rep = recover_interrupted_workspace(
                cfg,
                include_broken_repos=True,
                skip_valid_repo_repair=True,
                defer_bwrap_submitter_repair=True,
                ignore_own_lock=True,
                log_cb=emit,
                cancel_event=cancel_event,
                proc_hook=proc_hook,
            )
            stage2_pruned = not rec_rep.get("skipped")
            manual_review = list(rec_rep.get("manual_review") or [])
            if manual_review:
                for mr_item in manual_review:
                    emit_err(f"[manual_review] {mr_item}")
                err = (
                    "Manual review required before provisioning can continue: "
                    + "; ".join(manual_review[:3])
                    + (f" (+{len(manual_review) - 3} more)" if len(manual_review) > 3 else "")
                )
                emit_err(f"ERROR: {err}")
                _stage("repos", "error", "Manual review required (preserved user work)")
                return _fail(err, manual_review=manual_review)

            _lazy_stage_git_env: list[dict[str, str] | None] = [None]

            def _get_stage_git_env() -> dict[str, str]:
                if _lazy_stage_git_env[0] is None:
                    _lazy_stage_git_env[0] = _github_git_env(cfg)
                return _lazy_stage_git_env[0]

            def _repos_hb(label: str, el: float) -> None:
                emit(f"[clone:{label}] Still downloading ({int(el)}s elapsed)...")
                _stage("repos", "running", f"Downloading repositories ({int(el)}s elapsed)...")

            need_oma = not (
                _resolve_git_dir(cfg.paths.oma_root, boundary_root=cfg.paths.root) is not None
                and (cfg.paths.oma_root / "tools" / "oma.sh").is_file()
            )
            need_fc = not (
                _resolve_git_dir(cfg.paths.fc_root, boundary_root=cfg.paths.root) is not None
                and _fc_checkout_is_complete(cfg.paths.fc_root)
            )
            oma_just_cloned = False

            # Attempt authenticated in-place repair on valid partial root repos matching the expected
            # GitHub remote slug before falling back to `_atomic_clone()`, preserving `.lake/packages`
            # and avoiding spurious replacement blocks when local user work exists in `open-math-agents`.
            if (
                need_oma
                and os.path.lexists(str(cfg.paths.oma_root))
                and not is_link_or_junction(cfg.paths.oma_root)
                and not _has_live_batch_lock(cfg.paths.oma_root, cfg=cfg)
                and _git_dir_is_valid(git_bin, cfg.paths.oma_root, boundary_root=cfg.paths.root)
                and _git_rev_parse(git_bin, cfg.paths.oma_root, "HEAD", boundary_root=cfg.paths.root)
            ):
                oma_origin_slug = _github_repo_slug(
                    _read_repo_remote_url(git_bin, cfg.paths.oma_root, "origin", boundary_root=cfg.paths.root)
                )
                oma_upstream_slug = _github_repo_slug(
                    _read_repo_remote_url(git_bin, cfg.paths.oma_root, "upstream", boundary_root=cfg.paths.root)
                )
                oma_up_expected = _github_repo_slug(OMA_UPSTREAM_URL)
                oma_expected_slugs = {oma_up_expected} if oma_up_expected else set()
                if is_valid_github_handle(gh_handle):
                    oma_expected_slugs.add(f"{gh_handle.lower()}/open-math-agents")
                if (
                    (oma_up_expected and oma_upstream_slug == oma_up_expected)
                    or (oma_origin_slug is not None and oma_origin_slug in oma_expected_slugs)
                ):
                    # Verify no submitter daemons are running and no tracked proof/reduction/statement
                    # edits exist before force-checking out HEAD in place; otherwise fall through to
                    # `_check_oma_replace_guard` so local tracked work is preserved.
                    can_repair_oma = True
                    try:
                        dstat_oma = daemon_status(cfg, only="submitter")
                        if any(
                            d.get("running") or d.get("unverifiable")
                            for d in dstat_oma.get("daemons", [])
                            if isinstance(d, dict)
                        ):
                            can_repair_oma = False
                    except Exception:
                        can_repair_oma = False
                    if can_repair_oma:
                        try:
                            st_oma = _run(
                                [
                                    git_bin,
                                    *_git_win_flags(),
                                    "-C",
                                    str(cfg.paths.oma_root),
                                    "status",
                                    "--porcelain",
                                    "--untracked-files=no",
                                    "--",
                                    "proofs",
                                    "reductions",
                                    "statements",
                                ],
                                check=False,
                                capture=True,
                                timeout=10,
                            )
                            if st_oma.returncode != 0 or bool((st_oma.stdout or "").strip()):
                                can_repair_oma = False
                        except Exception:
                            can_repair_oma = False
                    if can_repair_oma:
                        emit("[repair] Restoring partial open-math-agents checkout in place...")
                        try:
                            _clear_stale_git_locks(
                                cfg.paths.oma_root,
                                max_age_sec=_stale_git_lock_age_sec(cfg),
                                force_static=False,
                                boundary_root=cfg.paths.root,
                            )
                            _configure_sparse_oma(
                                git_bin,
                                cfg.paths.oma_root,
                                include_content_dirs=False,
                                include_root_content=True,
                                do_checkout=True,
                                cfg=cfg,
                                env=_get_stage_git_env(),
                                log_cb=log_cb,
                                cancel_event=cancel_event,
                                proc_hook=proc_hook,
                                heartbeat_cb=lambda el: _repos_hb("oma", el),
                            )
                            if (cfg.paths.oma_root / "tools" / "oma.sh").is_file():
                                need_oma = False
                                emit("[repair] Restored open-math-agents checkout in place.")
                            else:
                                w_msg = (
                                    "[warn] In-place repair of open-math-agents left tools/oma.sh missing; "
                                    "falling back to fresh clone."
                                )
                                emit_err(w_msg)
                                warnings.append(w_msg)
                        except Exception as exc:
                            if cancel_event is not None and cancel_event.is_set():
                                raise RuntimeError("Provisioning cancelled.") from exc
                            w_msg = (
                                f"[warn] In-place repair of open-math-agents failed "
                                f"({sanitize_error_for_client(exc, max_len=160)}); falling back to fresh clone."
                            )
                            emit_err(w_msg)
                            warnings.append(w_msg)

            if (
                need_fc
                and os.path.lexists(str(cfg.paths.fc_root))
                and not is_link_or_junction(cfg.paths.fc_root)
                and _git_dir_is_valid(git_bin, cfg.paths.fc_root, boundary_root=cfg.paths.root)
                and _git_rev_parse(git_bin, cfg.paths.fc_root, "HEAD", boundary_root=cfg.paths.root)
            ):
                fc_origin_slug = _github_repo_slug(
                    _read_repo_remote_url(git_bin, cfg.paths.fc_root, "origin", boundary_root=cfg.paths.root)
                )
                fc_upstream_slug = _github_repo_slug(
                    _read_repo_remote_url(git_bin, cfg.paths.fc_root, "upstream", boundary_root=cfg.paths.root)
                )
                fc_expected_slug = _github_repo_slug(FC_UPSTREAM_URL)
                if fc_expected_slug and fc_expected_slug in (fc_origin_slug, fc_upstream_slug):
                    emit("[repair] Restoring partial formal-conjectures checkout in place...")
                    try:
                        _clear_stale_git_locks(
                            cfg.paths.fc_root,
                            max_age_sec=_stale_git_lock_age_sec(cfg),
                            force_static=False,
                            boundary_root=cfg.paths.root,
                        )
                        repaired_fc = False
                        pin_fc_early = (
                            _read_pinned_fc_commit(cfg.paths.oma_root)
                            if (cfg.paths.oma_root / "tools" / "oma.sh").is_file()
                            else ""
                        )
                        if pin_fc_early:
                            repaired_fc = _sync_fc_to_pinned_commit(
                                git_bin,
                                cfg.paths.fc_root,
                                pin_fc_early,
                                cfg=cfg,
                                log_cb=log_cb,
                                cancel_event=cancel_event,
                                proc_hook=proc_hook,
                            )
                        if not repaired_fc:
                            rc_fc_rep = _run_maybe_streamed(
                                [git_bin, *_git_win_flags(), "-C", str(cfg.paths.fc_root), "checkout", "--force", "HEAD"],
                                env=_get_stage_git_env(),
                                check=False,
                                log_cb=log_cb,
                                cancel_event=cancel_event,
                                proc_hook=proc_hook,
                                heartbeat_cb=lambda el: _repos_hb("fc", el),
                                stall_timeout_sec=120.0,
                                timeout_sec=300.0,
                                lock_cleanup_repos=(cfg.paths.fc_root,),
                                lock_cleanup_boundary=cfg.paths.root,
                            )
                            repaired_fc = rc_fc_rep == 0 and _fc_checkout_is_complete(cfg.paths.fc_root)
                        if repaired_fc:
                            need_fc = False
                            emit("[repair] Restored formal-conjectures checkout in place.")
                        else:
                            w_msg = (
                                "[warn] In-place repair of formal-conjectures left an incomplete checkout; "
                                "falling back to fresh clone."
                            )
                            emit_err(w_msg)
                            warnings.append(w_msg)
                    except Exception as exc:
                        if cancel_event is not None and cancel_event.is_set():
                            raise RuntimeError("Provisioning cancelled.") from exc
                        w_msg = (
                            f"[warn] In-place repair of formal-conjectures failed "
                            f"({sanitize_error_for_client(exc, max_len=160)}); falling back to fresh clone."
                        )
                        emit_err(w_msg)
                        warnings.append(w_msg)

            if need_oma and os.path.lexists(str(cfg.paths.oma_root)):
                guard_msg = _check_oma_replace_guard(cfg, cfg.paths.oma_root, "open-math-agents", git_bin=git_bin)
                if guard_msg:
                    emit_err(f"[manual_review] {guard_msg}")
                    _stage("repos", "error", "Manual review required (preserved user work)")
                    return _fail(guard_msg, manual_review=[guard_msg])

            oma_fallbacks: tuple[str, ...] = ()
            if is_valid_github_handle(gh_handle) and gh_handle.lower() != "lefttosolve2" and gh_bin:
                oma_fallbacks = (f"https://github.com/{gh_handle}/open-math-agents.git",)

            fork_fallback_used = [False]
            fork_sync_ok: list[bool | None] = [None]

            def _sync_fork_best_effort(_fb_url: str) -> None:
                if gh_bin and is_valid_github_handle(gh_handle):
                    r_sync = _run(
                        [gh_bin, "repo", "sync", f"{gh_handle}/open-math-agents"],
                        check=False,
                        capture=True,
                        timeout=15,
                    )
                    fork_sync_ok[0] = r_sync.returncode == 0
                    if r_sync.returncode != 0:
                        detail = sanitize_error_for_client((r_sync.stderr or r_sync.stdout or "").strip(), max_len=160)
                        w_msg = (
                            f"[warn] `gh repo sync {gh_handle}/open-math-agents` failed (rc={r_sync.returncode})"
                            f"{f': {detail}' if detail else ''}; fork clone may lag upstream/main."
                        )
                        emit_err(w_msg)
                        warnings.append(w_msg)
                else:
                    fork_sync_ok[0] = False

            def _clone_oma(ev: threading.Event | None = cancel_event) -> None:
                emit(f"[clone] Cloning {OMA_UPSTREAM_URL} (lightweight shallow clone)...")
                _atomic_clone(
                    git_bin,
                    ["--depth", "1", "--filter=blob:none", "--no-checkout", "--single-branch", "--branch", "main", "--no-tags", "--progress", OMA_UPSTREAM_URL],
                    cfg.paths.oma_root,
                    cfg=cfg,
                    env=_get_stage_git_env(),
                    fallback_urls=oma_fallbacks,
                    on_rate_limit_fallback=_sync_fork_best_effort,
                    on_fallback_succeeded=lambda _u: fork_fallback_used.__setitem__(0, True),
                    log_cb=log_cb,
                    cancel_event=ev,
                    proc_hook=proc_hook,
                    heartbeat_cb=lambda el: _repos_hb("oma", el),
                )

            def _clone_fc(ev: threading.Event | None = cancel_event) -> None:
                emit(f"[clone] Cloning {FC_UPSTREAM_URL} (lightweight blobless clone)...")
                _atomic_clone(
                    git_bin,
                    ["--depth", "1", "--filter=blob:none", "--no-checkout", "--single-branch", "--no-tags", "--progress", FC_UPSTREAM_URL],
                    cfg.paths.fc_root,
                    cfg=cfg,
                    env=_get_stage_git_env(),
                    log_cb=log_cb,
                    cancel_event=ev,
                    proc_hook=proc_hook,
                    heartbeat_cb=lambda el: _repos_hb("fc", el),
                )

            if need_oma and need_fc:
                emit("[clone] Downloading problem catalog and formal-conjectures in parallel...")
                _stage("repos", "running", "Downloading problem catalog & Lean benchmark in parallel...")
                child_cancel = threading.Event()
                if cancel_event is not None and cancel_event.is_set():
                    child_cancel.set()
                stop_bridge = threading.Event()
                bridge_th: threading.Thread | None = None
                if cancel_event is not None:
                    def _bridge_cancel() -> None:
                        while not stop_bridge.is_set():
                            if cancel_event.wait(0.1):
                                child_cancel.set()
                                return

                    bridge_th = threading.Thread(target=_bridge_cancel, name="lts-prov-bridge", daemon=True)
                    bridge_th.start()
                first_exc: BaseException | None = None
                try:
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        futs = [pool.submit(_clone_oma, child_cancel), pool.submit(_clone_fc, child_cancel)]
                        for fut in as_completed(futs):
                            try:
                                fut.result()
                            except BaseException as exc:
                                if first_exc is None:
                                    first_exc = exc
                                    child_cancel.set()
                finally:
                    stop_bridge.set()
                    if bridge_th is not None:
                        bridge_th.join(timeout=1.0)
                if first_exc is not None:
                    raise first_exc
                oma_just_cloned = True
            elif need_oma:
                _clone_oma()
                oma_just_cloned = True
            elif need_fc:
                _clone_fc()

            if fork_fallback_used[0] and not fork_sync_ok[0]:
                w_msg = (
                    "[warn] Cloned open-math-agents from your fork after upstream HTTP 429 without a confirmed "
                    "`gh repo sync`; refreshing upstream/main so catalog and pin stay current."
                )
                if w_msg not in warnings:
                    emit_err(w_msg)
                    warnings.append(w_msg)

            sparse_file = cfg.paths.oma_root / ".git" / "info" / "sparse-checkout"
            sparse_already_lean = False
            if not oma_just_cloned and (cfg.paths.oma_root / "tools" / "oma.sh").is_file() and (cfg.paths.oma_root / "data" / "catalog.json").is_file():
                try:
                    if "/data/catalog.json" in sparse_file.read_text(encoding="utf-8", errors="replace"):
                        sparse_already_lean = True
                except OSError:
                    pass
            if not sparse_already_lean:
                _configure_sparse_oma(
                    git_bin,
                    cfg.paths.oma_root,
                    include_content_dirs=False,
                    include_root_content=True,
                    do_checkout=True,
                    cfg=cfg,
                    env=_get_stage_git_env(),
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                    heartbeat_cb=lambda el: (
                        emit(f"[sparse] Still checking out ({int(el)}s elapsed)..."),
                        _stage("repos", "running", f"Downloading repositories ({int(el)}s elapsed)..."),
                    ),
                )

            unsynced_fork = bool(fork_fallback_used[0] and not fork_sync_ok[0])
            _ensure_oma_remotes_and_upstream(
                git_bin,
                cfg.paths.oma_root,
                gh_handle,
                gh_bin,
                cfg=cfg,
                skip_fetch_if_seeded=(oma_just_cloned and not unsynced_fork),
                log_cb=log_cb,
                cancel_event=cancel_event,
                proc_hook=proc_hook,
                warnings=warnings,
            )
            if unsynced_fork:
                up_sha = _git_rev_parse(git_bin, cfg.paths.oma_root, "refs/remotes/upstream/main", boundary_root=cfg.paths.root)
                head_sha = _git_rev_parse(git_bin, cfg.paths.oma_root, "HEAD", boundary_root=cfg.paths.root)
                if up_sha and up_sha != head_sha:
                    rc_ff = _run_maybe_streamed(
                        [git_bin, *_git_win_flags(), "-C", str(cfg.paths.oma_root), "reset", "--hard", up_sha],
                        env=_get_stage_git_env(),
                        check=False,
                        log_cb=log_cb,
                        cancel_event=cancel_event,
                        proc_hook=proc_hook,
                        timeout_sec=120.0,
                        lock_cleanup_repos=(cfg.paths.oma_root,),
                        lock_cleanup_boundary=cfg.paths.root,
                    )
                    if rc_ff == 0:
                        _configure_sparse_oma(
                            git_bin,
                            cfg.paths.oma_root,
                            include_content_dirs=False,
                            include_root_content=True,
                            do_checkout=True,
                            cfg=cfg,
                            env=_get_stage_git_env(),
                            log_cb=log_cb,
                            cancel_event=cancel_event,
                            proc_hook=proc_hook,
                        )

            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Provisioning cancelled.")

            want_fc = _read_pinned_fc_commit(cfg.paths.oma_root)
            if want_fc:
                if not _sync_fc_to_pinned_commit(
                    git_bin,
                    cfg.paths.fc_root,
                    want_fc,
                    cfg=cfg,
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                ):
                    err = f"ERROR: Failed to align formal-conjectures to pinned upstreamCommit {want_fc}."
                    emit_err(err)
                    _stage("repos", "error", "Failed to pin formal-conjectures")
                    return _fail(err)
            elif not _fc_checkout_is_complete(cfg.paths.fc_root):
                rc_fc_co = _run_maybe_streamed(
                    [git_bin, *_git_win_flags(), "-C", str(cfg.paths.fc_root), "checkout", "--force", "HEAD"],
                    env=_plain_git_env(cfg),
                    check=False,
                    log_cb=log_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                    stall_timeout_sec=120.0,
                    timeout_sec=300.0,
                )
                if rc_fc_co != 0 or not _fc_checkout_is_complete(cfg.paths.fc_root):
                    err = "ERROR: Failed to check out formal-conjectures HEAD."
                    emit_err(err)
                    _stage("repos", "error", "Failed to check out formal-conjectures")
                    return _fail(err)

            _stage("repos", "done", "Repositories ready", time.monotonic() - t_repos)

            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Provisioning cancelled.")

            # Stage 3: parallel shallow Lean package prefetch (replaces lake's serial 573 MB full clone!)
            if skip_cache:
                _stage("deps", "skipped", "Skipped (remote proof checking or cache skipped)")
            else:
                t_deps = time.monotonic()
                _stage("deps", "running", "Prefetching pinned Lean packages...")
                deps_res = _prefetch_lake_manifest_packages(
                    cfg,
                    cfg.paths.fc_root,
                    git_bin,
                    env=_get_stage_git_env(),
                    max_workers=4,
                    log_cb=log_cb,
                    stage_cb=stage_cb,
                    cancel_event=cancel_event,
                    proc_hook=proc_hook,
                )
                deps_detail = f"{deps_res['ready']}/{deps_res['total']} packages ready"
                if deps_res["failed"]:
                    deps_detail += f" ({len(deps_res['failed'])} falling back to lake)"
                _stage("deps", "done", deps_detail, time.monotonic() - t_deps)

            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Provisioning cancelled.")

            # Stage 4: Mathlib proof cache (manifest+toolchain stamp fast-skip, bounded retries + stall timeout)
            elan_env = cfg.resolve_elan_env()
            lake_bin = cfg.resolve_lake(elan_env)
            cache_stamp_path = cfg.paths.fc_root / ".lake" / _CACHE_STAMP_FILE
            want_cache_rev = _compute_fc_cache_key(cfg.paths.fc_root, want_fc or _git_rev_parse(git_bin, cfg.paths.fc_root, "HEAD", boundary_root=cfg.paths.root))
            if skip_cache:
                _stage("cache", "skipped", "Skipped")
            elif _mathlib_cache_is_warm(cfg.paths.fc_root, want_cache_rev):
                emit("[cache] Mathlib proof cache already warm — skipping download.")
                _stage("cache", "skipped", "Already cached", 0.0)
            elif lake_bin:
                t_cache = time.monotonic()
                _stage("cache", "running", "Downloading prebuilt Mathlib cache...")
                emit("[cache] Downloading prebuilt Mathlib cache via lake exe cache get (one-time, may take a few minutes)...")
                lake_env = _plain_git_env(cfg, base_env=elan_env)
                last_cache_label = ["Downloading prebuilt Mathlib cache"]
                re_cache_attempt = re.compile(r"Attempting to download\s+(\d+)", re.I)
                re_cache_dl = re.compile(r"Downloaded:\s*(\d+)\s*file.*?\[(\d+)%\]", re.I)
                re_cache_unpack_pct = re.compile(r"Unpack(?:ing|ed).*?(\d+)%", re.I)

                cache_lines: list[str] = []

                def _cache_log_cb(line: str) -> None:
                    cache_lines.append(line)
                    if len(cache_lines) > 60:
                        cache_lines.pop(0)
                    if log_cb is not None:
                        log_cb(line)
                    elif sys.stdout is not None:
                        try:
                            sys.stdout.write(line + "\n")
                            sys.stdout.flush()
                        except OSError:
                            pass
                    m_att = re_cache_attempt.search(line)
                    if m_att:
                        last_cache_label[0] = f"Downloading {m_att.group(1)} Mathlib cache files"
                        _stage("cache", "running", last_cache_label[0])
                        return
                    m_dl = re_cache_dl.search(line)
                    if m_dl:
                        last_cache_label[0] = f"Downloaded {m_dl.group(1)} file(s) ({m_dl.group(2)}%)"
                        _stage("cache", "running", last_cache_label[0])
                        return
                    if re.search(r"\bDecompressing\b", line, re.I):
                        last_cache_label[0] = "Decompressing Mathlib cache"
                        _stage("cache", "running", last_cache_label[0])
                        return
                    m_unp = re_cache_unpack_pct.search(line)
                    if m_unp:
                        last_cache_label[0] = f"Unpacking Mathlib cache ({m_unp.group(1)}%)"
                        _stage("cache", "running", last_cache_label[0])
                        return
                    if re.search(r"\bUnpack(?:ing|ed)\b", line, re.I):
                        last_cache_label[0] = "Unpacking Mathlib cache"
                        _stage("cache", "running", last_cache_label[0])

                def _cache_hb(el: float) -> None:
                    emit(f"[cache] Still downloading Mathlib cache ({int(el)}s elapsed)...")
                    _stage("cache", "running", f"{last_cache_label[0]} ({int(el)}s elapsed)")

                _perm_cache_re = re.compile(
                    r"(?i)(no space left on device|disk full|not enough space|invalid lakefile|unknown package|"
                    r"could not parse|toolchain.*not found|error:\s*failed to parse|404\s+not found|http\s*404)"
                )
                cache_backoffs = (5.0, 15.0)
                rc_cache = 1
                cache_ready = False
                for cache_attempt in range(1, 4):
                    cache_lines.clear()
                    try:
                        rc_cache = _run_maybe_streamed(
                            [lake_bin, "exe", "cache", "get"],
                            cwd=cfg.paths.fc_root,
                            env=lake_env,
                            check=False,
                            log_cb=_cache_log_cb,
                            cancel_event=cancel_event,
                            proc_hook=proc_hook,
                            heartbeat_cb=_cache_hb,
                            stall_timeout_sec=180.0,
                            timeout_sec=1800.0,
                        )
                    except subprocess.TimeoutExpired:
                        rc_cache = 124
                    if (
                        rc_cache == 0
                        and _mathlib_has_nonempty_olean(cfg.paths.fc_root)
                        and _manifest_sibling_packages_ok(cfg.paths.fc_root)
                    ):
                        cache_ready = True
                        break
                    joined_cache = "\n".join(cache_lines)
                    is_perm_err = bool(_perm_cache_re.search(joined_cache))
                    is_trans_err = (
                        rc_cache == 124
                        or bool(_GIT_RATE_LIMIT_RE.search(joined_cache))
                        or bool(_TRANSIENT_GIT_CLONE_RE.search(joined_cache))
                        or bool(re.search(r"(?i)\b(?:502|503|504|429|timed out|reset by peer|unexpected eof)\b", joined_cache))
                    )
                    if is_perm_err or (rc_cache == 0 and cache_attempt >= 2) or (not is_trans_err and rc_cache != 0):
                        emit_err(f"[cache] Non-retryable Mathlib cache failure (rc={rc_cache}); stopping retries.")
                        break
                    if cache_attempt < 3:
                        wait_s = cache_backoffs[cache_attempt - 1]
                        emit(
                            f"[cache] `lake exe cache get` failed (rc={rc_cache}); "
                            f"retrying in {int(wait_s)}s (attempt {cache_attempt}/3)..."
                        )
                        if cancel_event is not None:
                            if cancel_event.wait(timeout=wait_s):
                                raise RuntimeError("Provisioning cancelled.")
                        else:
                            time.sleep(wait_s)
                if cache_ready:
                    if want_cache_rev:
                        try:
                            cache_stamp_path.parent.mkdir(parents=True, exist_ok=True)
                            atomic_write_text(cache_stamp_path, want_cache_rev + "\n")
                        except OSError:
                            pass
                    _stage("cache", "done", "Mathlib cache ready", time.monotonic() - t_cache)
                else:
                    _invalidate_mathlib_cache_stamp(cfg.paths.fc_root)
                    err_msg = (
                        f"`lake exe cache get` exited {rc_cache} (or Mathlib.olean / sibling Lean packages are missing). "
                        "Verify elan/Lean setup and network access, then re-run `lts-fleet init` before starting workers."
                    )
                    emit_err(f"ERROR: {err_msg}")
                    _stage("cache", "error", f"Failed (rc={rc_cache})", time.monotonic() - t_cache)
                    invalidate_readiness_cache(cfg.paths.root)
                    return {
                        "ok": False,
                        "returncode": rc_cache if rc_cache != 0 else 1,
                        "error": err_msg,
                        "warnings": warnings,
                        "config_path": str(cfg.config_path),
                        "prompts": prompts_res,
                        "mcp_registered_harnesses": mcp_registered_harnesses,
                        "stages": _stages_list(),
                    }
            else:
                w_msg = (
                    "[warn] `lake` not found — Mathlib cache was not warmed yet. "
                    "Install Lean 4 via elan and re-run `lts-fleet init`."
                )
                emit_err(w_msg)
                warnings.append(w_msg)
                _stage("cache", "skipped", "Lean 4 not installed locally")

            # Stage 5: isolated worker & submitter checkouts (repair detached staging metadata, single prune, bounded pool)
            t_workers = time.monotonic()
            all_wt_specs: list[tuple[str, bool]] = [
                *((worker_dir_name(w), False) for w in cfg.worker_names),
                *((sub_name, True) for sub_name in cfg.submitter_names),
            ]
            total_wt = len(all_wt_specs)
            _stage("workers", "running", f"0/{total_wt} workspaces ready")
            if cfg.paths.workers_dir.is_dir() and not is_link_or_junction(cfg.paths.workers_dir):
                try:
                    existing_w_dirs = [p for p in cfg.paths.workers_dir.iterdir() if p.is_dir() and not is_link_or_junction(p)]
                    _repair_detached_staging_worktrees(cfg, git_bin, existing_w_dirs, dry_run=False)
                except OSError:
                    pass
            if not stage2_pruned:
                for root_repo in (cfg.paths.oma_root, cfg.paths.fc_root):
                    if (root_repo / ".git").exists():
                        _run([git_bin, *_git_win_flags(), "-C", str(root_repo), "worktree", "prune"], check=False, capture=True, timeout=30)

            fc_pkgs = cfg.paths.fc_root / ".lake" / "packages"
            fc_pkgs_arg = fc_pkgs if (fc_pkgs / "mathlib").is_dir() else None
            root_locks = {"oma": threading.Lock(), "fc": threading.Lock()}
            wt_done = [0]
            wt_lock = threading.Lock()
            wt_pool_size = max(1, min(4, total_wt))
            wt_cancel = threading.Event()
            if cancel_event is not None and cancel_event.is_set():
                wt_cancel.set()
            wt_stop_bridge = threading.Event()
            wt_bridge: threading.Thread | None = None
            if cancel_event is not None:
                def _wt_bridge_fn() -> None:
                    while not wt_stop_bridge.is_set():
                        if cancel_event.wait(0.1):
                            wt_cancel.set()
                            return

                wt_bridge = threading.Thread(target=_wt_bridge_fn, name="lts-wt-bridge", daemon=True)
                wt_bridge.start()

            def _run_wt(spec: tuple[str, bool]) -> str:
                wt_name, is_sub = spec
                _provision_worktree(
                    cfg,
                    wt_name,
                    git_bin,
                    fc_pkgs_arg,
                    is_submitter=is_sub,
                    want_fc_commit=want_fc,
                    skip_prune=True,
                    root_locks=root_locks,
                    log_cb=log_cb,
                    cancel_event=wt_cancel,
                    proc_hook=proc_hook,
                    warnings=warnings,
                )
                return wt_name

            wt_exc: BaseException | None = None
            try:
                if wt_pool_size <= 1:
                    for wt_spec in all_wt_specs:
                        wt_name = _run_wt(wt_spec)
                        wt_done[0] += 1
                        emit(f"[workers] Ready {wt_name} ({wt_done[0]}/{total_wt})")
                        _stage("workers", "running", f"{wt_done[0]}/{total_wt} workspaces ready")
                else:
                    with ThreadPoolExecutor(max_workers=wt_pool_size) as pool:
                        futs = [pool.submit(_run_wt, sp) for sp in all_wt_specs]
                        for fut in as_completed(futs):
                            try:
                                wt_name = fut.result()
                            except BaseException as exc:
                                if wt_exc is None:
                                    wt_exc = exc
                                    wt_cancel.set()
                                continue
                            with wt_lock:
                                wt_done[0] += 1
                                cur = wt_done[0]
                            emit(f"[workers] Ready {wt_name} ({cur}/{total_wt})")
                            _stage("workers", "running", f"{cur}/{total_wt} workspaces ready")
            finally:
                wt_stop_bridge.set()
                if wt_bridge is not None:
                    wt_bridge.join(timeout=1.0)
            if wt_exc is not None:
                raise wt_exc
            _stage("workers", "done", f"{total_wt}/{total_wt} workspaces ready", time.monotonic() - t_workers)
            invalidate_readiness_cache(cfg.paths.root)

            emit("[ok] Workspace provisioning complete.")
            return {
                "ok": True,
                "returncode": 0,
                "error": "",
                "warnings": warnings,
                "config_path": str(cfg.config_path),
                "prompts": prompts_res,
                "mcp_registered_harnesses": mcp_registered_harnesses,
                "stages": _stages_list(),
            }
    except _ManualReviewError as exc:
        err_msg = str(exc)
        if active_stage[0]:
            _stage(active_stage[0], "error", sanitize_error_for_client(err_msg, max_len=140))
        emit_err(f"[manual_review] {err_msg}")
        emit_err(f"ERROR: {err_msg}")
        return _fail(err_msg, manual_review=[err_msg])
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, OSError) as exc:
        if isinstance(exc, subprocess.TimeoutExpired):
            err_msg = f"Command timed out after {int(exc.timeout or 0)}s: {sanitize_error_for_client(exc.cmd, max_len=180)}"
        elif isinstance(exc, subprocess.CalledProcessError):
            detail = (exc.output or exc.stderr or "").strip()
            err_msg = f"Command failed (rc={exc.returncode}): {detail[:300]}" if detail else str(exc)
        else:
            err_msg = str(exc)
        if active_stage[0]:
            is_cancel = "cancelled" in err_msg.lower() or (cancel_event is not None and cancel_event.is_set())
            _stage(
                active_stage[0],
                "cancelled" if is_cancel else "error",
                sanitize_error_for_client(err_msg, max_len=140),
            )
        emit_err(f"ERROR: {err_msg}")
        return _fail(err_msg)


def sync_missing_worktrees(cfg: FleetConfig, *, include_workers: bool = True) -> dict[str, Any]:
    """Create missing or bwrap-incompatible worker/submitter worktrees when base repos already exist."""
    warnings: list[str] = []
    created_workers: list[str] = []
    created_submitters: list[str] = []
    try:
        with _workspace_provision_lock(cfg, timeout_sec=0.2):
            readiness = inspect_workspace_readiness(cfg)
            if not readiness["oma_present"] or not (cfg.paths.fc_root / ".git").exists():
                return {
                    "ok": False,
                    "needs_full_provision": True,
                    "created_workers": [],
                    "created_submitters": [],
                    "warnings": [],
                    "error": "Base repositories are not cloned yet — complete Setup Step 4 first.",
                }

            is_local_be = bool(readiness.get("is_local_backend", backend_uses_local_compute(cfg)))
            missing_workers = list(readiness["missing_workers"]) if include_workers else []
            missing_submitters = list(
                dict.fromkeys([*readiness["missing_submitters"], *readiness["bwrap_incompatible_submitters"]])
            )
            needs_mathlib = is_local_be and not readiness["mathlib_present"]
            if not needs_mathlib and not missing_workers and not missing_submitters:
                return {
                    "ok": True,
                    "needs_full_provision": False,
                    "created_workers": [],
                    "created_submitters": [],
                    "warnings": [],
                    "error": "",
                }

            git_bin = cfg.tool_bin("git_bin", ("git",))
            if not git_bin:
                return {
                    "ok": False,
                    "needs_full_provision": False,
                    "created_workers": [],
                    "created_submitters": [],
                    "warnings": [],
                    "error": "git is required to provision worktrees.",
                }

            if needs_mathlib:
                return {
                    "ok": False,
                    "needs_full_provision": True,
                    "created_workers": [],
                    "created_submitters": [],
                    "warnings": [],
                    "error": "Mathlib proof cache is missing or incomplete for local compilation — complete Setup Step 4 to warm it.",
                }
            want_fc = _read_pinned_fc_commit(cfg.paths.oma_root)
            fc_pkgs = cfg.paths.fc_root / ".lake" / "packages"
            fc_pkgs_arg = fc_pkgs if (fc_pkgs / "mathlib").is_dir() else None

            if cfg.paths.workers_dir.is_dir() and not is_link_or_junction(cfg.paths.workers_dir):
                try:
                    existing_w_dirs = [p for p in cfg.paths.workers_dir.iterdir() if p.is_dir() and not is_link_or_junction(p)]
                    _repair_detached_staging_worktrees(cfg, git_bin, existing_w_dirs, dry_run=False)
                except OSError:
                    pass
            for root_repo in (cfg.paths.oma_root, cfg.paths.fc_root):
                if (root_repo / ".git").exists():
                    _run(
                        [git_bin, *_git_win_flags(), "-C", str(root_repo), "worktree", "prune"],
                        check=False,
                        capture=True,
                        timeout=30,
                    )

            root_locks = {"oma": threading.Lock(), "fc": threading.Lock()}
            specs: list[tuple[str, str, bool]] = [
                *((w, worker_dir_name(w), False) for w in missing_workers),
                *((s, s, True) for s in missing_submitters),
            ]
            pool_size = max(1, min(4, len(specs)))

            def _sync_one(sp: tuple[str, str, bool]) -> tuple[str, bool]:
                orig_name, dir_name, is_sub = sp
                _provision_worktree(
                    cfg,
                    dir_name,
                    git_bin,
                    fc_pkgs_arg,
                    is_submitter=is_sub,
                    want_fc_commit=want_fc,
                    skip_prune=True,
                    root_locks=root_locks,
                    warnings=warnings,
                )
                return orig_name, is_sub

            if pool_size <= 1:
                for sp in specs:
                    orig_name, is_sub = _sync_one(sp)
                    (created_submitters if is_sub else created_workers).append(orig_name)
            else:
                with ThreadPoolExecutor(max_workers=pool_size) as pool:
                    futs = [pool.submit(_sync_one, sp) for sp in specs]
                    for fut in as_completed(futs):
                        orig_name, is_sub = fut.result()
                        (created_submitters if is_sub else created_workers).append(orig_name)

            invalidate_readiness_cache(cfg.paths.root)
            return {
                "ok": True,
                "needs_full_provision": False,
                "created_workers": created_workers,
                "created_submitters": created_submitters,
                "warnings": warnings,
                "error": "",
            }
    except _ManualReviewError as exc:
        err_msg = str(exc)
        return {
            "ok": False,
            "needs_full_provision": False,
            "created_workers": created_workers,
            "created_submitters": created_submitters,
            "warnings": warnings,
            "manual_review": [err_msg],
            "error": err_msg,
        }
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, OSError) as exc:
        if isinstance(exc, subprocess.TimeoutExpired):
            err_msg = f"Command timed out after {int(exc.timeout or 0)}s: {sanitize_error_for_client(exc.cmd, max_len=180)}"
        elif isinstance(exc, subprocess.CalledProcessError):
            detail = (exc.output or exc.stderr or "").strip()
            err_msg = f"Command failed (rc={exc.returncode}): {detail[:300]}" if detail else str(exc)
        else:
            err_msg = str(exc)
        out: dict[str, Any] = {
            "ok": False,
            "needs_full_provision": False,
            "created_workers": created_workers,
            "created_submitters": created_submitters,
            "warnings": warnings,
            "error": err_msg,
        }
        if isinstance(exc, RuntimeError) and "already in progress" in err_msg:
            out["skipped"] = True
            out["reason"] = "provision_in_progress"
        return out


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
    model: str = "",
    tier: str = "",
    mode: str = "",
    reset_pools: bool = False,
    non_interactive: bool = False,
    skip_clone: bool = False,
    skip_cache: bool = False,
    generate_ssh_key: bool = False,
    replace_corrupt_config: bool = False,
) -> int:
    """Initialize a complete single-system LeftToSolve multi-agent workspace idempotently."""
    # Reject explicitly passed invalid --handle immediately rather than falling back to saved config
    raw_handle_arg = (handle or "").strip()
    if raw_handle_arg and not is_valid_github_handle(raw_handle_arg):
        print(f"ERROR: Invalid GitHub handle '{raw_handle_arg}'.", file=sys.stderr)
        return 2

    # Detect and deterministically migrate an existing v1 fleet.config.json before gathering defaults
    v1_raw_bytes: bytes | None = None
    v1_info = _load_raw_v1_config_if_present(cfg.config_path)
    if v1_info is not None:
        v1_raw_bytes, v1_obj = v1_info
        try:
            migrated = migrate_v1_config_dict(v1_obj)
        except (ValueError, TypeError, OverflowError) as exc:
            print(f"ERROR: Could not migrate v1 {cfg.config_path.name}: {exc}", file=sys.stderr)
            return 2
        cfg.data = migrated
        cfg.load_error = ""
        cfg.paths = FleetPaths(cfg._resolve_workspace_path(cfg.data))
        print(
            f"[info] Detected legacy v1 {cfg.config_path.name}; migrating to schema_version "
            f"{CONFIG_SCHEMA_VERSION} (raw backup: {cfg.config_path.name}.v1.bak)."
        )

    # Protect a corrupt fleet.config.json before applying defaults or saving: attempt backup restore first.
    replaced_corrupt_cfg = False
    corrupt_reason = (cfg.load_error or "").strip()
    if (
        not corrupt_reason
        and v1_raw_bytes is None
        and os.path.lexists(str(cfg.config_path))
        and not is_link_or_junction(cfg.config_path)
        and cfg.config_path.is_file()
    ):
        try:
            raw_chk = cfg.config_path.read_text(encoding="utf-8-sig")
            parsed_chk = json.loads(raw_chk, parse_constant=_config_mod._reject_json_constant)
            if not isinstance(parsed_chk, dict):
                raise ValueError("fleet.config.json root must be a JSON object")
            FleetConfig._normalize_data(parsed_chk)
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            corrupt_reason = f"Corrupt {cfg.config_path.name}: {exc}"
        except OSError as exc:
            print(f"ERROR: Could not read {cfg.config_path}: {exc}", file=sys.stderr)
            return 1

    if corrupt_reason:
        if is_link_or_junction(cfg.config_path):
            print(f"ERROR: Refusing to initialize symlink/junction config file: {cfg.config_path}", file=sys.stderr)
            return 1
        rec_cfg = recover_interrupted_workspace(
            cfg,
            dry_run=False,
            repair_corrupt_config=True,
        )
        if rec_cfg.get("skipped"):
            print(
                f"ERROR: Cannot recover corrupt {cfg.config_path.name} "
                f"(recovery skipped: {rec_cfg.get('reason') or 'busy'}).",
                file=sys.stderr,
            )
            return 1
        if rec_cfg.get("errors"):
            for r_err in rec_cfg.get("errors") or []:
                print(f"ERROR: {r_err}", file=sys.stderr)
            return 1
        try:
            reloaded_cfg = FleetConfig.load(explicit_path=cfg.config_path, allow_corrupt=True)
        except ValueError as exc:
            print(f"ERROR: Could not reload {cfg.config_path}: {exc}", file=sys.stderr)
            return 1
        if not reloaded_cfg.load_error:
            cfg.data = reloaded_cfg.data
            cfg.config_warnings = reloaded_cfg.config_warnings
            cfg._loaded_data_snapshot = reloaded_cfg._loaded_data_snapshot
            cfg.load_error = ""
            cfg.paths = reloaded_cfg.paths
            cfg._stat_key = reloaded_cfg._stat_key
            for f_msg in rec_cfg.get("fixed") or []:
                print(f"[info] {f_msg}")
        else:
            allow_replace = bool(replace_corrupt_config)
            if not allow_replace:
                if non_interactive:
                    print(
                        f"ERROR: {cfg.config_path} is corrupt ({reloaded_cfg.load_error}) and no valid "
                        f"{cfg.config_path.name}.bak backup could be restored. Refusing to silently overwrite it. "
                        "Repair the JSON manually, restore a backup, or re-run interactively to confirm replacement.",
                        file=sys.stderr,
                    )
                    return 1
                print(
                    f"[warn] {cfg.config_path} is corrupt ({reloaded_cfg.load_error}) and no valid "
                    f"{cfg.config_path.name}.bak backup was found.",
                    file=sys.stderr,
                )
                try:
                    confirm = input(
                        f"Preserve a copy at {cfg.config_path.name}.corrupt.<ts> and replace it with a fresh config? [y/N]: "
                    ).strip().lower()
                except EOFError:
                    confirm = ""
                if confirm not in ("y", "yes"):
                    print(
                        f"ERROR: Aborted to preserve corrupt {cfg.config_path}. "
                        "Repair the JSON manually or re-run and confirm replacement.",
                        file=sys.stderr,
                    )
                    return 1
                allow_replace = True
            if allow_replace and os.path.lexists(str(cfg.config_path)) and cfg.config_path.is_file():
                cfg_lock_path = cfg.config_path.with_name(cfg.config_path.name + ".lock")
                with file_lock(cfg_lock_path, timeout_sec=5.0, poll_sec=0.02) as have_cfg_lock:
                    if not have_cfg_lock:
                        print(
                            f"ERROR: Timed out acquiring {cfg_lock_path.name} before preserving corrupt config.",
                            file=sys.stderr,
                        )
                        return 1
                    try:
                        corrupt_copy = _preserve_corrupt_config_copy(cfg.config_path)
                        print(f"[info] Preserved corrupt config copy at {corrupt_copy.name}")
                    except (OSError, ValueError) as exc:
                        print(f"ERROR: Could not preserve corrupt {cfg.config_path.name}: {exc}", file=sys.stderr)
                        return 1
            cfg.load_error = ""
            replaced_corrupt_cfg = True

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
    has_existing_cfg = (cfg.config_path.is_file() and not replaced_corrupt_cfg) or v1_raw_bytes is not None
    saved_w = cfg.worker_count if has_existing_cfg else 0
    saved_s = cfg.submitter_count if has_existing_cfg else 0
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
        s_count = max(1, min(MAX_SUBMITTERS, int(ask(f"Number of background submitters (1-{MAX_SUBMITTERS})", str(default_s)))))
    except ValueError as exc:
        print(f"ERROR: Worker and submitter counts must be integers ({exc}).", file=sys.stderr)
        return 2

    clean_harness = harness.strip().lower()
    clean_model = model.strip()
    clean_tier = tier.strip().lower()
    clean_mode = mode.strip().lower()
    existing_multi_pool = (pools is None) and (not reset_pools) and (len(cfg.pools) > 1)

    if existing_multi_pool and (worker_names is not None or w_count != cfg.worker_count):
        print(
            f"ERROR: Existing config has {len(cfg.pools)} worker pools ({cfg.worker_count} total workers); "
            "refusing to collapse secondary pools. Edit `pools` in fleet.config.json, pass explicit `pools`, "
            "or pass `reset_pools=True` to replace them with a single pool.",
            file=sys.stderr,
        )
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

    # Validate pool update payload before mutating config or generating SSH keys
    target_pools: list[dict[str, Any]]
    if pools is not None:
        try:
            target_pools = normalize_pools(pools)
        except (ValueError, TypeError) as exc:
            print(f"ERROR: Invalid pools configuration: {exc}", file=sys.stderr)
            return 2
    elif existing_multi_pool:
        try:
            updated_pools = [dict(p) for p in cfg.pools]
            pool0 = dict(updated_pools[0])
            targeted: list[str] = []
            if clean_harness:
                pool0["harness"] = clean_harness
                targeted.append("harness")
            if clean_model:
                pool0["model"] = clean_model
                targeted.append("model")
            if clean_tier:
                pool0["tier"] = clean_tier
                targeted.append("tier")
            updated_pools[0] = pool0
            if targeted:
                print(
                    f"[info] Updated {', '.join(targeted)} on pools[0] ({pool0.get('name', 'default')}); "
                    f"preserved {len(updated_pools) - 1} secondary pool(s)."
                )
            target_pools = normalize_pools(updated_pools)
        except (ValueError, TypeError) as exc:
            print(f"ERROR: Invalid worker pool settings: {exc}", file=sys.stderr)
            return 2
    else:
        try:
            base_pool = dict(cfg.pools[0]) if cfg.pools else {}
            base_pool["workers"] = w_count
            base_pool["worker_names"] = list(chosen_names)
            if clean_harness:
                base_pool["harness"] = clean_harness
            if clean_model:
                base_pool["model"] = clean_model
            if clean_tier:
                base_pool["tier"] = clean_tier
            target_pools = normalize_pools([base_pool])
        except (ValueError, TypeError) as exc:
            print(f"ERROR: Invalid worker pool settings: {exc}", file=sys.stderr)
            return 2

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

    sub_cfg = dict(_sub_cfg(cfg))
    eff_mode = clean_mode or str(sub_cfg.get("mode") or "site").strip().lower()
    ssh_key_path = str(sub_cfg.get("ssh_key_path") or "").strip()
    pub_key_reminder = ""
    if generate_ssh_key or eff_mode == "site":
        raw_target_key: Path | None = None
        ssh_unsafe_msg = ""
        if ssh_key_path:
            safe_ok, safe_err = is_safe_ssh_key_path(ssh_key_path)
            if not safe_ok:
                ssh_unsafe_msg = safe_err
            else:
                exp_p = Path(os.path.expandvars(ssh_key_path)).expanduser()
                cand_p = exp_p if exp_p.is_absolute() else (cfg.paths.root / exp_p)
                safe_ok2, safe_err2 = is_safe_ssh_key_path(cand_p)
                if not safe_ok2:
                    ssh_unsafe_msg = safe_err2
                else:
                    raw_target_key = cand_p
        else:
            raw_target_key = Path.home() / ".ssh" / "oma_lefttosolve_ed25519"

        if ssh_unsafe_msg:
            print(f"[warn] Refusing unsafe SSH key path: {ssh_unsafe_msg}", file=sys.stderr)
        elif raw_target_key is not None:
            key_present_nonempty = False
            key_is_empty = False
            if not is_link_or_junction(raw_target_key) and raw_target_key.is_file():
                try:
                    if raw_target_key.stat().st_size > 0:
                        key_present_nonempty = True
                    else:
                        key_is_empty = True
                except OSError:
                    key_is_empty = True
            if key_is_empty:
                print(
                    f"[warn] Existing SSH key at {raw_target_key} is empty (0 bytes) or unreadable; "
                    "delete it and regenerate before submitting in site mode.",
                    file=sys.stderr,
                )
            elif key_present_nonempty and not ssh_key_path:
                key_res = ensure_ssh_key(cfg, gh_handle, raw_target_key, create=False)
                if key_res["ok"]:
                    ssh_key_path = key_res["path"]
                else:
                    print(f"[warn] {key_res['error']}", file=sys.stderr)
            elif not key_present_nonempty:
                want_key = generate_ssh_key or (
                    not non_interactive
                    and ask(
                        f"Generate/use SSH key for fast OMA_SUBMIT=site at {raw_target_key}? (y/n)",
                        "y",
                    )
                    .lower()
                    .startswith("y")
                )
                if want_key:
                    key_res = ensure_ssh_key(cfg, gh_handle, raw_target_key, create=True)
                    if key_res["ok"]:
                        ssh_key_path = key_res["path"]
                        pub_key_reminder = key_res["public_key"]
                    else:
                        print(f"[warn] {key_res['error']}", file=sys.stderr)

    # 2. Run read-only toolchain preflight outside provision lock, then apply new CLI flags and provision
    try:
        doc_rep = collect_doctor_report(
            cfg,
            host=snap,
            auto_heal=False,
            allow_network=False,
            toolchain_only=True,
        )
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
    except Exception as exc:
        print(f"[warn] Host toolchain preflight failed: {exc}", file=sys.stderr)

    try:
        with _workspace_provision_lock(cfg):
            cfg.data["schema_version"] = CONFIG_SCHEMA_VERSION
            for legacy_key in ("worker_count", "worker_names", "submitter_count"):
                cfg.data.pop(legacy_key, None)
            cfg.data["github_handle"] = gh_handle
            cfg.data["aggressiveness"] = agg
            cfg.data["pools"] = target_pools
            sub_cfg["submitters"] = s_count
            sub_cfg["ssh_key_path"] = ssh_key_path
            if clean_mode:
                sub_cfg["mode"] = clean_mode
            cfg.data["submission"] = sub_cfg

            if v1_raw_bytes is not None:
                try:
                    _backup_raw_v1_config(cfg.config_path, v1_raw_bytes)
                except (OSError, ValueError) as exc:
                    print(
                        f"ERROR: Could not write raw v1 backup before saving {cfg.config_path.name}: {exc}",
                        file=sys.stderr,
                    )
                    return 1

            prov = provision_workspace(cfg, skip_clone=skip_clone, skip_cache=skip_cache, _lock_held=True)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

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
