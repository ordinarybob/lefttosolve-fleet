"""Tmpfs scratch slot allocator with safe fallback and orphan cleanup for Armada node agents.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import shutil
import stat
import sys
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .armada.contracts import sanitize_node_id, utc_now_iso
from .config import is_link_or_junction, is_unc_or_network_path

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

_LOG = logging.getLogger(__name__)
_GIB: float = float(1024 ** 3)
_SLOT_NAME_PREFIX = "slot-"
_SLOT_LOCK_FILE = ".lts_slot.lock"
_SLOT_OWNER_FILE = ".lts_slot.owner.json"


def _acquire_slot_lock(lock_path: Path) -> int | None:
    """Open and acquire a non-blocking exclusive OS advisory lock for a slot directory."""
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(lock_path), flags, 0o600)
    except OSError:
        return None
    try:
        if sys.platform == "win32":
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None


def _release_slot_lock(fd: int | None) -> None:
    if fd is None:
        return
    try:
        if sys.platform == "win32":
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
        else:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _slot_sibling_lock_path(node_dir: Path, slot_name: str) -> Path:
    return node_dir / f".{slot_name}.lock"


def _is_slot_locked_by_live_owner(slot_dir: Path, node_dir: Path) -> bool:
    """Return True if another live process currently holds the slot's OS lock."""
    sib_lock = _slot_sibling_lock_path(node_dir, slot_dir.name)
    if not is_link_or_junction(sib_lock) and sib_lock.is_file():
        fd = _acquire_slot_lock(sib_lock)
        if fd is None:
            return True
        _release_slot_lock(fd)
        return False
    lock_path = slot_dir / _SLOT_LOCK_FILE
    if not is_link_or_junction(lock_path) and lock_path.is_file():
        fd = _acquire_slot_lock(lock_path)
        if fd is None:
            return True
        _release_slot_lock(fd)
        return False
    return False


def _write_slot_owner_marker(slot_dir: Path, node_id: str) -> None:
    owner_path = slot_dir / _SLOT_OWNER_FILE
    if is_link_or_junction(owner_path):
        return
    payload = {
        "pid": os.getpid(),
        "node_id": node_id,
        "created_at": utc_now_iso(),
    }
    raw = (json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(owner_path), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
    except OSError:
        pass


def _validate_node_dir_posix(node_dir: Path) -> None:
    if os.name != "posix":
        return
    st = os.lstat(node_dir)
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(f"Node scratch path is not a directory: {node_dir}")
    getuid = getattr(os, "getuid", None)
    if callable(getuid) and st.st_uid != getuid():
        raise OSError(f"Node scratch directory {node_dir} is not owned by current uid")
    if st.st_mode & 0o022:
        raise OSError(
            f"Node scratch directory {node_dir} has insecure writable mode ({oct(stat.S_IMODE(st.st_mode))})"
        )


def _normalize_key(path: Path) -> str:
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        resolved = path
    return os.path.normcase(os.path.abspath(str(resolved)))


def _remove_dir_no_follow(target: Path, parent: Path) -> bool:
    """Safely remove directory `target` strictly contained inside `parent` without following links."""
    if is_unc_or_network_path(target) or is_link_or_junction(target):
        return False
    try:
        st = target.lstat()
    except FileNotFoundError:
        return False
    except OSError as exc:
        _LOG.warning("Failed to lstat scratch slot %s: %s", target, exc)
        return False
    if not stat.S_ISDIR(st.st_mode):
        return False
    try:
        resolved_parent = parent.resolve()
        resolved_target = target.resolve()
    except (OSError, RuntimeError) as exc:
        _LOG.warning("Failed to resolve scratch slot %s: %s", target, exc)
        return False
    if resolved_target == resolved_parent or resolved_target.parent != resolved_parent:
        return False

    def _retry_writable_unlink(name: str | Path, *, dir_fd: int | None = None) -> bool:
        try:
            if dir_fd is not None:
                os.unlink(name, dir_fd=dir_fd)
            else:
                os.unlink(name)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            try:
                if dir_fd is not None:
                    st_e = os.lstat(name, dir_fd=dir_fd)
                    if not stat.S_ISLNK(st_e.st_mode):
                        os.chmod(name, stat.S_IMODE(st_e.st_mode) | stat.S_IWUSR | stat.S_IRUSR, dir_fd=dir_fd)
                    os.unlink(name, dir_fd=dir_fd)
                else:
                    st_e = os.lstat(name)
                    if not stat.S_ISLNK(st_e.st_mode):
                        os.chmod(name, stat.S_IMODE(st_e.st_mode) | stat.S_IWUSR | stat.S_IRUSR)
                    os.unlink(name)
                return True
            except FileNotFoundError:
                return True
            except OSError as exc2:
                _LOG.warning("Failed to unlink scratch entry %s under %s: %s", name, resolved_target, exc2)
                return False

    def _retry_writable_rmdir(name: str | Path, *, dir_fd: int | None = None) -> bool:
        try:
            if dir_fd is not None:
                os.rmdir(name, dir_fd=dir_fd)
            else:
                os.rmdir(name)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            try:
                if dir_fd is not None:
                    st_e = os.lstat(name, dir_fd=dir_fd)
                    if not stat.S_ISLNK(st_e.st_mode):
                        os.chmod(name, stat.S_IMODE(st_e.st_mode) | stat.S_IRWXU, dir_fd=dir_fd)
                    os.rmdir(name, dir_fd=dir_fd)
                else:
                    st_e = os.lstat(name)
                    if not stat.S_ISLNK(st_e.st_mode):
                        os.chmod(name, stat.S_IMODE(st_e.st_mode) | stat.S_IRWXU)
                    os.rmdir(name)
                return True
            except FileNotFoundError:
                return True
            except OSError as exc2:
                _LOG.warning("Failed to rmdir scratch entry %s under %s: %s", name, resolved_target, exc2)
                return False

    # Walk bottom-up without following symlinks or NTFS junctions.
    ok = True
    fwalk_fn = getattr(os, "fwalk", None)
    if os.name == "posix" and callable(fwalk_fn):
        open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        parent_fd = -1
        try:
            parent_fd = os.open(os.fspath(resolved_parent), open_flags)
            st_leaf = os.lstat(resolved_target.name, dir_fd=parent_fd)
            if not stat.S_ISDIR(st_leaf.st_mode) or stat.S_ISLNK(st_leaf.st_mode):
                return False
            try:
                os.chmod(resolved_target.name, stat.S_IMODE(st_leaf.st_mode) | stat.S_IRWXU, dir_fd=parent_fd)
            except OSError:
                pass
            for _root_s, dirs, files, dirfd in fwalk_fn(
                resolved_target.name,
                topdown=False,
                follow_symlinks=False,
                dir_fd=parent_fd,
            ):
                for fname in files:
                    if not _retry_writable_unlink(fname, dir_fd=dirfd):
                        ok = False
                for dname in dirs:
                    try:
                        st_d = os.lstat(dname, dir_fd=dirfd)
                        if stat.S_ISLNK(st_d.st_mode):
                            if not _retry_writable_unlink(dname, dir_fd=dirfd):
                                ok = False
                        else:
                            if not _retry_writable_rmdir(dname, dir_fd=dirfd):
                                ok = False
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        _LOG.warning("Failed to inspect scratch dir %s: %s", dname, exc)
                        ok = False
            if not _retry_writable_rmdir(resolved_target.name, dir_fd=parent_fd):
                ok = False
        except OSError as exc:
            _LOG.warning("Failed to open scratch parent %s: %s", resolved_parent, exc)
            return False
        finally:
            if parent_fd >= 0:
                try:
                    os.close(parent_fd)
                except OSError:
                    pass
        return ok and not resolved_target.exists()

    try:
        try:
            os.chmod(resolved_target, stat.S_IMODE(st.st_mode) | stat.S_IRWXU)
        except OSError:
            pass
        for root_s, dirs, files in os.walk(resolved_target, topdown=True, followlinks=False):
            root_p = Path(root_s)
            kept_dirs: list[str] = []
            for dname in dirs:
                dp = root_p / dname
                if is_link_or_junction(dp):
                    try:
                        os.unlink(dp)
                    except OSError:
                        if not _retry_writable_rmdir(dp):
                            ok = False
                else:
                    try:
                        st_d = dp.lstat()
                        if stat.S_ISDIR(st_d.st_mode):
                            os.chmod(dp, stat.S_IMODE(st_d.st_mode) | stat.S_IRWXU)
                    except OSError:
                        pass
                    kept_dirs.append(dname)
            dirs[:] = kept_dirs
            for fname in files:
                if not _retry_writable_unlink(root_p / fname):
                    ok = False
        for root_s, dirs, _files in os.walk(resolved_target, topdown=False, followlinks=False):
            root_p = Path(root_s)
            for dname in dirs:
                dp = root_p / dname
                if is_link_or_junction(dp):
                    continue
                if not _retry_writable_rmdir(dp):
                    ok = False
        if not _retry_writable_rmdir(resolved_target):
            ok = False
    except OSError as exc:
        _LOG.warning("Failed to walk scratch slot %s: %s", resolved_target, exc)
        return False
    return ok and not resolved_target.exists()


class TmpfsSlotAllocator:
    """Allocates per-compile scratch directories on Linux tmpfs when headroom permits, else fallback disk."""

    def __init__(
        self,
        node_id: str,
        *,
        enabled: bool = True,
        min_free_gb: float = 8.0,
        slot_reserve_gb: float = 0.0,
        fallback_root: Path,
        base_shm: Path = Path("/dev/shm"),
        platform_name: str | None = None,
        disk_usage_fn: Callable[[Path], Any] | None = None,
    ) -> None:
        self.node_id = str(node_id or "local")
        self.safe_node_id = sanitize_node_id(self.node_id, default="local")
        self._node_hash = hashlib.sha256(
            self.node_id.encode("utf-8", errors="surrogateescape")
        ).hexdigest()[:12]
        self.enabled = bool(enabled)
        min_gb = float(min_free_gb)
        if min_gb != min_gb or min_gb in (float("inf"), float("-inf")) or min_gb < 0.0:
            raise ValueError(f"min_free_gb must be a finite non-negative number, got {min_free_gb!r}")
        res_gb = float(slot_reserve_gb)
        if res_gb != res_gb or res_gb in (float("inf"), float("-inf")) or res_gb < 0.0:
            raise ValueError(f"slot_reserve_gb must be a finite non-negative number, got {slot_reserve_gb!r}")
        self.min_free_gb = min_gb
        self.slot_reserve_gb = res_gb
        self.fallback_root = Path(fallback_root)
        self.base_shm = Path(base_shm)
        self.platform_name = str(sys.platform if platform_name is None else platform_name).strip().lower()
        self._disk_usage_fn = shutil.disk_usage if disk_usage_fn is None else disk_usage_fn
        self._lock = threading.Lock()
        self._active_slots: set[str] = set()
        self._active_tmpfs_slots: int = 0
        self.cleanup_failures: int = 0

    def _node_dir(self, base: Path) -> Path:
        return base / f"lts-node-{self.safe_node_id}-{self._node_hash}"

    def _probe_tmpfs(self, *, reserve_extra_slot: bool = False) -> tuple[bool, float]:
        if not self.enabled or self.platform_name != "linux":
            return False, 0.0
        if is_unc_or_network_path(self.base_shm) or is_link_or_junction(self.base_shm):
            return False, 0.0
        try:
            if not self.base_shm.is_dir():
                return False, 0.0
            usage = self._disk_usage_fn(self.base_shm)
            free_bytes = float(usage.free)
        except (OSError, ValueError, TypeError, AttributeError):
            return False, 0.0
        if free_bytes != free_bytes or free_bytes in (float("inf"), float("-inf")) or free_bytes < 0.0:
            return False, 0.0
        with self._lock:
            reserved_slots = self._active_tmpfs_slots + (1 if reserve_extra_slot else 0)
        free_gb = free_bytes / _GIB
        needed_bytes = (self.min_free_gb + (reserved_slots * self.slot_reserve_gb)) * _GIB
        active = free_bytes >= needed_bytes
        return active, free_gb

    def is_tmpfs_path(self, path: Path) -> bool:
        """Return True if `path` resides strictly inside this node's configured tmpfs directory."""
        if is_unc_or_network_path(path) or is_unc_or_network_path(self.base_shm):
            return False
        node_shm = self._node_dir(self.base_shm)
        try:
            return Path(path).resolve().is_relative_to(node_shm.resolve())
        except (OSError, RuntimeError, ValueError):
            return False

    def status(self) -> dict[str, Any]:
        """Return current tmpfs activation state, free GiB, and active base directory."""
        active, free_gb = self._probe_tmpfs()
        base_dir = self._node_dir(self.base_shm if active else self.fallback_root)
        return {
            "tmpfs_active": active,
            "tmpfs_free_gb": round(free_gb, 3),
            "base_dir": str(base_dir),
        }

    def _create_slot_under(self, base: Path) -> tuple[Path, Path, Path, int]:
        if is_unc_or_network_path(base) or is_link_or_junction(base):
            raise OSError(f"Refusing symlink/junction or network base directory: {base}")
        node_dir = self._node_dir(base)
        if is_link_or_junction(node_dir):
            raise OSError(f"Refusing symlink/junction node scratch directory: {node_dir}")
        node_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if is_link_or_junction(node_dir):
            raise OSError(f"Node scratch directory became a symlink/junction: {node_dir}")
        _validate_node_dir_posix(node_dir)
        resolved_base = base.resolve()
        resolved_node = node_dir.resolve()
        if not resolved_node.is_relative_to(resolved_base) or resolved_node == resolved_base:
            raise OSError(f"Node scratch directory escaped base root: {node_dir}")

        # Acquire a sibling advisory lock in `node_dir` BEFORE creating `slot-*`
        # so cleanup_orphans() cannot race with lock creation (and Windows never
        # needs to rename a directory containing an open lock handle).
        for _ in range(8):
            token = uuid.uuid4().hex
            slot_name = f"{_SLOT_NAME_PREFIX}{token}"
            lock_path = _slot_sibling_lock_path(node_dir, slot_name)
            slot_dir = node_dir / slot_name
            lock_fd = _acquire_slot_lock(lock_path)
            if lock_fd is None:
                continue
            try:
                slot_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
            except FileExistsError:
                _release_slot_lock(lock_fd)
                continue
            except OSError:
                _release_slot_lock(lock_fd)
                try:
                    lock_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            _write_slot_owner_marker(slot_dir, self.node_id)
            return node_dir, slot_dir, lock_path, lock_fd
        raise OSError(f"Unable to allocate locked unique scratch slot under {node_dir}")

    @contextmanager
    def acquire_slot(self) -> Iterator[Path]:
        """Create a lock-marked scratch directory for one job and guarantee cleanup on exit."""
        used_tmpfs = False
        node_dir: Path | None = None
        slot_dir: Path | None = None
        lock_path: Path | None = None
        lock_fd: int | None = None
        active, _free_gb = self._probe_tmpfs(reserve_extra_slot=True)
        if active:
            try:
                node_dir, slot_dir, lock_path, lock_fd = self._create_slot_under(self.base_shm)
                used_tmpfs = True
            except OSError as exc:
                if exc.errno == errno.ENOSPC:
                    _LOG.warning("tmpfs out of space (%s); falling back to %s", exc, self.fallback_root)
                node_dir, slot_dir, lock_path, lock_fd = None, None, None, None
        if slot_dir is None or node_dir is None or lock_path is None or lock_fd is None:
            node_dir, slot_dir, lock_path, lock_fd = self._create_slot_under(self.fallback_root)

        slot_key = _normalize_key(slot_dir)
        with self._lock:
            self._active_slots.add(slot_key)
            if used_tmpfs:
                self._active_tmpfs_slots += 1
        try:
            yield slot_dir
        finally:
            try:
                if not _remove_dir_no_follow(slot_dir, node_dir):
                    with self._lock:
                        self.cleanup_failures += 1
                    _LOG.warning("Failed to remove scratch slot %s on release", slot_dir)
            finally:
                _release_slot_lock(lock_fd)
                if not slot_dir.exists():
                    try:
                        lock_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                with self._lock:
                    self._active_slots.discard(slot_key)
                    if used_tmpfs:
                        self._active_tmpfs_slots = max(0, self._active_tmpfs_slots - 1)

    def cleanup_orphans(self) -> int:
        """Remove stale unlocked `slot-*` directories under this node's tmpfs and fallback roots."""
        removed = 0
        seen_node_dirs: set[str] = set()
        with self._lock:
            active_snapshot = set(self._active_slots)

        for root in (self.base_shm, self.fallback_root):
            if is_unc_or_network_path(root) or is_link_or_junction(root):
                continue
            try:
                if not root.is_dir():
                    continue
                node_dir = self._node_dir(root)
                if is_link_or_junction(node_dir) or not node_dir.is_dir():
                    continue
                _validate_node_dir_posix(node_dir)
                resolved_root = root.resolve()
                resolved_node = node_dir.resolve()
                if not resolved_node.is_relative_to(resolved_root) or resolved_node == resolved_root:
                    continue
            except (OSError, RuntimeError):
                continue

            node_key = os.path.normcase(str(resolved_node))
            if node_key in seen_node_dirs:
                continue
            seen_node_dirs.add(node_key)

            try:
                with os.scandir(resolved_node) as it:
                    entries = list(it)
            except OSError:
                continue

            for entry in entries:
                if not entry.name.startswith(_SLOT_NAME_PREFIX):
                    continue
                cand = resolved_node / entry.name
                if is_link_or_junction(cand):
                    continue
                if _normalize_key(cand) in active_snapshot:
                    continue
                if _is_slot_locked_by_live_owner(cand, resolved_node):
                    continue
                if _remove_dir_no_follow(cand, resolved_node):
                    removed += 1
                    sib_lock = _slot_sibling_lock_path(resolved_node, entry.name)
                    if not is_link_or_junction(sib_lock):
                        try:
                            sib_lock.unlink(missing_ok=True)
                        except OSError:
                            pass
                else:
                    with self._lock:
                        self.cleanup_failures += 1

        return removed
