"""Tmpfs scratch slot allocator with safe fallback and orphan cleanup for Armada node agents.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import sys
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .config import is_link_or_junction, is_unc_or_network_path

_GIB: float = float(1024 ** 3)
_SAFE_NODE_RE = re.compile(r"[^a-z0-9_-]+")
_SLOT_NAME_PREFIX = "slot-"


def _safe_node_id(raw: str) -> str:
    cleaned = _SAFE_NODE_RE.sub("-", str(raw or "").strip().lower()).strip("-_")
    if not cleaned:
        return "local"
    return cleaned[:64]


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
    except OSError:
        return False
    if not stat.S_ISDIR(st.st_mode):
        return False
    try:
        resolved_parent = parent.resolve()
        resolved_target = target.resolve()
    except (OSError, RuntimeError):
        return False
    if resolved_target == resolved_parent or resolved_target.parent != resolved_parent:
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
            for _root_s, dirs, files, dirfd in fwalk_fn(
                resolved_target.name,
                topdown=False,
                follow_symlinks=False,
                dir_fd=parent_fd,
            ):
                for fname in files:
                    try:
                        os.unlink(fname, dir_fd=dirfd)
                    except FileNotFoundError:
                        pass
                    except OSError:
                        ok = False
                for dname in dirs:
                    try:
                        st_d = os.lstat(dname, dir_fd=dirfd)
                        if stat.S_ISLNK(st_d.st_mode):
                            os.unlink(dname, dir_fd=dirfd)
                        else:
                            os.rmdir(dname, dir_fd=dirfd)
                    except FileNotFoundError:
                        pass
                    except OSError:
                        ok = False
            try:
                os.rmdir(resolved_target.name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
            except OSError:
                ok = False
        except OSError:
            return False
        finally:
            if parent_fd >= 0:
                try:
                    os.close(parent_fd)
                except OSError:
                    pass
        return ok and not resolved_target.exists()

    try:
        for root_s, dirs, files in os.walk(resolved_target, topdown=True, followlinks=False):
            root_p = Path(root_s)
            kept_dirs: list[str] = []
            for dname in dirs:
                dp = root_p / dname
                if is_link_or_junction(dp):
                    try:
                        os.unlink(dp)
                    except OSError:
                        try:
                            os.rmdir(dp)
                        except OSError:
                            ok = False
                else:
                    kept_dirs.append(dname)
            dirs[:] = kept_dirs
            for fname in files:
                fp = root_p / fname
                try:
                    os.unlink(fp)
                except FileNotFoundError:
                    pass
                except OSError:
                    ok = False
        for root_s, dirs, _files in os.walk(resolved_target, topdown=False, followlinks=False):
            root_p = Path(root_s)
            for dname in dirs:
                dp = root_p / dname
                if is_link_or_junction(dp):
                    continue
                try:
                    os.rmdir(dp)
                except FileNotFoundError:
                    pass
                except OSError:
                    ok = False
        try:
            os.rmdir(resolved_target)
        except FileNotFoundError:
            pass
        except OSError:
            ok = False
    except OSError:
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
        fallback_root: Path,
        base_shm: Path = Path("/dev/shm"),
        platform_name: str | None = None,
        disk_usage_fn: Callable[[Path], Any] | None = None,
    ) -> None:
        self.node_id = str(node_id or "local")
        self.safe_node_id = _safe_node_id(self.node_id)
        self._node_hash = hashlib.sha256(
            self.node_id.encode("utf-8", errors="surrogateescape")
        ).hexdigest()[:12]
        self.enabled = bool(enabled)
        min_gb = float(min_free_gb)
        if min_gb != min_gb or min_gb in (float("inf"), float("-inf")) or min_gb < 0.0:
            raise ValueError(f"min_free_gb must be a finite non-negative number, got {min_free_gb!r}")
        self.min_free_gb = min_gb
        self.fallback_root = Path(fallback_root)
        self.base_shm = Path(base_shm)
        self.platform_name = str(sys.platform if platform_name is None else platform_name).strip().lower()
        self._disk_usage_fn = shutil.disk_usage if disk_usage_fn is None else disk_usage_fn
        self._lock = threading.Lock()
        self._active_slots: set[str] = set()

    def _node_dir(self, base: Path) -> Path:
        return base / f"lts-node-{self.safe_node_id}-{self._node_hash}"

    def _probe_tmpfs(self) -> tuple[bool, float]:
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
        free_gb = free_bytes / _GIB
        active = free_bytes >= (self.min_free_gb * _GIB)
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

    def _create_slot_under(self, base: Path) -> tuple[Path, Path]:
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

        for _ in range(8):
            slot_dir = node_dir / f"{_SLOT_NAME_PREFIX}{uuid.uuid4().hex}"
            try:
                slot_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
                return node_dir, slot_dir
            except FileExistsError:
                continue
        raise OSError(f"Unable to allocate unique scratch slot under {node_dir}")

    @contextmanager
    def acquire_slot(self) -> Iterator[Path]:
        """Create a unique scratch directory for one job and guarantee cleanup on exit."""
        active, _free_gb = self._probe_tmpfs()
        node_dir: Path | None = None
        slot_dir: Path | None = None
        if active:
            try:
                node_dir, slot_dir = self._create_slot_under(self.base_shm)
            except OSError:
                node_dir, slot_dir = None, None
        if slot_dir is None or node_dir is None:
            node_dir, slot_dir = self._create_slot_under(self.fallback_root)

        slot_key = _normalize_key(slot_dir)
        with self._lock:
            self._active_slots.add(slot_key)
        try:
            yield slot_dir
        finally:
            try:
                _remove_dir_no_follow(slot_dir, node_dir)
            finally:
                with self._lock:
                    self._active_slots.discard(slot_key)

    def cleanup_orphans(self) -> int:
        """Remove stale `slot-*` directories under this node's tmpfs and fallback roots."""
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
                if _remove_dir_no_follow(cand, resolved_node):
                    removed += 1

        return removed
