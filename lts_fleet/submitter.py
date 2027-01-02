"""Non-blocking proof handoff, resilient background submitter daemon, and daemon-queued atomic multi-file submit."""
from __future__ import annotations

import base64
import hashlib
import inspect
import io
import json
import math
import os
import random
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path
from typing import Any, Callable

from .backend import VerifyRequest, VerifyResult, load_backend
from .resources import hidden_subprocess_kwargs, track_remote_compile
from .backends import (
    VERIFY_ALWAYS_DATA_FILES,
    VERIFY_LONGTAIL_DATA_FILES,
    inject_transfer_batch_blobs,
)
from .claims import (
    _unlink_own_claim_lock,
    add_raced_cache,
    all_parent_branches,
    ancestor_ids,
    append_done_index_ids,
    check_live_race_status,
    check_local_upstream_merged,
    clean_problem_id,
    expand_with_twins,
    find_sibling_batch_hit,
    heartbeat_worker_locks,
    is_paused,
    is_reduction_id,
    lease_target_id,
    lineage_ids,
    list_active_locks,
    load_sibling_batch_index,
    load_twins_map,
    parse_batch_tsv_entries,
    read_external_blocker,
    reduction_depth,
    reduction_prefix_of,
    release_problem,
    resolve_upstream_sha,
)
from .config import (
    DEFAULT_MAX_PROOF_BYTES,
    MAX_SUBMITTERS,
    RESERVED_WORKER_IDS,
    FleetConfig,
    _resolve_git_common_dir_confined,
    _rmtree_nofollow,
    acquire_reapable_lock,
    atomic_write_bytes,
    atomic_write_text,
    clean_stale_batch_locks,
    clean_stale_git_locks,
    ensure_contained_path,
    file_lock,
    is_link_or_junction,
    is_reserved_worker_id,
    is_unc_or_network_path,
    is_valid_github_handle,
    normalize_worker_id,
    redact_text_secrets,
    reject_json_constant,
    release_reapable_lock,
    replace_with_retry,
    resolve_git_dir_confined,
    validate_problem_id,
    worker_dir_name,
)
from .events import append_jsonl_locked, log_event, surface_unread_notices, utc_now_iso
from .http_util import (
    _read_api_backoff_until,
    _record_api_backoff,
    release_desk_lease,
    resolve_github_git_env,
    sync_github_fork_upstream,
)
from .lean_ops import (
    _FC_IMPORT_RE,
    _bounded_int_setting,
    _module_to_rel_path,
    check_max_proof_bytes,
    checkout_sync_lock_path,
    correction_ancestor_ids,
    index_track_upstream_statement,
    lean_mod_name,
    prerequisite_chain,
    read_oma_git_blob,
    run_upstream_lint,
    strip_lean_comments,
)
from .resources import (
    boot_id_matches,
    host_boot_id,
    lock_owner_is_alive,
    pid_is_alive,
    process_start_id,
    run_managed_subprocess,
)

_RESULTS_ROTATE_BYTES = 10 * 1024 * 1024
_DAEMON_LOG_ROTATE_BYTES = 5 * 1024 * 1024
_ORPHAN_STAGE_GRACE_SEC = 600.0
_MAX_TRANSIENT_RETRIES = 4
_MAX_LOCK_TIMEOUT_RETRIES = 12
_MAX_PERSISTENT_OSERROR_RETRIES = 4
_MAX_INPLACE_VERIFY_RETRIES = 3
_MAX_REMOTE_UNAVAILABLE_RETRIES = 12
_REMOTE_UNAVAILABLE_BASE_BACKOFF_SEC = 15.0
_REMOTE_UNAVAILABLE_CAP_BACKOFF_SEC = 600.0
_REMOTE_UNAVAILABLE_EVENT_MIN_INTERVAL_SEC = 60.0
_UPSTREAM_FETCH_COALESCE_SEC = 45.0
_UPSTREAM_FETCH_429_BACKOFF_SEC = 60.0
_DEFAULT_UPSTREAM_TARGET_REF = "refs/remotes/upstream/main"
_UPSTREAM_FETCH_LAST_MONO: dict[tuple[str, str, str], float] = {}
_UPSTREAM_FETCH_BACKOFF_UNTIL: dict[tuple[str, str, str], float] = {}
_UPSTREAM_FETCH_LOCK = threading.Lock()
_FORK_SYNC_COOLDOWN_SEC = 300.0
_FORK_SYNC_WORKFLOW_SCOPE_COOLDOWN_SEC = 21600.0
_FORK_SYNC_LAST_MONO: dict[str, float] = {}
_FORK_SYNC_BLOCKED_UNTIL_MONO: dict[str, float] = {}
_FORK_SYNC_LOCK = threading.Lock()
_GIT_STALE_LOCK_MIN_SEC = 1800.0
_BATCH_STALE_LOCK_SEC = 300.0
_VERIFY_CACHE_MAX_BYTES = 256 * 1024 * 1024
_VERIFY_CACHE_MAX_ENTRIES = 500
_TICKET_PROBE_CACHE_TTL_SEC = 1.5
_DEFERRED_TICKET_UNLINKS: set[Path] = set()
_DEFERRED_TICKET_LOCK = threading.Lock()
_SYNC_STAT_CACHE_MAX = 4096
_SYNC_STAT_CACHE: dict[tuple[str, str], tuple[int, int, int, int]] = {}
_TRACKED_STATEMENTS_CACHE: set[tuple[str, str, int, int]] = set()
_SYNC_CACHE_LOCK = threading.Lock()
_TICKET_PROBE_CACHE: dict[str, tuple[float, int, int, bool]] = {}
_TICKET_PROBE_LOCK = threading.Lock()
_ALLOW_SHORTER_FILE = "allow_shorter.json"
_ALLOW_SHORTER_MAX_AGE_SEC = 14 * 86400.0
VERIFY_CACHE_TTL_SEC = 28800

_HEX_BLOB_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_TICKET_NAME_RE = re.compile(r"^(\d+)_(\d+)_([0-9a-zA-Z]+)\.ticket$")


def _github_git_env(cfg: FleetConfig) -> dict[str, str]:
    """Return GitHub auth git env with Git trace/curl-verbose vars stripped to avoid header leaks."""
    env = dict(resolve_github_git_env(cfg))
    for k in list(env):
        ku = k.upper()
        if ku == "GIT_CURL_VERBOSE" or ku.startswith("GIT_TRACE"):
            env.pop(k, None)
    return env
_TRANSIENT_VERIFY_ERROR_RE = re.compile(
    r"Fatal glibc error|"
    r"__pthread_mutex_cond_lock|"
    r"pthread_mutex_lock|"
    r"\bexit(?:ed)?(?:\s+code)?\s*[:=]?\s*134\b|"
    r"\b(?:http(?:/\d+(?:\.\d+)?)?|status|code)\s*[:=]?\s*429\b|"
    r"too many requests|"
    r"could not verify .* on upstream main|"
    r"could not read .*fork|"
    r"could not write the batch|"
    r"GitHub is busy\s*\(HTTP 429\)|"
    r"expected flush after ref listing|"
    r"index\.lock|"
    r"cannot lock ref|"
    r"paging file is too small|"
    r"FAULT:|"
    r"failed to read file[^\n]*\.olean|"
    r"text file busy|"
    r"resource temporarily unavailable|"
    r"try submitting again later|"
    r"Operation too slow|"
    r"Connection reset|"
    r"Connection timed out|"
    r"TLS handshake|"
    r"502 Bad Gateway|"
    r"503 Service Unavailable|"
    r"504 Gateway Timeout",
    re.I,
)
_SOFT_TRANSIENT_VERIFY_ERROR_RE = re.compile(
    r"paging file is too small|"
    r"FAULT:|"
    r"std::bad_alloc",
    re.I,
)
_NO_TRANSFER_OK_RE = re.compile(
    r"already sent|already on upstream main|receipted|already has it waiting in #\d+",
    re.I,
)
_SITE_CAP_OR_PR_FALLBACK_RE = re.compile(
    r"site.*(?:cap|limit|full|quota|busy|unavailable|wait)|"
    r"falling back to (?:pr|pull request)|"
    r"opening (?:a )?pull request|"
    r"PR fallback|"
    r"could not read .*fork|"
    r"fork.*behind|"
    r"merge-upstream|"
    r"non-fast-forward",
    re.I,
)
_SITE_PENDING_CAP_429_RE = re.compile(
    r"at\s+most\s+\d+\s*MB|\"error\"\s*:\s*\"rate_limited\"",
    re.I,
)
_SITE_UPLOAD_BACKOFF_NAME = "site_upload_backoff.json"


def _site_upload_backoff_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / _SITE_UPLOAD_BACKOFF_NAME


def _read_site_upload_backoff(cfg: FleetConfig, *, now: float | None = None) -> dict[str, Any] | None:
    """Return active shared site-pending-cap backoff metadata, or `None` if absent/expired/unsafe."""
    bp = _site_upload_backoff_path(cfg)
    if is_link_or_junction(bp.parent) or is_link_or_junction(bp) or not bp.is_file():
        return None
    try:
        raw = json.loads(bp.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    until_raw = raw.get("until_epoch")
    if isinstance(until_raw, bool) or not isinstance(until_raw, (int, float)):
        return None
    until_ep = float(until_raw)
    cur_now = time.time() if now is None else float(now)
    if not (cur_now < until_ep <= cur_now + 7200.0):
        return None
    return raw


def _record_site_upload_backoff(
    cfg: FleetConfig,
    *,
    backoff_sec: float,
    reason: str,
    submitter_name: str,
    now: float | None = None,
) -> float:
    """Persist a workspace-wide shared backoff window for LeftToSolve HTTP 429 pending-size caps."""
    cur_now = time.time() if now is None else float(now)
    sec = max(60.0, min(3600.0, float(backoff_sec)))
    until_ep = round(cur_now + sec, 2)
    bp = _site_upload_backoff_path(cfg)
    if is_link_or_junction(bp.parent) or is_link_or_junction(bp):
        return until_ep
    payload = {
        "until_epoch": until_ep,
        "backoff_sec": round(sec, 1),
        "reason": str(reason or "site_pending_cap"),
        "submitter": str(submitter_name or ""),
        "recorded_utc": utc_now_iso(),
    }
    try:
        bp.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(bp, json.dumps(payload, separators=(",", ":")) + "\n")
    except OSError:
        pass
    return until_ep


def _clear_site_upload_backoff(cfg: FleetConfig) -> None:
    """Clear the shared site-pending-cap backoff file safely once a site send succeeds."""
    bp = _site_upload_backoff_path(cfg)
    if is_link_or_junction(bp.parent) or is_link_or_junction(bp):
        return
    try:
        bp.unlink(missing_ok=True)
    except OSError:
        pass
_FORK_STALE_RETRY_RE = re.compile(r"could not read .*fork|fork.*behind|non-fast-forward", re.I)
_PROOF_RACED_RE = re.compile(r"is already on upstream main|already solved on main|already proved:", re.I)
_INFRA_REQUEUE_RE = re.compile(
    r"cannot read a complete|another tools/oma\.sh in this clone is using the batch|"
    r"SLOT_WAIT_TIMEOUT|TRANSFER_BATCH_INJECT_FAILED",
    re.I,
)
_LOCK_WRITE_GRACE_SEC = 15.0


class _ShutdownSignal(BaseException):
    """Raised on SIGTERM so subprocess trees, locks, and in-flight items unwind cleanly."""


_DEFER_SHUTDOWN_LOCK = threading.Lock()
_DEFER_SHUTDOWN_DEPTH = 0
_PENDING_SHUTDOWN_SIGNAL: _ShutdownSignal | None = None


@contextmanager
def _defer_shutdown_signal():
    """Defer SIGTERM `_ShutdownSignal` delivery across short commit-to-done critical sections."""
    global _DEFER_SHUTDOWN_DEPTH, _PENDING_SHUTDOWN_SIGNAL
    with _DEFER_SHUTDOWN_LOCK:
        _DEFER_SHUTDOWN_DEPTH += 1
    exc_active = False
    try:
        yield
    except BaseException:
        exc_active = True
        raise
    finally:
        pending_exc: _ShutdownSignal | None = None
        with _DEFER_SHUTDOWN_LOCK:
            _DEFER_SHUTDOWN_DEPTH = max(0, _DEFER_SHUTDOWN_DEPTH - 1)
            if _DEFER_SHUTDOWN_DEPTH == 0 and _PENDING_SHUTDOWN_SIGNAL is not None and not exc_active:
                pending_exc = _PENDING_SHUTDOWN_SIGNAL
                _PENDING_SHUTDOWN_SIGNAL = None
        if pending_exc is not None:
            raise pending_exc


def _raise_if_pending_shutdown() -> None:
    """Raise any SIGTERM `_ShutdownSignal` deferred during a completed or unwound critical section."""
    global _PENDING_SHUTDOWN_SIGNAL
    pending_exc: _ShutdownSignal | None = None
    with _DEFER_SHUTDOWN_LOCK:
        if _DEFER_SHUTDOWN_DEPTH == 0 and _PENDING_SHUTDOWN_SIGNAL is not None:
            pending_exc = _PENDING_SHUTDOWN_SIGNAL
            _PENDING_SHUTDOWN_SIGNAL = None
    if pending_exc is not None:
        raise pending_exc


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z")


def _oma_batch_lock_within_grace(lock_dir: Path, grace_sec: float) -> bool:
    try:
        now = time.time()
        mtime = lock_dir.stat().st_mtime
        pid_path = lock_dir / "pid"
        if pid_path.is_file() and not is_link_or_junction(pid_path):
            mtime = max(mtime, pid_path.stat().st_mtime)
        return (now - mtime) < grace_sec
    except OSError:
        return False


def _read_oma_batch_lock_meta(lock_dir: Path) -> tuple[bool, dict[str, Any] | None]:
    """Return `(is_link, meta)` for a `.oma/batch/{lock,send.lock}` directory."""
    if is_link_or_junction(lock_dir):
        return True, None
    pid_f = lock_dir / "pid"
    if is_link_or_junction(pid_f):
        return True, None
    if not pid_f.is_file():
        return False, None
    try:
        raw = pid_f.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return False, None
    if not raw:
        return False, None
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, ValueError, TypeError):
            return False, None
        return (False, parsed) if isinstance(parsed, dict) else (False, None)
    if not _ASCII_DIGITS_RE.fullmatch(raw):
        return False, None
    pid = int(raw)
    if pid <= 0:
        return False, None
    meta: dict[str, Any] = {"pid": pid}
    for key in ("boot_id", "proc_start"):
        aux_f = lock_dir / key
        if aux_f.is_file() and not is_link_or_junction(aux_f):
            try:
                aux_val = aux_f.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                aux_val = ""
            if aux_val:
                meta[key] = aux_val
    return False, meta


def _oma_batch_lock_is_live(lock_dir: Path, *, grace_sec: float = 30.0) -> bool:
    """Return True if `.oma/batch/lock` is a link, owned by a live process, or within mid-write grace."""
    if is_link_or_junction(lock_dir):
        return True
    if not lock_dir.is_dir():
        return False
    is_link, meta = _read_oma_batch_lock_meta(lock_dir)
    if is_link:
        return True
    if meta is None:
        return _oma_batch_lock_within_grace(lock_dir, grace_sec)
    return lock_owner_is_alive(meta)


def _stop_sentinel_matches_self(stop_path: Path, *, my_pid: int, my_boot: str, my_start: str) -> bool:
    """Return True if `claims/daemons/<name>.stop` is a non-link JSON sentinel matching this process."""
    if is_link_or_junction(stop_path) or is_link_or_junction(stop_path.parent):
        return False
    if not stop_path.is_file():
        return False
    try:
        meta = json.loads(stop_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return False
    if not isinstance(meta, dict):
        return False
    raw_pid = meta.get("pid")
    if isinstance(raw_pid, bool) or not isinstance(raw_pid, int) or raw_pid != my_pid:
        return False
    rec_boot = str(meta.get("boot_id") or "").strip()
    if rec_boot and my_boot and not boot_id_matches(rec_boot, my_boot):
        return False
    if my_boot and not rec_boot:
        return False
    rec_start = str(meta.get("proc_start") or "").strip()
    if rec_start and my_start and rec_start != my_start:
        return False
    if my_start and not rec_start:
        return False
    return True


def _resolve_safe_git_dir(repo_dir: Path) -> Path | None:
    """Resolve `.git` directory (including linked worktree `gitdir:` file) with symlink/junction checks."""
    return resolve_git_dir_confined(repo_dir)


def _item_rel_path(problem_id: str, kind: str) -> str:
    """Map `(problem_id, kind)` to its canonical OMA relative `.lean` path."""
    pid = validate_problem_id(problem_id)
    if kind == "reduction":
        return f"reductions/{pid}.lean"
    if kind == "statement":
        return f"statements/{pid}.lean"
    if kind == "proof":
        return f"proofs/{pid}.lean"
    raise ValueError(f"invalid kind {kind!r} for item {pid}")


def _unlink_with_retry(
    path: Path,
    *,
    attempts: int = 12,
    base_sleep_sec: float = 0.005,
    fallback_empty: bool = False,
) -> bool:
    """Unlink a non-link file with bounded Windows sharing-violation retries."""
    p = Path(path)
    if is_link_or_junction(p):
        return False
    for attempt in range(max(1, int(attempts))):
        try:
            p.unlink(missing_ok=True)
            return True
        except FileNotFoundError:
            return True
        except OSError as exc:
            if not (isinstance(exc, PermissionError) or getattr(exc, "winerror", None) in (5, 32, 33)):
                break
            if attempt + 1 < attempts:
                time.sleep(min(0.05, base_sleep_sec * (attempt + 1)))
    if fallback_empty and not is_link_or_junction(p):
        try:
            atomic_write_bytes(p, b"")
            return True
        except OSError:
            return False
    return False


def _commit_requeue_or_quarantine(
    claimed_json: Path,
    dst_path: Path,
    meta: dict[str, Any],
) -> None:
    """Update `claimed_json` in place and atomically move it to `dst_path` (no dual-copy window)."""
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(claimed_json) or not claimed_json.is_file():
        return
    atomic_write_text(claimed_json, json.dumps(meta, indent=2) + "\n")
    replace_with_retry(claimed_json, dst_path)


def _allow_shorter_marker_path(batch_dir: Path) -> Path:
    return batch_dir / _ALLOW_SHORTER_FILE


def _load_allow_shorter_markers_unlocked(batch_dir: Path) -> dict[str, float]:
    mp = _allow_shorter_marker_path(batch_dir)
    if is_link_or_junction(mp) or not mp.is_file():
        return {}
    try:
        raw = json.loads(mp.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, TypeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    out: dict[str, float] = {}
    now = time.time()
    for k, v in raw.items():
        if not isinstance(k, str) or "\t" not in k:
            continue
        try:
            ts = float(v)
        except (TypeError, ValueError):
            ts = now
        if math.isfinite(ts) and (now - ts) <= _ALLOW_SHORTER_MAX_AGE_SEC:
            out[k] = ts
    return out


def _record_allow_shorter_markers(
    batch_dir: Path,
    entries: list[tuple[str, str]],
    *,
    holds_lock_guard: bool = False,
) -> None:
    """Record `(rel_path, blob_sha)` entries allowed to replace existing upstream proofs."""
    clean = [(str(r).replace("\\", "/"), str(s).strip().lower()) for r, s in entries if r and s]
    if not clean:
        return

    def _update() -> None:
        markers = _load_allow_shorter_markers_unlocked(batch_dir)
        now = round(time.time(), 3)
        for rel, sha in clean:
            markers[f"{rel}\t{sha}"] = now
        mp = _allow_shorter_marker_path(batch_dir)
        if not is_link_or_junction(mp):
            mp.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_text(mp, json.dumps(markers, sort_keys=True, separators=(",", ":")) + "\n")

    try:
        if holds_lock_guard:
            _update()
            return
        with file_lock(batch_dir / "lock.guard", timeout_sec=10.0) as have_lock:
            if have_lock:
                _update()
    except OSError:
        pass


def _prune_allow_shorter_markers_unlocked(batch_dir: Path, active_keys: set[tuple[str, str]]) -> None:
    mp = _allow_shorter_marker_path(batch_dir)
    if is_link_or_junction(mp) or not mp.is_file():
        return
    markers = _load_allow_shorter_markers_unlocked(batch_dir)
    active_strs = {f"{r}\t{s}" for r, s in active_keys if r and s}
    kept = {k: v for k, v in markers.items() if k in active_strs}
    if kept != markers:
        try:
            if kept:
                atomic_write_text(mp, json.dumps(kept, sort_keys=True, separators=(",", ":")) + "\n")
            else:
                _unlink_with_retry(mp, fallback_empty=False)
        except OSError:
            pass


def _remove_done_index_ids(
    cfg: FleetConfig,
    problem_ids: list[str],
    *,
    timeout_sec: float = 10.0,
) -> bool:
    """Remove dropped/pruned problem IDs from `handoff/done_index.txt` under its canonical lock."""
    drop_set: set[str] = set()
    for raw in problem_ids:
        cid = clean_problem_id(str(raw or ""))
        if cid:
            drop_set.add(cid)
    if not drop_set:
        return True
    idx_path = cfg.paths.handoff_done_index
    if (
        (cfg.paths.handoff_dir.exists() and is_link_or_junction(cfg.paths.handoff_dir))
        or is_link_or_junction(idx_path)
    ):
        return False
    lock_path = idx_path.with_name(idx_path.name + ".lock")
    if is_link_or_junction(lock_path):
        return False
    try:
        with file_lock(lock_path, timeout_sec=timeout_sec) as have_lock:
            if not have_lock or is_link_or_junction(idx_path) or not idx_path.is_file():
                return have_lock
            cur_lines = idx_path.read_text(encoding="utf-8", errors="replace").splitlines()
            kept: list[str] = []
            changed = False
            for ln in cur_lines:
                cid = clean_problem_id(ln)
                if not cid:
                    continue
                if cid in drop_set:
                    changed = True
                    continue
                kept.append(cid)
            if changed:
                atomic_write_text(idx_path, ("\n".join(kept) + "\n") if kept else "")
            return True
    except OSError:
        return False


def _resolve_git_common_dir(repo_dir: Path, *, boundary_root: Path | None = None) -> Path | None:
    """Resolve the effective Git common directory with symlink/junction and boundary confinement."""
    git_dir = resolve_git_dir_confined(repo_dir, boundary_root=boundary_root)
    if git_dir is None:
        return None
    return _resolve_git_common_dir_confined(git_dir, boundary_root=boundary_root)


def _queue_row_dedup_key(row: str) -> tuple[str, str, str] | None:
    """Return canonical `(rel_path, blob_sha, problem_id)` dedup key ignoring epoch timestamp."""
    s = (row or "").rstrip("\r\n")
    if not s:
        return None
    cols = s.split("\t")
    if len(cols) >= 4 and cols[0].strip().isdigit():
        rel = cols[1].strip().replace("\\", "/")
        sha = cols[2].strip().lower()
        target = cols[3].strip()
        if rel:
            return (rel, sha, target)
    if len(cols) >= 2 and cols[0].strip().isdigit():
        rel = cols[1].strip().replace("\\", "/")
        if rel:
            stem = Path(rel).stem
            return (rel, "", lease_target_id(stem) if stem else "")
    rel = cols[0].strip().replace("\\", "/")
    if not rel:
        return None
    stem = Path(rel).stem
    return (rel, "", stem)


def _queue_row_rel_path(row: str) -> str:
    """Return normalized relative path column from a `queue.tsv` row, or empty string."""
    s = (row or "").rstrip("\r\n")
    if not s:
        return ""
    cols = s.split("\t")
    if len(cols) >= 2 and cols[0].strip().isdigit():
        return cols[1].strip().replace("\\", "/")
    return cols[0].strip().replace("\\", "/")


def _dedup_queue_tsv_lines(lines: list[str]) -> list[str]:
    """Deduplicate `queue.tsv` lines by normalized `rel_path`, keeping the latest row."""
    last_idx_by_key: dict[str, int] = {}
    cleaned: list[str] = []
    keys: list[str] = []
    for raw in lines:
        s = (raw or "").rstrip("\r\n")
        if not s:
            continue
        key = _queue_row_rel_path(s)
        idx = len(cleaned)
        cleaned.append(s)
        keys.append(key)
        if key:
            last_idx_by_key[key] = idx
    out: list[str] = []
    for idx, (s, key) in enumerate(zip(cleaned, keys)):
        if not key or last_idx_by_key[key] == idx:
            out.append(s)
    return out


def normalize_batch_tsv_crlf(
    batch_dir: Path,
    *,
    cfg: FleetConfig | None = None,
    holds_checkout_lock: bool = False,
) -> list[str]:
    """Normalize CRLF -> LF in `.oma/batch/{sending,queue,dropped,site-wait}.tsv` safely.

    Acquires `checkout_sync_lock_path` (outer, when `cfg` is given and not already held) and
    `.oma/batch/lock.guard` (inner), rejects symlinks/junctions, and re-checks live `.oma/batch`
    locks inside the guard so concurrent writes are never clobbered.
    """
    normalized: list[str] = []
    if is_link_or_junction(batch_dir) or not batch_dir.is_dir():
        return normalized
    if batch_dir.parent.name == ".oma" and is_link_or_junction(batch_dir.parent):
        return normalized

    def _run_inner() -> None:
        if _oma_batch_lock_is_live(batch_dir / "lock") or _oma_batch_lock_is_live(batch_dir / "send.lock"):
            return
        with file_lock(batch_dir / "lock.guard", timeout_sec=10.0) as have_guard:
            if not have_guard:
                return
            if _oma_batch_lock_is_live(batch_dir / "lock") or _oma_batch_lock_is_live(batch_dir / "send.lock"):
                return
            for name in ("sending.tsv", "queue.tsv", "dropped.tsv", "site-wait.tsv"):
                bp = batch_dir / name
                if is_link_or_junction(bp) or not bp.is_file():
                    continue
                try:
                    raw = bp.read_bytes()
                except OSError:
                    continue
                if b"\r" in raw:
                    clean = raw.replace(b"\r\n", b"\n").replace(b"\r", b"")
                    try:
                        atomic_write_bytes(bp, clean)
                        normalized.append(name)
                    except OSError:
                        continue

    if cfg is not None and not holds_checkout_lock:
        oma_dir = batch_dir.parent.parent if batch_dir.parent.name == ".oma" else batch_dir.parent
        with file_lock(checkout_sync_lock_path(cfg, oma_dir), timeout_sec=10.0) as have_sync:
            if not have_sync:
                return normalized
            _run_inner()
    else:
        _run_inner()
    return normalized


def _count_tsv_rows(path: Path) -> int:
    if not path.is_file():
        return 0
    try:
        return sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
    except OSError:
        return 0


def _batch_contains_rel_path(sub_oma: Path, rel_path: str) -> bool:
    """Return True if `rel_path` appears in `.oma/batch/{queue,sending,sent,site}.tsv` (accepted rows)."""
    norm = str(rel_path).replace("\\", "/")
    bdir = sub_oma / ".oma" / "batch"
    for bf in ("queue.tsv", "sending.tsv", "sent.tsv", "site.tsv"):
        fp = bdir / bf
        if not fp.is_file():
            continue
        rels, _ = parse_batch_tsv_entries(fp, is_site_tsv=(bf == "site.tsv"))
        if norm in rels:
            return True
    return False


def _batch_state_digest(batch_dir: Path) -> str:
    h = hashlib.sha256()
    for name in ("queue.tsv", "sending.tsv"):
        fp = batch_dir / name
        h.update(name.encode("utf-8"))
        if fp.is_file():
            try:
                h.update(fp.read_bytes())
            except OSError:
                pass
    return h.hexdigest()


def _atomic_copy_if_changed(src: Path, dst: Path) -> bool:
    if is_link_or_junction(src) or is_link_or_junction(dst):
        return False
    try:
        src_st = src.stat()
    except OSError:
        return False
    if not stat.S_ISREG(src_st.st_mode) or src_st.st_size == 0:
        return False
    cache_key = (
        os.path.normcase(os.path.abspath(str(src))),
        os.path.normcase(os.path.abspath(str(dst))),
    )
    try:
        dst_st = dst.stat()
        has_dst = stat.S_ISREG(dst_st.st_mode)
    except OSError:
        dst_st = None
        has_dst = False
    if has_dst and dst_st is not None:
        sig = (src_st.st_mtime_ns, src_st.st_size, dst_st.st_mtime_ns, dst_st.st_size)
        with _SYNC_CACHE_LOCK:
            if _SYNC_STAT_CACHE.get(cache_key) == sig:
                return False
        if dst_st.st_size == src_st.st_size and _sha256_file(src) == _sha256_file(dst):
            with _SYNC_CACHE_LOCK:
                if len(_SYNC_STAT_CACHE) >= _SYNC_STAT_CACHE_MAX:
                    _SYNC_STAT_CACHE.clear()
                _SYNC_STAT_CACHE[cache_key] = sig
            return False
    atomic_write_bytes(dst, src.read_bytes())
    try:
        new_dst_st = dst.stat()
        with _SYNC_CACHE_LOCK:
            if len(_SYNC_STAT_CACHE) >= _SYNC_STAT_CACHE_MAX:
                _SYNC_STAT_CACHE.clear()
            _SYNC_STAT_CACHE[cache_key] = (
                src_st.st_mtime_ns,
                src_st.st_size,
                new_dst_st.st_mtime_ns,
                new_dst_st.st_size,
            )
    except OSError:
        pass
    return True


def _copy_prebuilt_module(src_fc: Path, dst_fc: Path, lib: str, mod: str) -> bool:
    src_ol = src_fc / ".lake" / "build" / "lib" / "lean" / lib / f"{mod}.olean"
    src_lean = src_fc / lib / f"{mod}.lean"
    if (
        is_link_or_junction(src_ol)
        or is_link_or_junction(src_lean)
        or not src_ol.is_file()
        or src_ol.stat().st_size == 0
        or not src_lean.is_file()
    ):
        return True
    try:
        _atomic_copy_if_changed(src_lean, dst_fc / lib / f"{mod}.lean")
    except OSError:
        return False
    ok = True
    for rel in (Path(".lake/build/lib/lean") / lib, Path(".lake/build/ir") / lib):
        sdir = src_fc / rel
        ddir = dst_fc / rel
        if is_link_or_junction(sdir) or not sdir.is_dir():
            continue
        files = sorted(
            (f for f in sdir.glob(f"{mod}.*") if not is_link_or_junction(f) and f.is_file() and f.stat().st_size > 0),
            key=lambda p: (0 if p.suffix == ".olean" else (2 if p.suffix == ".trace" else 1), p.name),
        )
        copied_ok = True
        for f in files:
            try:
                _atomic_copy_if_changed(f, ddir / f.name)
            except OSError:
                copied_ok = False
                ok = False
                if f.suffix != ".trace":
                    stale_trace = ddir / f"{mod}.trace"
                    _unlink_with_retry(stale_trace, fallback_empty=False)
                break
        if not copied_ok:
            _unlink_with_retry(ddir / f"{mod}.trace", fallback_empty=False)
    return ok


def _sanitize_lease_token(raw: Any) -> str:
    """Strip tabs, CR/LF, and ASCII control characters from a desk lease token."""
    if raw is None or isinstance(raw, (bool, dict, list, tuple, set)):
        return ""
    s = raw if isinstance(raw, str) else str(raw)
    cleaned = "".join(ch for ch in s if ord(ch) >= 32 and ord(ch) != 127)
    return cleaned.strip()


def _read_queue_tsv_keys(q_path: Path) -> set[tuple[str, str, str]]:
    """Read canonical `(rel_path, blob_sha, problem_id)` keys currently in `.oma/batch/queue.tsv`."""
    keys: set[tuple[str, str, str]] = set()
    if not q_path.is_file() or is_link_or_junction(q_path):
        return keys
    try:
        for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines():
            key = _queue_row_dedup_key(ln)
            if key is not None:
                keys.add(key)
    except OSError:
        pass
    return keys


def _transfer_batch_row_keys(vres: Any) -> set[tuple[str, str, str]]:
    """Extract canonical dedup keys from `VerifyResult.transfer_batch` queue rows."""
    keys: set[tuple[str, str, str]] = set()
    tb = getattr(vres, "transfer_batch", None)
    if not isinstance(tb, dict):
        return keys
    raw_rows = tb.get("queue_rows") if tb.get("queue_rows") is not None else tb.get("queue_lines")
    if not isinstance(raw_rows, list):
        return keys
    for row in raw_rows:
        if isinstance(row, str):
            key = _queue_row_dedup_key(row)
            if key is not None:
                keys.add(key)
    return keys


def _retry_backoff_sec(retries: int, *, base_sec: float = 30.0, cap_sec: float = 300.0) -> float:
    """Compute bounded exponential backoff delay (seconds) for deferred handoff requeues."""
    exp = max(0, int(retries) - 1)
    return round(min(cap_sec, base_sec * (2 ** min(10, exp))), 1)


def _read_queue_tsv_rels(q_path: Path) -> set[str]:
    """Read normalized relative paths currently present in a `.oma/batch/queue.tsv` file."""
    rels: set[str] = set()
    if not q_path.is_file() or is_link_or_junction(q_path):
        return rels
    try:
        for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.rstrip("\r\n")
            if not s:
                continue
            cols = s.split("\t")
            rel = cols[1].strip() if len(cols) >= 2 and cols[0].strip().isdigit() else cols[0].strip()
            if rel:
                rels.add(rel.replace("\\", "/"))
    except OSError:
        pass
    return rels


def _sync_prereqs_to_submitters(
    cfg: FleetConfig,
    worker: str,
    problem_id: str,
    *,
    exclude_reductions: set[str] | None = None,
    target_sub_oma: Path | None = None,
    holds_checkout_lock: bool = False,
    lock_timeout_sec: float = 10.0,
    defer_busy: bool = False,
) -> bool:
    pid = validate_problem_id(problem_id)
    w_oma = cfg.paths.worker_oma(worker)
    w_fc = cfg.paths.worker_fc(worker)
    if target_sub_oma is not None:
        sub_dirs = (
            [target_sub_oma.parent]
            if target_sub_oma.is_dir() and not is_link_or_junction(target_sub_oma) and not is_link_or_junction(target_sub_oma.parent)
            else []
        )
    else:
        sub_dirs = []
        for sname in cfg.submitter_names:
            st_dir = cfg.paths.submitter_base(sname)
            if is_link_or_junction(st_dir) or not st_dir.is_dir():
                continue
            s_oma = st_dir / "open-math-agents"
            if is_link_or_junction(s_oma) or not s_oma.is_dir():
                continue
            sub_dirs.append(st_dir)
    if not sub_dirs:
        return True
    root_id, reds = prerequisite_chain(pid)
    skip_reds = exclude_reductions or set()
    all_ok = True

    def _sync_one(t_oma: Path, t_fc: Path) -> bool:
        ok = True
        for rid in reds:
            if rid not in skip_reds:
                src_r = w_oma / "reductions" / f"{rid}.lean"
                dst_r = t_oma / "reductions" / f"{rid}.lean"
                if src_r.is_file() and not is_link_or_junction(src_r):
                    try:
                        _atomic_copy_if_changed(src_r, dst_r)
                    except OSError:
                        ok = False
                if not _copy_prebuilt_module(w_fc, t_fc, "OMAReductions", lean_mod_name("R_", rid)):
                    ok = False

        src_s = w_oma / "statements" / f"{root_id}.lean"
        dst_s = t_oma / "statements" / f"{root_id}.lean"
        if src_s.is_file() and not is_link_or_junction(src_s):
            try:
                stmt_changed = _atomic_copy_if_changed(src_s, dst_s)
                s_st = src_s.stat()
                t_key = (os.path.normcase(os.path.abspath(str(t_oma))), root_id, s_st.st_mtime_ns, s_st.st_size)
                with _SYNC_CACHE_LOCK:
                    already_tracked = t_key in _TRACKED_STATEMENTS_CACHE
                if stmt_changed or not already_tracked:
                    if index_track_upstream_statement(cfg, t_oma, root_id, _holds_checkout_lock=True):
                        with _SYNC_CACHE_LOCK:
                            if len(_TRACKED_STATEMENTS_CACHE) >= _SYNC_STAT_CACHE_MAX:
                                _TRACKED_STATEMENTS_CACHE.clear()
                            _TRACKED_STATEMENTS_CACHE.add(t_key)
                    else:
                        ok = False
            except OSError:
                ok = False
        if not _copy_prebuilt_module(w_fc, t_fc, "OMAStatements", lean_mod_name("S_", root_id)):
            ok = False

        for rel_json in (
            Path("content/proposals") / f"{root_id}.json",
            Path("content/physics/problems") / f"{root_id}.json",
        ):
            for base_src in (w_oma, cfg.paths.oma_root):
                cand = base_src / rel_json
                if is_link_or_junction(cand):
                    continue
                if cand.is_file() and cand.stat().st_size > 0:
                    try:
                        _atomic_copy_if_changed(cand, t_oma / rel_json)
                    except OSError:
                        ok = False
                    break

        for rel_sync in (
            Path("data/catalog.json"),
            Path("data/extra.json"),
            Path("data/cs_lean.json"),
            Path("data/placeholders.json"),
            Path("data/twins.json"),
            Path("tools/lint.py"),
        ):
            dst_sync = t_oma / rel_sync
            if is_link_or_junction(dst_sync):
                continue
            for base_src in (cfg.paths.oma_root, w_oma):
                cand = base_src / rel_sync
                if is_link_or_junction(cand):
                    continue
                if cand.is_file() and cand.stat().st_size > 0:
                    try:
                        _atomic_copy_if_changed(cand, dst_sync)
                    except OSError:
                        ok = False
                    break
        return ok

    for st in sub_dirs:
        t_oma = target_sub_oma if target_sub_oma is not None else (st / "open-math-agents")
        t_fc = (t_oma.parent / "formal-conjectures") if target_sub_oma is not None else (st / "formal-conjectures")
        if holds_checkout_lock:
            if not _sync_one(t_oma, t_fc):
                all_ok = False
            continue
        if defer_busy:
            with file_lock(checkout_sync_lock_path(cfg, t_oma), nonblocking=True) as have_lock:
                if not have_lock:
                    continue
                if not _sync_one(t_oma, t_fc):
                    all_ok = False
            continue
        with file_lock(checkout_sync_lock_path(cfg, t_oma), timeout_sec=lock_timeout_sec) as have_lock:
            if not have_lock:
                print(
                    f"[warn] Checkout sync lock busy for {t_oma}; deferring prerequisite sync for {pid}",
                    file=sys.stderr,
                )
                all_ok = False
                continue
            if not _sync_one(t_oma, t_fc):
                all_ok = False
    return all_ok


def read_submitter_heartbeats(cfg: FleetConfig) -> dict[str, dict[str, Any]]:
    """Return structured liveness info for every `daemon_*.heartbeat` file."""
    out: dict[str, dict[str, Any]] = {}
    if not cfg.paths.handoff_dir.is_dir():
        return out
    now = time.time()
    for hb in sorted(cfg.paths.handoff_dir.glob("daemon_*.heartbeat")):
        name = hb.stem[len("daemon_") :]
        try:
            st = hb.stat()
            raw = hb.read_text(encoding="utf-8", errors="replace").strip()
            meta: dict[str, Any] = {}
            if raw.startswith("{"):
                try:
                    meta = json.loads(raw)
                except Exception:
                    meta = {}
            age = round(max(0.0, now - float(meta.get("ts_epoch", st.st_mtime))), 1)
            pid = int(meta.get("pid", 0) or 0)
            state = str(meta.get("state", "unknown"))
            from .overseer import stale_processing_threshold_sec

            max_hb_age = (
                stale_processing_threshold_sec(submitter_slot_live=True)
                if state in ("verifying", "sending")
                else 300.0
            )
            alive = lock_owner_is_alive(meta) if pid > 0 else (age < 180.0)
            out[name] = {
                "name": name,
                "age_sec": age,
                "pid": pid,
                "state": state,
                "alive": alive and age < max_hb_age,
            }
        except OSError:
            continue
    return out


def _extract_meta_attr(meta: dict[str, Any] | None) -> dict[str, str]:
    if not isinstance(meta, dict):
        return {}
    out: dict[str, str] = {}
    for key in ("harness", "model", "effort"):
        val = meta.get(key)
        if isinstance(val, str):
            clean = val.strip()
            if clean and clean.lower() != "unknown":
                out[key] = clean.lower() if key in ("harness", "effort") else clean
    return out


def _worker_attribution_meta(cfg: FleetConfig, worker: str) -> dict[str, str]:
    """Resolve current `(harness, model, effort)` for a solver worker to stamp on handoff/events."""
    w = normalize_worker_id(str(worker or "").removeprefix("solver-"), allow_empty=True)
    if not w:
        return {}
    out: dict[str, str] = {}
    pool_name = ""
    for pool in cfg.pools or ():
        if not isinstance(pool, dict):
            continue
        w_names = [
            normalize_worker_id(str(wn or "").removeprefix("solver-"), allow_empty=True)
            for wn in (pool.get("worker_names") or ())
        ]
        if w not in w_names:
            continue
        pool_name = str(pool.get("name") or "default").strip().lower() or "default"
        h = str(pool.get("harness") or "").strip().lower()
        m = str(pool.get("model") or "").strip()
        e = str(pool.get("effort") or "").strip().lower()
        if h:
            out["harness"] = h
        if m:
            out["model"] = m
        if e:
            out["effort"] = e
        break
    if pool_name:
        rec_path = cfg.paths.daemons_dir / f"pool_{pool_name}_{w}.json"
        if rec_path.is_file() and not is_link_or_junction(rec_path):
            try:
                rec = json.loads(rec_path.read_text(encoding="utf-8-sig", errors="strict"))
                if isinstance(rec, dict):
                    for mkey in ("effective_model", "detected_model", "model"):
                        mv = str(rec.get(mkey) or "").strip()
                        if mv:
                            out["model"] = mv
                            break
                    for ekey in ("effective_effort", "detected_effort", "effort"):
                        ev = str(rec.get(ekey) or "").strip().lower()
                        if ev:
                            out["effort"] = ev
                            break
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                pass
    return out


def handoff_proof(cfg: FleetConfig, worker: str, problem_id: str, *, allow_shorter: bool = False) -> int:
    """Instant (<1s) non-blocking proof handoff to the background submitter daemon."""
    cfg.paths.ensure_runtime_dirs()
    w = normalize_worker_id(worker, allow_empty=False)
    w_dir = worker_dir_name(w)
    pid = validate_problem_id(problem_id)
    surface_unread_notices(cfg, w)

    w_oma = cfg.paths.worker_oma(w)
    src_proof = ensure_contained_path(
        w_oma / "proofs" / f"{pid}.lean",
        w_oma / "proofs",
        allow_missing=True,
    )
    if is_link_or_junction(src_proof):
        print(f"HANDOFF_REFUSED: symlink/junction refused for proof file: {src_proof}", file=sys.stderr)
        return 2
    if src_proof.suffix.lower() != ".lean" or not src_proof.is_file():
        print(f"ERROR: Proof file not found: {src_proof}", file=sys.stderr)
        return 2

    # 0. Configured max_proof_bytes cap
    ok_sz, sz_msg = check_max_proof_bytes(cfg, w_oma, src_proof)
    if not ok_sz:
        print(f"HANDOFF_REFUSED: {pid} — {sz_msg}.", file=sys.stderr)
        return 2

    # 0b. Foreign-claim guard (refuse handing off a target or ancestor locked by another worker)
    foreign = _find_foreign_claim_conflicts(cfg, w, [pid])
    if foreign:
        details = "; ".join(f"{it_id} (lock on {anc} held by worker '{owner}')" for it_id, anc, owner in foreign)
        print(f"HANDOFF_REFUSED: foreign claim conflict for worker '{w}' — {details}.", file=sys.stderr)
        return 3

    # 1. Local upstream/main & full sibling batch/handoff dedup guards
    if not allow_shorter:
        merged = check_local_upstream_merged(cfg, pid)
        if merged:
            release_problem(cfg, w, pid)
            print(f"HANDOFF_REFUSED: {pid} — {merged}. Pass --allow-shorter only for shorter replacements.")
            return 4

        sib_hit = find_sibling_batch_hit(cfg, pid)
        if sib_hit:
            release_problem(cfg, w, pid)
            print(f"HANDOFF_REFUSED: {pid} is ALREADY in {sib_hit}.")
            return 3

    # 2. 0.3s upstream lint.py gate
    lrc, lout = _call_run_upstream_lint(cfg, w_oma, src_proof)
    if lrc != 0:
        if lout:
            print(lout)
        print(f"HANDOFF_REFUSED: tools/lint.py failed for {pid} (exit {lrc}). Fix lint errors first.")
        return lrc

    # 3. Sync prerequisites & prebuilt .oleans atomically to idle submitter checkouts (busy ones sync on verify)
    if not _sync_prereqs_to_submitters(cfg, w, pid, defer_busy=True):
        print(
            f"HANDOFF_DEFERRED: {pid} — prerequisite sync/index-track failed (checkout lock busy or git error). Retry shortly.",
            file=sys.stderr,
        )
        return 75

    # 4. Stage atomic handoff bundle (.lean atomically first, compute SHA-256 of staged file, commit JSON, THEN unlink lease!)
    epoch = int(time.time())
    tag = f"{epoch}_{os.getpid()}_{uuid.uuid4().hex[:6]}_{w_dir}_{pid}"
    dst_stage = cfg.paths.handoff_pending / f"{tag}.lean"
    final_json = cfg.paths.handoff_pending / f"{tag}.json"
    handoff_committed = False
    try:
        atomic_write_bytes(dst_stage, src_proof.read_bytes())
        sha = _sha256_file(dst_stage)

        lease_file = w_oma / ".oma" / "leases" / lease_target_id(pid)
        lease_uuid = ""
        if lease_file.is_file():
            lease_uuid = _sanitize_lease_token(lease_file.read_text(encoding="utf-8", errors="replace"))

        attr_meta = _worker_attribution_meta(cfg, w)
        meta = {
            "bundle_type": "single",
            "problem": pid,
            "worker": w_dir,
            "solver": w,
            "handoff_utc": utc_now_iso(),
            "sha256": sha,
            "proof_bytes": dst_stage.stat().st_size,
            "lease": lease_uuid,
            "allow_shorter": bool(allow_shorter),
            "proof_stage": dst_stage.name,  # Relative filename (portable across Windows/WSL2!)
            **attr_meta,
        }
        atomic_write_text(final_json, json.dumps(meta, indent=2) + "\n")
        handoff_committed = True
    finally:
        if not handoff_committed:
            _unlink_with_retry(dst_stage, fallback_empty=False)

    # Unlink worker lease file ONLY AFTER final_json is safely committed on disk!
    if lease_uuid and lease_file.is_file():
        lease_file.unlink(missing_ok=True)

    # 5. Release local claim lock (handoff directory now prevents duplicate claims)
    release_problem(cfg, w, pid)

    hbs = read_submitter_heartbeats(cfg)
    online = [h for h in hbs.values() if h["alive"]]
    if online:
        best = min(online, key=lambda h: h["age_sec"])
        daemon_status = f"daemon=ONLINE ({best['name']} hb {best['age_sec']:.0f}s ago, state={best['state']})"
    else:
        daemon_status = "daemon=offline (start `lts-fleet submitter`)"

    log_event(cfg, w, "handoff", problem=pid, sha256=sha[:12], bytes=meta["proof_bytes"], **attr_meta)
    # Defer rescue resolution until submitter verification accepts the proof into handoff/done/
    print(f"HANDED_OFF: {pid} (sha256={sha[:12]}..., {meta['proof_bytes']} B) -> submitter [{daemon_status}]")
    print("Move immediately to your next target!")
    return 0


def _append_result(cfg: FleetConfig, obj: dict[str, Any]) -> None:
    append_jsonl_locked(
        cfg.paths.handoff_results,
        obj,
        max_bytes=_RESULTS_ROTATE_BYTES,
        backups=1,
    )


def _maybe_rotate_daemon_log(
    cfg: FleetConfig,
    safe_sub: str,
    *,
    max_bytes: int = _DAEMON_LOG_ROTATE_BYTES,
) -> bool:
    """Copy-truncate an oversized live submitter daemon log safely without breaking open handles."""
    if max_bytes <= 0:
        return False
    if is_link_or_junction(cfg.paths.logs_dir) or is_link_or_junction(cfg.paths.daemon_logs_dir):
        return False
    log_path = cfg.paths.daemon_logs_dir / f"{safe_sub}.log"
    backup_path = log_path.with_name(f"{log_path.name}.1")
    if is_link_or_junction(log_path) or is_link_or_junction(backup_path):
        return False
    try:
        if not log_path.is_file() or log_path.stat().st_size <= max_bytes:
            return False
    except OSError:
        return False

    if sys.platform == "win32":
        rec_p = cfg.paths.daemons_dir / f"{safe_sub}.json"
        if rec_p.is_file() and not is_link_or_junction(rec_p):
            try:
                rec_meta = json.loads(rec_p.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError, TypeError):
                rec_meta = None
            if isinstance(rec_meta, dict) and rec_meta.get("pid"):
                if lock_owner_is_alive(rec_meta) and not bool(rec_meta.get("log_append_safe", False)):
                    return False

    lock_path = log_path.with_name(f"{log_path.name}.rotate.lock")
    with file_lock(lock_path, timeout_sec=1.0, nonblocking=True) as have_lock:
        if not have_lock:
            return False
        if is_link_or_junction(log_path) or is_link_or_junction(backup_path):
            return False
        tmp_path = log_path.with_name(f"{log_path.name}.1.{os.getpid()}.tmp")
        try:
            st = log_path.stat()
            if st.st_size <= max_bytes:
                return False
            try:
                sys.stdout.flush()
            except Exception:
                pass
            try:
                sys.stderr.flush()
            except Exception:
                pass
            with log_path.open("rb") as src, tmp_path.open("wb") as dst:
                for chunk in iter(lambda: src.read(65536), b""):
                    dst.write(chunk)
                dst.flush()
                try:
                    os.fsync(dst.fileno())
                except OSError:
                    pass
            replace_with_retry(tmp_path, backup_path)
            with log_path.open("r+b") as fh:
                fh.truncate(0)
                fh.seek(0)
                fh.flush()
                if sys.platform == "win32":
                    for stream in (sys.stdout, sys.stderr):
                        try:
                            sfd = stream.fileno()
                            if os.path.sameopenfile(fh.fileno(), sfd):
                                os.lseek(sfd, 0, os.SEEK_SET)
                        except (AttributeError, OSError, io.UnsupportedOperation, ValueError):
                            continue
            return True
        except OSError:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return False


def _record_bundle_completed_counter(cfg: FleetConfig, *, delta: int = 1) -> None:
    """Best-effort monotonic increment of `bundles_completed_total` for Blind Step-Back Critic."""
    try:
        from .overseer import increment_critic_counters

        increment_critic_counters(cfg, bundles_delta=delta)
    except Exception:
        pass


def _try_resolve_rescue(
    cfg: FleetConfig,
    problem_id: str,
    *,
    status: str = "solved",
    worker: str = "",
) -> None:
    """Best-effort, non-fatal transition of an open/claimed rescue bundle."""
    try:
        from .rescue import resolve_rescue_bundle

        clean_pid = clean_problem_id(problem_id)
        if not clean_pid:
            return
        norm_w = ""
        if worker:
            try:
                norm_w = normalize_worker_id(worker, allow_empty=True)
            except ValueError:
                norm_w = ""
        resolve_rescue_bundle(cfg, clean_pid, status=status, worker=norm_w)
    except Exception as exc:
        err_msg = f"{type(exc).__name__}: {exc}"[:200]
        print(f"[warn] rescue resolve failed for {problem_id} (status={status}): {err_msg}", file=sys.stderr, flush=True)
        try:
            log_event(
                cfg,
                "fleet",
                "rescue_resolve_warn",
                touch_hb=False,
                problem=clean_problem_id(problem_id) or str(problem_id)[:80],
                status=status,
                error=err_msg,
            )
        except Exception:
            pass


def _resolve_lint_base(cfg: FleetConfig, oma_dir: Path) -> str:
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    return (
        resolve_upstream_sha(cfg.paths.oma_root, git_bin=git_bin)
        or resolve_upstream_sha(oma_dir, git_bin=git_bin)
    )


def _call_run_upstream_lint(
    cfg: FleetConfig,
    oma_dir: Path,
    target_file: Path,
    *,
    lint_base: str | None = None,
) -> tuple[int, str]:
    """Call `run_upstream_lint`, forwarding `lint_base` when supported by its signature."""
    if lint_base is not None:
        try:
            params = inspect.signature(run_upstream_lint).parameters
            if "lint_base" in params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            ):
                return run_upstream_lint(cfg, oma_dir, target_file, lint_base=lint_base)
        except (TypeError, ValueError):
            pass
    return run_upstream_lint(cfg, oma_dir, target_file)


def _record_done_index_many(cfg: FleetConfig, problem_ids: list[str]) -> bool:
    valid_ids: list[str] = []
    seen: set[str] = set()
    for raw in problem_ids:
        try:
            safe_pid = validate_problem_id(raw)
        except ValueError:
            continue
        if safe_pid not in seen:
            seen.add(safe_pid)
            valid_ids.append(safe_pid)
    if not valid_ids:
        return True
    last_err = ""
    for attempt in range(3):
        try:
            ok, _added = append_done_index_ids(cfg, valid_ids, timeout_sec=10.0)
            if ok:
                return True
            last_err = "append_done_index_ids returned False"
        except OSError as exc:
            last_err = f"{type(exc).__name__}: {exc}"[:200]
        if attempt + 1 < 3:
            time.sleep(0.25 * (attempt + 1))
    print(
        f"[warn] failed to record done_index.txt for {valid_ids[:10]} after 3 attempts: {last_err}",
        file=sys.stderr,
        flush=True,
    )
    try:
        log_event(
            cfg,
            "fleet",
            "done_index_record_warn",
            touch_hb=False,
            ids=valid_ids[:20],
            error=last_err,
        )
    except Exception:
        pass
    return False


def _record_done_index(cfg: FleetConfig, problem_id: str) -> bool:
    return _record_done_index_many(cfg, [problem_id])


def _acquire_send_lock(cfg: FleetConfig, sub_name: str, stale_sec: int = 720) -> str | None:
    """Acquire `claims/send.lock` with serialized stale reaping; never steals from a live PID."""
    del stale_sec  # Live owners are never forcibly evicted solely on age.
    sl = cfg.paths.send_lock
    sl.parent.mkdir(parents=True, exist_ok=True)

    def _is_stale(lp: Path) -> bool:
        try:
            st = lp.stat()
            raw = lp.read_text(encoding="utf-8", errors="replace").strip()
        except FileNotFoundError:
            return True
        except OSError:
            return False
        age = time.time() - st.st_mtime
        if not raw or not raw.startswith("{"):
            return age > _LOCK_WRITE_GRACE_SEC
        try:
            meta = json.loads(raw)
        except (json.JSONDecodeError, ValueError, TypeError):
            return age > _LOCK_WRITE_GRACE_SEC
        if not isinstance(meta, dict):
            return age > _LOCK_WRITE_GRACE_SEC
        if meta.get("pid"):
            return not lock_owner_is_alive(meta, require_verified_identity=True)
        return age > _LOCK_WRITE_GRACE_SEC

    token = uuid.uuid4().hex
    payload = (
        json.dumps(
            {
                "sub": sub_name,
                "pid": os.getpid(),
                "boot_id": host_boot_id(),
                "proc_start": process_start_id(os.getpid()),
                "token": token,
                "ts": time.time(),
            }
        )
        + "\n"
    )
    fd = acquire_reapable_lock(
        sl,
        payload=payload,
        is_stale_fn=_is_stale,
        timeout_sec=0.0,
    )
    if fd is None:
        return None
    try:
        os.close(fd)
    except OSError:
        pass
    return token


def _release_send_lock(cfg: FleetConfig, token: str | None) -> None:
    if not token:
        return
    release_reapable_lock(
        cfg.paths.send_lock,
        expected_token=token,
        owner_pid=os.getpid(),
    )


def _cleanup_dead_batch_locks(sub_oma: Path, *, after_kill: bool = False) -> list[str]:
    """Remove dead-PID (or post-kill) `.oma/batch/lock` and `.oma/batch/send.lock` directories."""
    if not after_kill:
        return clean_stale_batch_locks(sub_oma, stale_sec=_BATCH_STALE_LOCK_SEC)
    # Only called after tearing down our owned child process tree under send.lock + checkout_sync_lock;
    # bypass bare-PID collision checks (Git Bash MSYS2 PIDs can collide with unrelated live Win32 PIDs).
    dot_oma = sub_oma / ".oma"
    bdir = dot_oma / "batch"
    if (
        is_link_or_junction(sub_oma)
        or is_link_or_junction(dot_oma)
        or is_link_or_junction(bdir)
        or not bdir.is_dir()
    ):
        return []
    cleaned: list[str] = []
    for lname in ("lock", "send.lock"):
        ldir = bdir / lname
        if is_link_or_junction(ldir) or not ldir.is_dir():
            continue
        _rmtree_nofollow(ldir)
        if not ldir.exists():
            cleaned.append(f".oma/batch/{lname}")
    return cleaned


_TARGET_GIT_LOCK_RELS: tuple[str, ...] = (
    "index.lock",
    "HEAD.lock",
    "config.lock",
    "COMMIT_EDITMSG.lock",
    "MERGE_HEAD.lock",
    "AUTO_MERGE.lock",
    "shallow.lock",
    "info/sparse-checkout.lock",
    "info/exclude.lock",
)


def _clean_target_git_locks_confined(
    repo_dir: Path,
    *,
    boundary_root: Path | None = None,
    stale_sec: float = _GIT_STALE_LOCK_MIN_SEC,
) -> list[str]:
    """Remove stale Git lock files strictly inside `repo_dir`'s own git dir (never sibling worktrees)."""
    eff_stale = max(_GIT_STALE_LOCK_MIN_SEC, float(stale_sec))
    gdir = resolve_git_dir_confined(repo_dir, boundary_root=boundary_root)
    if gdir is None or is_link_or_junction(gdir):
        return []
    cdir = _resolve_git_common_dir_confined(gdir, boundary_root=boundary_root)
    try:
        gdir_res = gdir.resolve()
        bound_res = boundary_root.resolve() if boundary_root is not None else None
    except (OSError, RuntimeError):
        return []
    if bound_res is not None and not gdir_res.is_relative_to(bound_res):
        return []

    rel_list = list(_TARGET_GIT_LOCK_RELS)
    is_shared_common = cdir is not None and cdir != gdir
    if not is_shared_common:
        rel_list.append("packed-refs.lock")
        if not (gdir / "packed-refs.lock").exists():
            rel_list.append("packed-refs.new")

    now = time.time()
    cleaned: list[str] = []
    for rel in rel_list:
        cand = gdir / rel
        if is_link_or_junction(cand):
            continue
        cur = gdir
        bad_part = False
        for part in Path(rel).parts:
            cur = cur / part
            if is_link_or_junction(cur):
                bad_part = True
                break
        if bad_part:
            continue
        try:
            st = os.lstat(cand)
            cand_res = cand.resolve()
        except (OSError, RuntimeError):
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if not cand_res.is_relative_to(gdir_res):
            continue
        if bound_res is not None and not cand_res.is_relative_to(bound_res):
            continue

        owner_checked = False
        is_stale = False
        if 0 < st.st_size < 4096:
            try:
                raw = cand.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                raw = ""
            if raw.startswith("{"):
                try:
                    meta = json.loads(raw, parse_constant=reject_json_constant)
                except (json.JSONDecodeError, ValueError, TypeError):
                    meta = None
                if isinstance(meta, dict) and meta.get("pid") is not None:
                    owner_checked = True
                    is_stale = not lock_owner_is_alive(meta)
            elif raw.isascii() and raw.isdigit():
                pid_val = int(raw)
                if pid_val > 0:
                    owner_checked = True
                    is_stale = not pid_is_alive(pid_val)
        if not owner_checked:
            is_stale = (now - st.st_mtime) > eff_stale
        if not is_stale or is_link_or_junction(cand):
            continue
        try:
            st2 = os.lstat(cand)
        except OSError:
            continue
        if (st2.st_ino, st2.st_mtime_ns) != (st.st_ino, st.st_mtime_ns):
            continue
        try:
            cand.unlink(missing_ok=True)
            cleaned.append(cand_res.relative_to(gdir_res).as_posix())
        except OSError:
            continue
    return cleaned


def _cleanup_stale_git_and_batch_locks(
    cfg: FleetConfig,
    sub_oma: Path,
    *,
    holds_sub_checkout_lock: bool = False,
    include_oma_root: bool = True,
) -> list[str]:
    """Remove dead-PID `.oma/batch` locks and target-checkout stale Git locks safely."""
    cleaned = _cleanup_dead_batch_locks(sub_oma, after_kill=False)
    repos: list[tuple[Path, bool]] = [(sub_oma, holds_sub_checkout_lock)]
    if include_oma_root:
        repos.insert(0, (cfg.paths.oma_root, False))
    seen_repos: set[Path] = set()
    for repo, holds_lock in repos:
        if is_link_or_junction(repo) or not repo.is_dir():
            continue
        try:
            repo_res = repo.resolve()
        except (OSError, RuntimeError):
            continue
        if repo_res in seen_repos:
            continue
        seen_repos.add(repo_res)
        if holds_lock:
            for rel in _clean_target_git_locks_confined(
                repo,
                boundary_root=cfg.paths.root,
                stale_sec=_GIT_STALE_LOCK_MIN_SEC,
            ):
                if rel not in cleaned:
                    cleaned.append(rel)
        else:
            with file_lock(checkout_sync_lock_path(cfg, repo), nonblocking=True) as have_lock:
                if not have_lock:
                    continue
                for rel in _clean_target_git_locks_confined(
                    repo,
                    boundary_root=cfg.paths.root,
                    stale_sec=_GIT_STALE_LOCK_MIN_SEC,
                ):
                    if rel not in cleaned:
                        cleaned.append(rel)
    return cleaned


def _is_remote_unavailable(exit_code: int, output: str) -> bool:
    """Return True when a remote offload backend reports temporary unavailability (`REMOTE_UNAVAILABLE` / exit 75)."""
    if exit_code == 75:
        return True
    return "REMOTE_UNAVAILABLE" in (output or "")


def _is_transient_verify_error(exit_code: int, output: str) -> bool:
    """Classify transient runtime/network/glibc-NPTL verification failures safe to retry in-place."""
    if exit_code == 0 or _is_remote_unavailable(exit_code, output):
        return False
    if exit_code in (134, -6):
        return True
    txt = output or ""
    return bool(_TRANSIENT_VERIFY_ERROR_RE.search(txt) or _SOFT_TRANSIENT_VERIFY_ERROR_RE.search(txt))


def _verify_with_inplace_retries(
    backend: Any,
    req: VerifyRequest,
    *,
    batch_dir: Path | None = None,
    sub_oma: Path | None = None,
    cfg: FleetConfig | None = None,
    holds_checkout_lock: bool = False,
    max_retries: int = _MAX_INPLACE_VERIFY_RETRIES,
    base_backoff_sec: float = 2.0,
    on_retry: Any = None,
) -> VerifyResult:
    """Run `backend.verify(req)` with bounded in-place retries and exponential backoff."""
    attempt = 0
    while True:
        if batch_dir is not None and not req.check_only:
            normalize_batch_tsv_crlf(batch_dir, cfg=cfg, holds_checkout_lock=holds_checkout_lock)
        vres = backend.verify(req)
        if vres.exit_code == 0 or _is_remote_unavailable(vres.exit_code, vres.output):
            return vres
        txt = vres.output or ""
        is_soft = bool(_SOFT_TRANSIENT_VERIFY_ERROR_RE.search(txt))
        is_hard = (not is_soft) and (
            (vres.exit_code in (134, -6)) or bool(_TRANSIENT_VERIFY_ERROR_RE.search(txt))
        )
        eff_cap = max_retries if is_hard else (min(1, max_retries) if is_soft else 0)
        if attempt < eff_cap:
            attempt += 1
            if sub_oma is not None:
                _cleanup_dead_batch_locks(sub_oma, after_kill=False)
            delay = min(16.0, base_backoff_sec * (2 ** (attempt - 1)))
            if callable(on_retry):
                on_retry(attempt, eff_cap, delay, vres)
            time.sleep(delay)
            continue
        return vres


def _transfer_batch_already_injected(oma_dir: Path, tb: dict[str, Any]) -> bool:
    """Return True when every blob and queue row in `tb` is already materialized locally."""
    blobs = tb.get("blobs")
    raw_rows = tb.get("queue_rows") if tb.get("queue_rows") is not None else tb.get("queue_lines")
    if not isinstance(blobs, dict) and not isinstance(raw_rows, list):
        return False
    blob_items = blobs.items() if isinstance(blobs, dict) else []
    row_items = raw_rows if isinstance(raw_rows, list) else []
    if not blob_items and not row_items:
        return False

    batch_dir = oma_dir / ".oma" / "batch"
    files_dir = batch_dir / "files"
    git_common = _resolve_git_common_dir(oma_dir) if (oma_dir / ".git").exists() else None

    for sha_key, b64_val in blob_items:
        sha = str(sha_key).strip().lower()
        if not _HEX_BLOB_RE.fullmatch(sha) or not isinstance(b64_val, str):
            return False
        bf = files_dir / sha
        if is_link_or_junction(files_dir) or is_link_or_junction(bf) or not bf.is_file():
            return False
        try:
            raw_b = bf.read_bytes()
        except OSError:
            return False
        if len(sha) == 40 and _git_blob_sha1(raw_b) != sha:
            return False
        if git_common is not None:
            obj_p = git_common / "objects" / sha[:2] / sha[2:]
            if is_link_or_junction(obj_p) or not obj_p.is_file():
                return False

    if row_items:
        q_path = batch_dir / "queue.tsv"
        if is_link_or_junction(q_path) or not q_path.is_file():
            return False
        try:
            existing_keys = {
                _queue_row_dedup_key(ln)
                for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip()
            }
        except OSError:
            return False
        for row in row_items:
            if not isinstance(row, str):
                return False
            key = _queue_row_dedup_key(row)
            if key is None or key not in existing_keys:
                return False
    return True


def _maybe_inject_transfer_batch(
    cfg: FleetConfig,
    sub_oma: Path,
    vres: Any,
    *,
    expected_problem_id: str = "",
    allowed_rel_paths: set[str] | None = None,
    validate_only: bool = False,
) -> tuple[bool, str]:
    """Inject remote offload `VerifyResult.transfer_batch` blobs into the local warm git object store."""
    tb = getattr(vres, "transfer_batch", None)
    if not isinstance(tb, dict) or not tb:
        return True, ""
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    try:
        eff_problem_id = validate_problem_id(expected_problem_id) if expected_problem_id else ""
        eff_allowed: set[str] | None = None
        if allowed_rel_paths is not None:
            eff_allowed = {str(p).replace("\\", "/") for p in allowed_rel_paths if str(p).strip()}
        elif eff_problem_id:
            eff_allowed = {f"proofs/{eff_problem_id}.lean", f"reductions/{eff_problem_id}.lean"}

        # Defense-in-depth row validation before invoking inject_transfer_batch_blobs
        raw_rows = tb.get("queue_rows") if tb.get("queue_rows") is not None else tb.get("queue_lines")
        if raw_rows is not None:
            if not isinstance(raw_rows, list):
                raise ValueError(f"transfer_batch['queue_rows'] must be a list, got {type(raw_rows).__name__}")
            if eff_allowed is not None:
                for idx, row in enumerate(raw_rows):
                    if not isinstance(row, str) or "\r" in row or "\n" in row or "\x00" in row:
                        raise ValueError(f"transfer_batch queue_rows[{idx}] is invalid.")
                    cols = row.split("\t")
                    if len(cols) != 5:
                        raise ValueError(
                            f"transfer_batch queue_rows[{idx}] must have exactly 5 columns (got {len(cols)})."
                        )
                    rel_path = cols[1].replace("\\", "/")
                    if rel_path not in eff_allowed:
                        raise ValueError(
                            f"transfer_batch queue_rows[{idx}] path {rel_path!r} is not in allowed paths {sorted(eff_allowed)}."
                        )

        if validate_only or tb.get("_injected") is True:
            return True, ""

        batch_dir = sub_oma / ".oma" / "batch"
        guard_path = batch_dir / "lock.guard"
        with file_lock(guard_path, timeout_sec=10.0) as have_lock:
            if not have_lock:
                return False, "Timed out waiting for .oma/batch/lock.guard"
            if _oma_batch_lock_is_live(batch_dir / "lock"):
                return False, "another tools/oma.sh in this clone is using the batch"
            if _transfer_batch_already_injected(sub_oma, tb):
                return True, ""

            inject_transfer_batch_blobs(
                sub_oma,
                tb,
                git_bin=git_bin,
                expected_problem_id=eff_problem_id,
                allowed_rel_paths=eff_allowed,
                holds_batch_lock=True,
            )

            q_path = batch_dir / "queue.tsv"
            if q_path.is_file() and not is_link_or_junction(q_path):
                try:
                    raw_lines = [
                        ln.rstrip("\r\n")
                        for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines()
                        if ln.strip()
                    ]
                    deduped = _dedup_queue_tsv_lines(raw_lines)
                    if deduped != raw_lines:
                        atomic_write_bytes(q_path, ("\n".join(deduped) + "\n").encode("utf-8"))
                except OSError:
                    pass
            if isinstance(raw_rows, list):
                beats_dir = batch_dir / "beats"
                for row in raw_rows:
                    if not isinstance(row, str):
                        continue
                    cols = row.split("\t")
                    if len(cols) == 5:
                        b_epoch = cols[0].strip() if cols[0].strip().isdigit() else str(int(time.time()))
                        b_lease = _sanitize_lease_token(cols[4])
                        if b_lease and b_lease.lower() != "none" and _is_safe_lease_filename(b_lease):
                            try:
                                beats_dir.mkdir(parents=True, exist_ok=True)
                                if not is_link_or_junction(beats_dir) and not is_link_or_junction(beats_dir / b_lease):
                                    atomic_write_text(beats_dir / b_lease, b_epoch + "\n")
                            except OSError:
                                pass
        return True, ""
    except Exception as exc:
        return False, str(exc)


# ---------- 8-hour exact-SHA256 verification cache (live atomic_multi + --verify-only) ----------


def _git_blob_sha1(data: bytes) -> str:
    header = f"blob {len(data)}\x00".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def _normalize_hash_spec(val: Any) -> Any:
    if val is None:
        return []
    if isinstance(val, dict):
        return [[str(k), str(v)] for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))]
    if isinstance(val, (list, tuple)):
        out: list[Any] = []
        for entry in val:
            if isinstance(entry, (list, tuple)) and len(entry) == 2:
                out.append([str(entry[0]), str(entry[1])])
            else:
                out.append(str(entry))
        return out
    return [str(val)]


def _fc_module_to_rel_path(module_name: str) -> Path | None:
    """Map a `FormalConjectures.*` Lean module name to a safe relative `.lean` path."""
    rel = _module_to_rel_path(module_name, ".lean")
    if len(rel.parts) < 2 or rel.parts[0] != "FormalConjectures":
        return None
    return rel


def _resolve_git_head_sha(repo_dir: Path, *, git_bin: str = "git") -> str:
    """Return `HEAD` commit SHA for `repo_dir` when `.git` exists (with offline `.git/HEAD` fallback)."""
    dot_git = repo_dir / ".git"
    if not dot_git.exists():
        return ""
    try:
        res = run_managed_subprocess(
            [git_bin, "-C", str(repo_dir), "rev-parse", "HEAD"],
            timeout=5,
        )
        if res.returncode == 0:
            sha = res.stdout.strip()
            if sha:
                return sha
    except Exception:
        pass
    try:
        git_dir = dot_git
        if dot_git.is_file():
            first = dot_git.read_text(encoding="utf-8", errors="replace").strip()
            if first.lower().startswith("gitdir:"):
                raw_gd = first.split(":", 1)[1].strip()
                gd = Path(raw_gd)
                git_dir = gd if gd.is_absolute() else (repo_dir / gd).resolve()
        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            return ""
        head_txt = head_file.read_text(encoding="utf-8", errors="replace").strip()
        if head_txt.startswith("ref:"):
            ref_rel = head_txt.split(":", 1)[1].strip()
            ref_file = git_dir / ref_rel
            if ref_file.is_file():
                val = ref_file.read_text(encoding="utf-8", errors="replace").strip()
                if val:
                    return val
            commondir_f = git_dir / "commondir"
            if commondir_f.is_file():
                cd_raw = commondir_f.read_text(encoding="utf-8", errors="replace").strip()
                cd = Path(cd_raw)
                cd = cd if cd.is_absolute() else (git_dir / cd).resolve()
                ref_file = cd / ref_rel
                if ref_file.is_file():
                    val = ref_file.read_text(encoding="utf-8", errors="replace").strip()
                    if val:
                        return val
        return head_txt
    except OSError:
        return ""


_VERIFY_SCOPE_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "provider",
        "mode",
        "toolchain",
        "toolchain_sha256",
        "remote_toolchain",
        "remote_fc_dir",
        "remote_oma_dir",
        "remote_oma_sandbox",
        "oma_sandbox",
        "sandbox",
        "host",
        "port",
        "user",
        "url",
        "base_url",
        "endpoint",
        "env_hash",
        "remote_checkout_sha",
        "remote_env_hash",
        "lean_version",
        "max_proof_bytes",
        "memory_mb",
        "rss_cap_mb",
        "node_id",
        "id",
    }
)


def _filter_verify_scope_cfg(raw: Any) -> Any:
    """Keep only verification-affecting keys from backend config (ignore tuning/retry/tag knobs)."""
    if isinstance(raw, dict):
        out: dict[str, Any] = {}
        for k, v in raw.items():
            ks = str(k)
            if ks in ("options", "node_cfg", "node_meta"):
                filt = _filter_verify_scope_cfg(v)
                if filt:
                    out[ks] = filt
            elif ks == "nodes" and isinstance(v, list):
                nodes_out = [_filter_verify_scope_cfg(item) for item in v if isinstance(item, dict)]
                if nodes_out:
                    out[ks] = nodes_out
            elif ks in _VERIFY_SCOPE_CONFIG_KEYS and v not in (None, ""):
                out[ks] = v
        return out
    return raw


def _verify_cache_backend_scope(cfg: FleetConfig, backend: Any) -> tuple[str, str]:
    """Return `(backend_name, scope_digest)` so verify cache entries never cross incompatible backends/toolchains."""
    b_name = str(getattr(backend, "name", "") or "").strip().lower()
    cfg_data = getattr(cfg, "data", None)
    b_cfg = cfg_data.get("backend") if isinstance(cfg_data, dict) else None
    sub_cfg = cfg_data.get("submission") if isinstance(cfg_data, dict) else None
    oma_sandbox = (
        str(sub_cfg.get("oma_sandbox") or "").strip().lower() or "auto"
        if isinstance(sub_cfg, dict)
        else "auto"
    )
    max_proof_bytes = _bounded_int_setting(cfg, "overseer", "max_proof_bytes", DEFAULT_MAX_PROOF_BYTES)
    scope_obj: dict[str, Any] = {
        "name": b_name,
        "config": _filter_verify_scope_cfg(b_cfg) if isinstance(b_cfg, dict) else {},
        "oma_sandbox": oma_sandbox,
        "max_proof_bytes": max_proof_bytes,
    }
    for attr in (
        "toolchain",
        "remote_toolchain",
        "toolchain_sha256",
        "node_id",
        "remote_fc_dir",
        "remote_oma_dir",
        "remote_oma_sandbox",
        "remote_checkout_sha",
        "remote_env_hash",
        "base_url",
        "host",
    ):
        val = getattr(backend, attr, None)
        if isinstance(val, str) and val.strip():
            scope_obj[attr] = val.strip()
    node_cfg = getattr(backend, "node_cfg", None)
    if isinstance(node_cfg, dict):
        safe_node_meta = {
            k: str(node_cfg[k]).strip()
            for k in (
                "id",
                "host",
                "port",
                "user",
                "url",
                "base_url",
                "remote_fc_dir",
                "remote_oma_dir",
                "remote_oma_sandbox",
                "toolchain",
                "toolchain_sha256",
                "env_hash",
            )
            if node_cfg.get(k) not in (None, "")
        }
        if safe_node_meta:
            scope_obj["node_meta"] = safe_node_meta
    digest = hashlib.sha256(
        json.dumps(scope_obj, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return b_name, digest


def _hybrid_verify_node_allows_verify(entry: Any) -> bool:
    tags = getattr(entry, "tags", ()) or ()
    is_remote = bool(getattr(entry, "is_remote", getattr(entry, "transport", "local") != "local"))
    if is_remote:
        return "verify" in tags
    return ("verify" in tags) or ("default" in tags) or (not tags)


def _backend_offline_check_only_verify(backend: Any) -> bool:
    """Return True if `backend` should use offline `check_only` verify (respecting Hybrid verify tags)."""
    b_name = str(getattr(backend, "name", "local") or "local").strip().lower()
    if b_name == "local":
        return False
    if b_name == "hybrid":
        nodes = getattr(backend, "_nodes", None)
        if isinstance(nodes, (list, tuple)):
            return any(
                str(getattr(n, "transport", "local") or "local").strip().lower() != "local"
                and _hybrid_verify_node_allows_verify(n)
                for n in nodes
            )
    return bool(getattr(backend, "offline_check_only_verify", False))


def _backend_has_local_verify_capability(backend: Any) -> bool:
    """Return True if `backend` can execute local Lean verification (including hybrid/fallback_local)."""
    b_name = str(getattr(backend, "name", "local") or "local").strip().lower()
    if b_name == "local":
        return True
    if bool(getattr(backend, "fallback_local", False)):
        return True
    if b_name == "hybrid":
        nodes = getattr(backend, "_nodes", None)
        if isinstance(nodes, (list, tuple)):
            return any(
                str(getattr(n, "transport", "local") or "local").strip().lower() == "local"
                and _hybrid_verify_node_allows_verify(n)
                for n in nodes
            )
    return False


class _SyntheticLocalScopeBackend:
    name = "local"


_SYNTHETIC_LOCAL_SCOPE_BACKEND = _SyntheticLocalScopeBackend()


def _is_remote_verify_result(vres: Any) -> bool:
    """Return True when `vres` executed on a remote backend rather than locally."""
    b_name = str(getattr(vres, "backend_name", "") or "").strip().lower()
    if not b_name or b_name == "local":
        return False
    if b_name == "hybrid":
        node_id = str(getattr(vres, "node_id", "") or "").strip().lower()
        if node_id == "local":
            return False
    return True


def _verify_cache_scopes_for_backend(cfg: FleetConfig, backend: Any) -> list[tuple[str, str]]:
    """Return candidate `(backend_name, scope_digest)` pairs for cache lookup (handles Hybrid child nodes & fallback_local)."""
    b_name, b_scope = _verify_cache_backend_scope(cfg, backend)
    scopes: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    if b_name != "hybrid":
        scopes.append((b_name, b_scope))
        seen.add((b_name, b_scope))
        if b_name != "local" and bool(getattr(backend, "fallback_local", False)):
            loc_pair = _verify_cache_backend_scope(cfg, _SYNTHETIC_LOCAL_SCOPE_BACKEND)
            if loc_pair not in seen:
                seen.add(loc_pair)
                scopes.append(loc_pair)
        return scopes
    nodes = getattr(backend, "_nodes", None)
    if isinstance(nodes, (list, tuple)):
        for n in nodes:
            if not _hybrid_verify_node_allows_verify(n):
                continue
            child_be = getattr(n, "backend", None)
            if child_be is not None:
                c_pair = _verify_cache_backend_scope(cfg, child_be)
                if c_pair not in seen:
                    seen.add(c_pair)
                    scopes.append(c_pair)
    if bool(getattr(backend, "fallback_local", False)):
        loc_pair = _verify_cache_backend_scope(cfg, _SYNTHETIC_LOCAL_SCOPE_BACKEND)
        if loc_pair not in seen:
            seen.add(loc_pair)
            scopes.append(loc_pair)
    if (b_name, b_scope) not in seen:
        scopes.append((b_name, b_scope))
    return scopes


def _verify_cache_save_scope(
    cfg: FleetConfig,
    backend: Any,
    vres: Any,
) -> tuple[str, str] | None:
    """Return `(backend_name, scope_digest)` matching the backend/node that actually executed `vres`."""
    cache_backend_name, cache_backend_scope = _verify_cache_backend_scope(cfg, backend)
    vres_backend = str(getattr(vres, "backend_name", "") or "").strip().lower()
    vres_node = str(getattr(vres, "node_id", "") or "").strip()
    vres_fallback_from = str(getattr(vres, "fallback_from", "") or "").strip().lower()
    is_local_fallback = (
        vres_backend == "local"
        and (not vres_node or vres_node == "local")
        and (
            (bool(vres_fallback_from) and (not cache_backend_name or vres_fallback_from == cache_backend_name))
            or bool(getattr(backend, "fallback_local", False))
        )
    )
    if cache_backend_name == "hybrid":
        nodes = getattr(backend, "_nodes", None)
        if isinstance(nodes, (list, tuple)):
            for n in nodes:
                n_id = str(getattr(n, "node_id", "") or "").strip()
                child_be = getattr(n, "backend", None)
                if child_be is None:
                    continue
                c_name, c_scope = _verify_cache_backend_scope(cfg, child_be)
                if (not vres_node or n_id == vres_node) and (not vres_backend or c_name == vres_backend):
                    return (c_name, c_scope)
        if is_local_fallback:
            return _verify_cache_backend_scope(cfg, _SYNTHETIC_LOCAL_SCOPE_BACKEND)
        return None
    if is_local_fallback and cache_backend_name != "local":
        return _verify_cache_backend_scope(cfg, _SYNTHETIC_LOCAL_SCOPE_BACKEND)
    expected_node = str(getattr(backend, "node_id", "") or "").strip()
    if (
        (not cache_backend_name or not vres_backend or vres_backend == cache_backend_name)
        and (not expected_node or not vres_node or vres_node == expected_node)
    ):
        return (cache_backend_name, cache_backend_scope)
    return None


def _effective_earlier_item_sha(
    file_sha: str,
    earlier_hashes: list[tuple[str, str]] | tuple[tuple[str, str], ...],
) -> str:
    """Fold an earlier item's relevant dependency hashes into its effective hash."""
    if not earlier_hashes:
        return str(file_sha)
    payload = json.dumps(
        {
            "file_sha256": str(file_sha),
            "earlier_hashes": _normalize_hash_spec(earlier_hashes),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _relevant_earlier_hashes(
    item_id: str,
    item_bytes: bytes,
    earlier_items: list[
        tuple[str, str, str, str]
        | tuple[str, str, str, str, list[tuple[str, str]] | tuple[tuple[str, str], ...]]
    ],
) -> list[tuple[str, str]]:
    """Filter earlier bundle items strictly to genuine prerequisites/imports of `item_id`.

    Propagates transitive earlier-bundle dependency hashes when entries include a 5th element
    containing that item's own `earlier_hashes` (or when callers pass an effective 4th element).
    """
    if not earlier_items:
        return []
    clean_pid = clean_problem_id(item_id)
    _, reds = prerequisite_chain(clean_pid)
    reds_set = set(reds) - {clean_pid}
    stripped_txt = strip_lean_comments(item_bytes.decode("utf-8", errors="replace"))
    relevant: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for entry in earlier_items:
        e_pid, e_kind, e_rel, e_sha = entry[:4]
        e_deps = entry[4] if len(entry) >= 5 and entry[4] else ()
        clean_e = clean_problem_id(e_pid)
        if not clean_e or clean_e == clean_pid:
            continue
        is_prereq = e_kind == "reduction" and (clean_e in reds_set or clean_pid.startswith(f"{clean_e}."))
        if not is_prereq:
            rmod = lean_mod_name("R_", clean_e)
            smod = lean_mod_name("S_", clean_e)
            if re.search(
                rf"\b(?:OMAReductions\.{re.escape(rmod)}|OMAStatements\.{re.escape(smod)})\b",
                stripped_txt,
            ):
                is_prereq = True
        if is_prereq:
            eff_sha = _effective_earlier_item_sha(str(e_sha), e_deps)
            rec = (str(e_rel).replace("\\", "/"), eff_sha)
            if rec not in seen:
                seen.add(rec)
                relevant.append(rec)
    relevant.sort()
    return relevant


def _atomic_item_cache_key(
    item_id: str,
    rel_path: str,
    file_bytes: bytes,
    prereq_hashes: Any,
    earlier_hashes: Any,
    *,
    backend_name: str = "",
    backend_scope: str = "",
) -> str:
    """Compute a deterministic SHA-256 verification cache key for an atomic batch item."""
    file_sha = hashlib.sha256(file_bytes).hexdigest()
    payload: dict[str, Any] = {
        "v": 4,
        "item_id": clean_problem_id(str(item_id)),
        "rel_path": str(rel_path).replace("\\", "/"),
        "file_sha256": file_sha,
        "prereq_hashes": _normalize_hash_spec(prereq_hashes),
        "earlier_hashes": _normalize_hash_spec(earlier_hashes),
    }
    if backend_name:
        payload["backend_name"] = str(backend_name).strip().lower()
    if backend_scope:
        payload["backend_scope"] = str(backend_scope).strip()
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _collect_item_prereq_hashes(
    oma_dir: Path,
    item_id: str,
    *,
    fc_dir: Path | None = None,
    file_bytes: bytes | None = None,
    git_bin: str = "git",
    cache_ctx: dict[str, Any] | None = None,
    cfg: FleetConfig | None = None,
) -> dict[str, str]:
    """Hash statement, ancestor reductions, toolchain, lint, catalog, problem metadata, and FormalConjectures deps."""
    pid = validate_problem_id(item_id)
    root_id, reds = prerequisite_chain(pid)
    hashes: dict[str, str] = {}

    eff_fc = fc_dir
    if eff_fc is None:
        sib_fc = oma_dir.parent / "formal-conjectures"
        if sib_fc.is_dir():
            eff_fc = sib_fc

    ctx_bucket: dict[str, Any] | None = None
    if cache_ctx is not None:
        bucket_key = (
            os.path.normcase(os.path.abspath(str(oma_dir))),
            os.path.normcase(os.path.abspath(str(eff_fc))) if eff_fc is not None else "",
            str(git_bin),
        )
        ctx_bucket = cache_ctx.setdefault(bucket_key, {})

    file_hash_cache: dict[str, str | None] = (
        ctx_bucket.setdefault("file_hashes", {}) if ctx_bucket is not None else {}
    )
    fc_imports_cache: dict[str, list[Path]] = (
        ctx_bucket.setdefault("fc_imports", {}) if ctx_bucket is not None else {}
    )
    anc_blob_cache: dict[str, bytes | str | None] = (
        ctx_bucket.setdefault("anc_blobs", {}) if ctx_bucket is not None else {}
    )

    def _hash_if_file(key: str, path: Path, *, use_cache: bool = False) -> None:
        if use_cache and ctx_bucket is not None:
            ck = os.path.normcase(os.path.abspath(str(path)))
            if ck in file_hash_cache:
                cached_h = file_hash_cache[ck]
                if cached_h is not None:
                    hashes[key] = cached_h
                return
            if is_link_or_junction(path) or not path.is_file():
                file_hash_cache[ck] = None
                return
            try:
                digest = _sha256_file(path)
                file_hash_cache[ck] = digest
                hashes[key] = digest
            except OSError:
                file_hash_cache[ck] = None
            return
        if is_link_or_junction(path) or not path.is_file():
            return
        try:
            hashes[key] = _sha256_file(path)
        except OSError:
            pass

    lean_texts: list[str] = []
    if file_bytes is not None:
        lean_texts.append(file_bytes.decode("utf-8", errors="replace"))
    else:
        for cand in (
            oma_dir / "reductions" / f"{pid}.lean",
            oma_dir / "proofs" / f"{pid}.lean",
            oma_dir / "statements" / f"{pid}.lean",
        ):
            if cand.is_file():
                try:
                    lean_texts.append(cand.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    pass
                break

    stmt = oma_dir / "statements" / f"{root_id}.lean"
    if stmt.is_file():
        _hash_if_file(f"statements/{root_id}.lean", stmt)
        try:
            lean_texts.append(stmt.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass

    ancestors = correction_ancestor_ids(root_id)
    if ancestors:
        anc_fallbacks: list[Path] = []
        if cfg is not None:
            oma_root = getattr(getattr(cfg, "paths", None), "oma_root", None)
            if oma_root is not None:
                anc_fallbacks.append(Path(oma_root))
        try:
            oma_res = oma_dir.resolve() if not is_unc_or_network_path(oma_dir) else oma_dir
            if oma_res.parent.parent.name == "workers":
                root_oma = oma_res.parent.parent.parent / "open-math-agents"
                if root_oma.is_dir() and not is_link_or_junction(root_oma):
                    anc_fallbacks.append(root_oma)
        except (OSError, RuntimeError):
            pass
        for anc_id in ancestors:
            anc_rel = f"statements/{anc_id}.lean"
            anc_stmt = oma_dir / "statements" / f"{anc_id}.lean"
            if is_link_or_junction(anc_stmt.parent) or is_link_or_junction(anc_stmt):
                continue
            try:
                anc_nonempty_on_disk = anc_stmt.is_file() and anc_stmt.stat().st_size > 0
            except OSError:
                anc_nonempty_on_disk = False
            if anc_nonempty_on_disk:
                _hash_if_file(anc_rel, anc_stmt)
                continue
            if ctx_bucket is not None and anc_rel in anc_blob_cache:
                anc_blob = anc_blob_cache[anc_rel]
            else:
                anc_blob = read_oma_git_blob(
                    oma_dir,
                    anc_rel,
                    git_bin=git_bin,
                    fallback_dirs=anc_fallbacks or None,
                )
                if ctx_bucket is not None:
                    anc_blob_cache[anc_rel] = anc_blob
            if anc_blob is not None:
                anc_bytes = (
                    anc_blob.encode("utf-8")
                    if isinstance(anc_blob, str)
                    else bytes(anc_blob)
                )
                hashes[anc_rel] = hashlib.sha256(anc_bytes).hexdigest()
            elif anc_stmt.is_file():
                _hash_if_file(anc_rel, anc_stmt)

    for rid in reds:
        if rid == pid:
            continue
        rf = oma_dir / "reductions" / f"{rid}.lean"
        if rf.is_file():
            _hash_if_file(f"reductions/{rid}.lean", rf)
            try:
                lean_texts.append(rf.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                pass

    if eff_fc is not None:
        _hash_if_file("fc/lean-toolchain", eff_fc / "lean-toolchain", use_cache=True)
        _hash_if_file("fc/lakefile.lean", eff_fc / "lakefile.lean", use_cache=True)
        _hash_if_file("fc/lakefile.toml", eff_fc / "lakefile.toml", use_cache=True)
        _hash_if_file("fc/lake-manifest.json", eff_fc / "lake-manifest.json", use_cache=True)
    _hash_if_file("oma/lean-toolchain", oma_dir / "lean-toolchain", use_cache=True)
    if ctx_bucket is not None and "oma_head" in ctx_bucket:
        oma_head = str(ctx_bucket["oma_head"])
    else:
        oma_head = _resolve_git_head_sha(oma_dir, git_bin=git_bin)
        if ctx_bucket is not None:
            ctx_bucket["oma_head"] = oma_head
    if oma_head:
        hashes["oma/.git/HEAD"] = oma_head
    _hash_if_file("tools/lint.py", oma_dir / "tools" / "lint.py", use_cache=True)
    _hash_if_file("tools/check.sh", oma_dir / "tools" / "check.sh", use_cache=True)
    _hash_if_file("tools/oma.sh", oma_dir / "tools" / "oma.sh", use_cache=True)
    _hash_if_file("tools/large_proofs.txt", oma_dir / "tools" / "large_proofs.txt", use_cache=True)
    _hash_if_file("data/catalog.json", oma_dir / "data" / "catalog.json", use_cache=True)
    for data_fname in (*VERIFY_ALWAYS_DATA_FILES, *VERIFY_LONGTAIL_DATA_FILES):
        _hash_if_file(f"data/{data_fname}", oma_dir / "data" / data_fname, use_cache=True)
    _hash_if_file(f"content/proposals/{root_id}.json", oma_dir / "content" / "proposals" / f"{root_id}.json")
    _hash_if_file(
        f"content/physics/problems/{root_id}.json",
        oma_dir / "content" / "physics" / "problems" / f"{root_id}.json",
    )

    if eff_fc is not None and eff_fc.is_dir():
        if ctx_bucket is not None and "fc_head" in ctx_bucket:
            fc_head = str(ctx_bucket["fc_head"])
        else:
            fc_head = _resolve_git_head_sha(eff_fc, git_bin=git_bin)
            if ctx_bucket is not None:
                ctx_bucket["fc_head"] = fc_head
        if fc_head:
            hashes["fc/.git/HEAD"] = fc_head

        pending_rels: list[Path] = []
        seen_rels: set[Path] = set()

        def _extract_fc_import_rels(raw_txt: str) -> list[Path]:
            out_rels: list[Path] = []
            stripped = strip_lean_comments(raw_txt)
            for m in _FC_IMPORT_RE.finditer(stripped):
                rel = _fc_module_to_rel_path(m.group(1))
                if rel is not None:
                    out_rels.append(rel)
            return out_rels

        def _enqueue_rel(rel: Path) -> None:
            if rel not in seen_rels:
                seen_rels.add(rel)
                pending_rels.append(rel)

        for txt in lean_texts:
            for rel in _extract_fc_import_rels(txt):
                _enqueue_rel(rel)

        cat_modules: dict[str, str]
        if ctx_bucket is not None and "catalog_modules" in ctx_bucket:
            cat_modules = ctx_bucket["catalog_modules"]
        else:
            cat_modules = {}
            for data_rel in ("catalog.json", "extra.json", "cs_lean.json"):
                cat_path = oma_dir / "data" / data_rel
                if not cat_path.is_file() or is_link_or_junction(cat_path):
                    continue
                try:
                    raw_cat = json.loads(cat_path.read_text(encoding="utf-8", errors="replace"))
                    cat_items = raw_cat if isinstance(raw_cat, list) else raw_cat.get("problems", [])
                    if isinstance(cat_items, list):
                        for entry in cat_items:
                            if isinstance(entry, dict) and entry.get("id") is not None:
                                eid = str(entry.get("id", ""))
                                mod_name = str(entry.get("module") or "").strip()
                                if eid and mod_name.startswith("FormalConjectures."):
                                    cat_modules.setdefault(eid, mod_name)
                except Exception:
                    pass
            if ctx_bucket is not None:
                ctx_bucket["catalog_modules"] = cat_modules

        cat_mod_name = cat_modules.get(root_id, "")
        if cat_mod_name:
            rel = _fc_module_to_rel_path(cat_mod_name)
            if rel is not None:
                _enqueue_rel(rel)

        if ctx_bucket is not None and "eff_fc_resolved" in ctx_bucket:
            eff_fc_resolved = ctx_bucket["eff_fc_resolved"]
        else:
            eff_fc_resolved = eff_fc.resolve()
            if ctx_bucket is not None:
                ctx_bucket["eff_fc_resolved"] = eff_fc_resolved

        idx = 0
        while idx < len(pending_rels):
            rel = pending_rels[idx]
            idx += 1
            fc_file = eff_fc / rel
            fc_ck = os.path.normcase(os.path.abspath(str(fc_file)))
            if ctx_bucket is not None and fc_ck in fc_imports_cache:
                _hash_if_file(f"fc/{rel.as_posix()}", fc_file, use_cache=True)
                for dep_rel in fc_imports_cache[fc_ck]:
                    _enqueue_rel(dep_rel)
                continue
            if is_link_or_junction(fc_file) or not fc_file.is_file():
                if ctx_bucket is not None:
                    file_hash_cache[fc_ck] = None
                    fc_imports_cache[fc_ck] = []
                continue
            try:
                if not fc_file.resolve().is_relative_to(eff_fc_resolved):
                    if ctx_bucket is not None:
                        file_hash_cache[fc_ck] = None
                        fc_imports_cache[fc_ck] = []
                    continue
            except (OSError, RuntimeError):
                continue
            _hash_if_file(f"fc/{rel.as_posix()}", fc_file, use_cache=True)
            try:
                dep_rels = _extract_fc_import_rels(fc_file.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                dep_rels = []
            if ctx_bucket is not None:
                fc_imports_cache[fc_ck] = dep_rels
            for dep_rel in dep_rels:
                _enqueue_rel(dep_rel)

    return hashes


def _load_verify_cache_entry(
    cfg: FleetConfig,
    cache_key: str,
    *,
    expected_bytes: bytes | None = None,
    ttl_sec: int = VERIFY_CACHE_TTL_SEC,
) -> dict[str, Any] | None:
    """Load a fresh (`<= ttl_sec`) verification cache record from `claims/verify_cache/<sha256>.json`."""
    cpath = cfg.paths.verify_cache_dir / f"{cache_key}.json"
    if is_link_or_junction(cfg.paths.verify_cache_dir) or is_link_or_junction(cpath):
        return None
    if not cpath.is_file():
        return None
    try:
        rec = json.loads(cpath.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None
    if not isinstance(rec, dict):
        return None
    raw_ts = rec.get("ts_epoch", 0.0)
    if isinstance(raw_ts, bool):
        return None
    try:
        ts_epoch = float(raw_ts)
    except (TypeError, ValueError):
        return None
    now = time.time()
    if (
        not math.isfinite(ts_epoch)
        or ts_epoch <= 0.0
        or ts_epoch > (now + 60.0)
        or (now - ts_epoch) > float(ttl_sec)
    ):
        try:
            cpath.unlink(missing_ok=True)
        except OSError:
            pass
        return None

    try:
        item_id = validate_problem_id(rec.get("item_id"))
    except ValueError:
        return None
    rel_path = str(rec.get("rel_path") or "").replace("\\", "/")
    if rel_path not in (f"proofs/{item_id}.lean", f"reductions/{item_id}.lean", f"statements/{item_id}.lean"):
        return None
    blob_b64 = rec.get("blob_b64")
    blob_sha = str(rec.get("blob_sha") or "").strip().lower()
    if not isinstance(blob_b64, str) or not blob_b64:
        return None
    try:
        raw_blob = base64.b64decode(blob_b64.encode("ascii"), validate=True)
    except Exception:
        return None
    if expected_bytes is not None and raw_blob != expected_bytes:
        return None
    if blob_sha and _HEX_BLOB_RE.fullmatch(blob_sha) and len(blob_sha) == 40:
        if _git_blob_sha1(raw_blob) != blob_sha:
            return None
    return rec


def _save_verify_cache_entry(
    cfg: FleetConfig,
    cache_key: str,
    *,
    item_id: str,
    rel_path: str,
    queue_row: str,
    blob_bytes: bytes,
    blob_sha: str = "",
    ts_epoch: float | None = None,
) -> Path:
    """Atomically write a verified item record into `claims/verify_cache/<sha256>.json`."""
    cfg.paths.verify_cache_dir.mkdir(parents=True, exist_ok=True)
    now = float(time.time() if ts_epoch is None else ts_epoch)
    clean_sha = (blob_sha or "").strip().lower()
    if not _HEX_BLOB_RE.fullmatch(clean_sha):
        clean_sha = _git_blob_sha1(blob_bytes)
    clean_rel = str(rel_path).replace("\\", "/")
    clean_id = validate_problem_id(item_id)
    row_str = (queue_row or "").rstrip("\r\n")
    if not row_str:
        row_str = f"{int(now)}\t{clean_rel}\t{clean_sha}\t{lease_target_id(clean_id)}\tnone"
    rec = {
        "ts_epoch": round(now, 3),
        "item_id": clean_id,
        "rel_path": clean_rel,
        "queue_row": row_str,
        "blob_sha": clean_sha,
        "blob_b64": base64.b64encode(blob_bytes).decode("ascii"),
    }
    dst = cfg.paths.verify_cache_dir / f"{cache_key}.json"
    atomic_write_text(dst, json.dumps(rec, separators=(",", ":")) + "\n")
    return dst


def prune_verify_cache(
    cfg: FleetConfig,
    *,
    ttl_sec: float = VERIFY_CACHE_TTL_SEC,
    max_bytes: int = _VERIFY_CACHE_MAX_BYTES,
    max_entries: int = _VERIFY_CACHE_MAX_ENTRIES,
) -> dict[str, Any]:
    """Prune expired and over-cap `claims/verify_cache/*.json` entries (oldest first)."""
    vdir = cfg.paths.verify_cache_dir
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(vdir) or not vdir.is_dir():
        return {"files": 0, "reclaimed_mb": 0.0, "ttl_sec": ttl_sec}
    eff_ttl = max(1.0, float(ttl_sec))
    eff_max_bytes = max(0, int(max_bytes))
    eff_max_entries = max(0, int(max_entries))
    now = time.time()
    removed = 0
    reclaimed_bytes = 0
    survivors: list[tuple[float, int, Path]] = []

    for fp in sorted(vdir.glob("*.json")):
        if is_link_or_junction(fp):
            continue
        try:
            st = fp.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        entry_ts = 0.0
        try:
            raw = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
            if isinstance(raw, dict) and not isinstance(raw.get("ts_epoch"), bool):
                entry_ts = float(raw.get("ts_epoch") or 0.0)
        except (OSError, ValueError, TypeError):
            entry_ts = 0.0
        if not math.isfinite(entry_ts) or entry_ts <= 0.0:
            entry_ts = st.st_mtime
        if entry_ts > (now + 60.0) or (now - entry_ts) > eff_ttl:
            if _unlink_with_retry(fp, fallback_empty=False):
                removed += 1
                reclaimed_bytes += st.st_size
            continue
        survivors.append((entry_ts, st.st_size, fp))

    total_bytes = sum(sz for _, sz, _ in survivors)
    if (eff_max_entries > 0 and len(survivors) > eff_max_entries) or (
        eff_max_bytes > 0 and total_bytes > eff_max_bytes
    ):
        survivors.sort(key=lambda item: (item[0], item[2].name))
        kept_count = len(survivors)
        for _ts, sz, fp in survivors:
            over_count = eff_max_entries > 0 and kept_count > eff_max_entries
            over_bytes = eff_max_bytes > 0 and total_bytes > eff_max_bytes
            if not over_count and not over_bytes:
                break
            if _unlink_with_retry(fp, fallback_empty=False):
                removed += 1
                reclaimed_bytes += sz
                total_bytes -= sz
                kept_count -= 1

    return {
        "files": removed,
        "reclaimed_mb": round(reclaimed_bytes / (1024 * 1024), 3),
        "ttl_sec": eff_ttl,
    }


def _extract_queued_row_and_blob(
    oma_dir: Path,
    item_id: str,
    rel_path: str,
    file_bytes: bytes,
    lease_token: str = "",
) -> tuple[str, str, bytes]:
    """Extract the verified `queue.tsv` row and blob bytes for `rel_path` (synthesizing canonical 5-col row if needed)."""
    batch_dir = oma_dir / ".oma" / "batch"
    q_path = batch_dir / "queue.tsv"
    clean_rel = str(rel_path).replace("\\", "/")
    matched_row = ""
    if q_path.is_file():
        try:
            for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines():
                s = ln.rstrip("\r\n")
                if not s:
                    continue
                cols = s.split("\t")
                if (len(cols) >= 2 and cols[1] == clean_rel) or (cols and cols[0] == clean_rel):
                    matched_row = s
        except OSError:
            pass

    blob_sha = ""
    blob_bytes = file_bytes
    if matched_row:
        cols = matched_row.split("\t")
        if len(cols) == 5 and cols[0].isdigit() and _HEX_BLOB_RE.fullmatch(cols[2].strip().lower()):
            blob_sha = cols[2].strip().lower()
            bf = batch_dir / "files" / blob_sha
            if bf.is_file():
                try:
                    blob_bytes = bf.read_bytes()
                except OSError:
                    blob_bytes = file_bytes
            return matched_row, blob_sha, blob_bytes

    clean_id = validate_problem_id(item_id)
    blob_sha = _git_blob_sha1(file_bytes)
    eff_lease = _sanitize_lease_token(lease_token) or "none"
    synth_row = f"{int(time.time())}\t{clean_rel}\t{blob_sha}\t{lease_target_id(clean_id)}\t{eff_lease}"
    return synth_row, blob_sha, blob_bytes


def _prepare_batch_item_blob(
    cfg: FleetConfig,
    oma_dir: Path,
    entry: dict[str, Any],
    *,
    lease_token: str = "",
) -> tuple[str, str, str, str]:
    """Write a verified blob to git object store + `.oma/batch/files/` without modifying `queue.tsv`."""
    blob_bytes = base64.b64decode(str(entry["blob_b64"]).encode("ascii"), validate=True)
    rel_path = str(entry["rel_path"]).replace("\\", "/")
    item_id = validate_problem_id(entry.get("item_id"))
    blob_sha = str(entry.get("blob_sha") or "").strip().lower()

    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    if (oma_dir / ".git").exists():
        proc = subprocess.run(
            [git_bin, "-C", str(oma_dir), "hash-object", "-w", "--stdin"],
            input=blob_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        if proc.returncode != 0:
            err = (
                proc.stderr.decode("utf-8", errors="replace")
                or proc.stdout.decode("utf-8", errors="replace")
            ).strip()[:200]
            raise RuntimeError(f"git hash-object -w failed while materializing cached {rel_path}: {err}")
        actual_sha = proc.stdout.decode("utf-8", errors="replace").strip().lower()
        if not _HEX_BLOB_RE.fullmatch(actual_sha):
            raise RuntimeError(f"Unexpected git blob sha for cached {rel_path}: {actual_sha!r}")
        if blob_sha and len(blob_sha) == len(actual_sha) and blob_sha != actual_sha:
            raise ValueError(f"Cached blob SHA mismatch for {rel_path}: {blob_sha} != {actual_sha}")
        blob_sha = actual_sha
    elif not _HEX_BLOB_RE.fullmatch(blob_sha):
        blob_sha = _git_blob_sha1(blob_bytes)

    batch_dir = oma_dir / ".oma" / "batch"
    files_dir = batch_dir / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    bf = files_dir / blob_sha
    if not bf.is_file() or bf.stat().st_size != len(blob_bytes):
        atomic_write_bytes(bf, blob_bytes)

    now_epoch = str(int(time.time()))
    eff_lease = _sanitize_lease_token(lease_token) or "none"
    raw_row = str(entry.get("queue_row") or "").rstrip("\r\n")
    cols = raw_row.split("\t") if raw_row else []
    if len(cols) == 5:
        target_col = _sanitize_lease_token(cols[3]) or lease_target_id(item_id)
        refreshed_row = "\t".join([now_epoch, rel_path, blob_sha, target_col, eff_lease])
    else:
        refreshed_row = "\t".join([now_epoch, rel_path, blob_sha, lease_target_id(item_id), eff_lease])
    return refreshed_row, rel_path, blob_sha, eff_lease


def _materialize_cached_batch_item(
    cfg: FleetConfig,
    oma_dir: Path,
    entry: dict[str, Any],
    *,
    lease_token: str = "",
) -> str:
    """Materialize a cached verified item directly into `.oma/batch/` under the batch lock guard."""
    refreshed_row, rel_path, _blob_sha, eff_lease = _prepare_batch_item_blob(
        cfg,
        oma_dir,
        entry,
        lease_token=lease_token,
    )
    batch_dir = oma_dir / ".oma" / "batch"
    guard_path = batch_dir / "lock.guard"
    now_epoch = refreshed_row.split("\t", 1)[0]
    with file_lock(guard_path, timeout_sec=10.0) as have_lock:
        if not have_lock:
            raise TimeoutError(f"Timed out waiting for batch lock guard in {batch_dir}")
        if _oma_batch_lock_is_live(batch_dir / "lock"):
            raise TimeoutError("another tools/oma.sh in this clone is using the batch")
        q_path = batch_dir / "queue.tsv"
        existing_lines: list[str] = []
        if q_path.is_file():
            try:
                for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    s = ln.rstrip("\r\n")
                    if not s:
                        continue
                    row_cols = s.split("\t")
                    row_rel = (
                        row_cols[1].replace("\\", "/")
                        if len(row_cols) >= 2 and row_cols[0].isdigit()
                        else row_cols[0].replace("\\", "/")
                    )
                    if row_rel == rel_path:
                        continue
                    existing_lines.append(s)
            except OSError:
                existing_lines = []
        existing_lines.append(refreshed_row)
        merged = _dedup_queue_tsv_lines(existing_lines)
        atomic_write_bytes(q_path, ("\n".join(merged) + "\n").encode("utf-8"))

        if eff_lease != "none" and _is_safe_lease_filename(eff_lease):
            beats_dir = batch_dir / "beats"
            beats_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_text(beats_dir / eff_lease, now_epoch + "\n")
    return refreshed_row


def _is_safe_lease_filename(token: str) -> bool:
    return bool(token) and token not in (".", "..") and "/" not in token and "\\" not in token


def _collect_tsv_leases(raw_bytes: bytes | None) -> set[str]:
    out: set[str] = set()
    if not raw_bytes:
        return out
    for ln in raw_bytes.decode("utf-8", errors="replace").splitlines():
        s = ln.strip()
        if not s:
            continue
        cols = s.split("\t")
        if len(cols) >= 5:
            tok = cols[4].strip()
            if tok and tok.lower() != "none":
                out.add(tok)
    return out


# ---------- 2-phase upstream-conflict guard, foreign-claim guard, & lock heartbeating ----------


def _repo_is_shallow(repo_dir: Path) -> bool:
    """Return True if `repo_dir` (or its linked worktree common dir) is a shallow git clone."""
    dot_git = repo_dir / ".git"
    gdir: Path | None = None
    if dot_git.is_dir():
        gdir = dot_git
    elif dot_git.is_file():
        try:
            first_gd = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
            if first_gd.lower().startswith("gitdir:"):
                raw_gd = first_gd.split(":", 1)[1].strip()
                gd_p = Path(raw_gd)
                gdir = gd_p if gd_p.is_absolute() else (repo_dir / gd_p).resolve()
        except (OSError, IndexError):
            gdir = None
    if gdir is not None and gdir.is_dir():
        if (gdir / "shallow").is_file():
            return True
        if (gdir / "commondir").is_file():
            try:
                raw_cd = (gdir / "commondir").read_text(encoding="utf-8", errors="replace").strip()
                if raw_cd:
                    cd_p = Path(raw_cd)
                    if not cd_p.is_absolute():
                        cd_p = (gdir / cd_p).resolve()
                    return (cd_p / "shallow").is_file()
            except OSError:
                return False
    return False


def _resolve_git_remote_url(repo_dir: Path, remote: str = "upstream", *, git_bin: str = "git") -> str:
    """Return configured URL for `remote` in `repo_dir`, or empty string if unavailable."""
    try:
        rem = run_managed_subprocess(
            [git_bin, "-C", str(repo_dir), "remote", "get-url", remote],
            timeout=5,
        )
        if rem.returncode == 0:
            return rem.stdout.strip()
    except Exception:
        pass
    return ""


def _git_ref_exists(repo_dir: Path, target_ref: str) -> bool:
    """Return True if `target_ref` exists as a non-empty loose ref or packed-refs entry."""
    ref = str(target_ref or "").strip().lstrip("/")
    if not ref or "\\" in ref or ref.startswith(".") or ".." in ref.split("/"):
        return False
    git_dir = _resolve_safe_git_dir(repo_dir)
    if git_dir is None:
        return False
    search_dirs: list[Path] = [git_dir]
    commondir_f = git_dir / "commondir"
    if commondir_f.is_file() and not is_link_or_junction(commondir_f):
        try:
            raw_cd = commondir_f.read_text(encoding="utf-8", errors="replace").strip()
            if raw_cd:
                cd = Path(raw_cd)
                cand_cd = cd if cd.is_absolute() else (git_dir / cd)
                if not is_link_or_junction(cand_cd):
                    res_cd = cand_cd.resolve()
                    if not is_link_or_junction(res_cd) and res_cd.is_dir() and res_cd not in search_dirs:
                        search_dirs.append(res_cd)
        except OSError:
            pass
    for base in search_dirs:
        ref_path = base / Path(*ref.split("/"))
        if ref_path.is_file() and not is_link_or_junction(ref_path):
            try:
                if ref_path.read_text(encoding="utf-8", errors="replace").strip():
                    return True
            except OSError:
                pass
    for base in search_dirs:
        packed = base / "packed-refs"
        if packed.is_file() and not is_link_or_junction(packed):
            try:
                for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
                    s = line.strip()
                    if not s or s.startswith("#") or s.startswith("^"):
                        continue
                    parts = s.split()
                    if len(parts) >= 2 and parts[1] == ref and parts[0]:
                        return True
            except OSError:
                pass
    return False


def _upstream_fetch_cache_key(
    repo_dir: Path,
    *,
    remote_url: str = "",
    target_ref: str = _DEFAULT_UPSTREAM_TARGET_REF,
) -> tuple[str, str, str]:
    gdir = _resolve_git_common_dir(repo_dir)
    base = gdir if gdir is not None else repo_dir
    cd_key = os.path.normcase(os.path.abspath(str(base)))
    rem_key = str(remote_url or "").strip()
    ref_key = str(target_ref or _DEFAULT_UPSTREAM_TARGET_REF).strip()
    return (cd_key, rem_key, ref_key)


def _upstream_fetch_state_file(cfg: FleetConfig | None) -> Path | None:
    if cfg is None:
        return None
    p = cfg.paths.claims_dir / "upstream_fetch_state.json"
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(p):
        return None
    return p


def _upstream_fetch_state_str_key(key: tuple[str, str, str]) -> str:
    return "|".join(key)


def _read_persisted_upstream_fetch_entry(
    cfg: FleetConfig | None,
    key: tuple[str, str, str],
) -> tuple[float, float]:
    """Return `(last_ok_epoch, backoff_until_epoch)` from persisted state."""
    sf = _upstream_fetch_state_file(cfg)
    if sf is None or not sf.is_file():
        return (0.0, 0.0)
    try:
        raw = json.loads(sf.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, TypeError):
        return (0.0, 0.0)
    if not isinstance(raw, dict):
        return (0.0, 0.0)
    entry = raw.get(_upstream_fetch_state_str_key(key))
    if not isinstance(entry, dict):
        return (0.0, 0.0)
    try:
        last_ok = float(entry.get("last_ok_epoch") or 0.0)
    except (TypeError, ValueError):
        last_ok = 0.0
    try:
        backoff_until = float(entry.get("backoff_until_epoch") or 0.0)
    except (TypeError, ValueError):
        backoff_until = 0.0
    if not math.isfinite(last_ok):
        last_ok = 0.0
    if not math.isfinite(backoff_until):
        backoff_until = 0.0
    return (last_ok, backoff_until)


def _update_persisted_upstream_fetch_entry(
    cfg: FleetConfig | None,
    key: tuple[str, str, str],
    *,
    last_ok_epoch: float | None = None,
    backoff_until_epoch: float | None = None,
    clear_last_ok: bool = False,
    clear_backoff: bool = False,
) -> None:
    sf = _upstream_fetch_state_file(cfg)
    if sf is None:
        return
    sk = _upstream_fetch_state_str_key(key)
    lock_p = sf.with_name(sf.name + ".lock")
    if is_link_or_junction(lock_p):
        return
    try:
        sf.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(lock_p, timeout_sec=5.0) as have_lock:
            if not have_lock or is_link_or_junction(sf):
                return
            data: dict[str, Any] = {}
            if sf.is_file():
                try:
                    parsed = json.loads(sf.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(parsed, dict):
                        data = parsed
                except (OSError, ValueError, TypeError):
                    data = {}
            cur = data.get(sk)
            entry: dict[str, float] = {}
            if isinstance(cur, dict):
                for fld in ("last_ok_epoch", "backoff_until_epoch"):
                    try:
                        val = float(cur.get(fld) or 0.0)
                        if math.isfinite(val) and val > 0.0:
                            entry[fld] = val
                    except (TypeError, ValueError):
                        pass
            if clear_last_ok:
                entry.pop("last_ok_epoch", None)
            elif last_ok_epoch is not None and math.isfinite(last_ok_epoch):
                entry["last_ok_epoch"] = round(last_ok_epoch, 3)
            if clear_backoff:
                entry.pop("backoff_until_epoch", None)
            elif backoff_until_epoch is not None and math.isfinite(backoff_until_epoch):
                entry["backoff_until_epoch"] = round(max(entry.get("backoff_until_epoch", 0.0), backoff_until_epoch), 3)
            if entry:
                data[sk] = entry
            else:
                data.pop(sk, None)
            # Bound file size cleanly by pruning entries older than 7 days
            cutoff = time.time() - 7 * 86400.0
            data = {
                k: v
                for k, v in data.items()
                if isinstance(v, dict)
                and max(float(v.get("last_ok_epoch") or 0.0), float(v.get("backoff_until_epoch") or 0.0)) >= cutoff
            }
            atomic_write_text(sf, json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n")
    except (OSError, ValueError, TypeError):
        return


def _upstream_fetch_in_429_backoff(
    repo_dir: Path,
    *,
    remote_url: str = "",
    target_ref: str = _DEFAULT_UPSTREAM_TARGET_REF,
    cfg: FleetConfig | None = None,
) -> bool:
    """Return True if upstream fetch 429 backoff is active (even when `target_ref` is absent)."""
    if not remote_url:
        return False
    key = _upstream_fetch_cache_key(repo_dir, remote_url=remote_url, target_ref=target_ref)
    now_m = time.monotonic()
    with _UPSTREAM_FETCH_LOCK:
        backoff_until = _UPSTREAM_FETCH_BACKOFF_UNTIL.get(key, 0.0)
        if now_m < backoff_until:
            return True
        if backoff_until:
            _UPSTREAM_FETCH_BACKOFF_UNTIL.pop(key, None)
    _last_ok, p_backoff = _read_persisted_upstream_fetch_entry(cfg, key)
    now_e = time.time()
    if p_backoff > now_e:
        return True
    return False


def _record_upstream_fetch_429_backoff(
    repo_dir: Path,
    *,
    remote_url: str = "",
    target_ref: str = _DEFAULT_UPSTREAM_TARGET_REF,
    backoff_sec: float = _UPSTREAM_FETCH_429_BACKOFF_SEC,
    cfg: FleetConfig | None = None,
) -> None:
    if not remote_url:
        return
    key = _upstream_fetch_cache_key(repo_dir, remote_url=remote_url, target_ref=target_ref)
    with _UPSTREAM_FETCH_LOCK:
        _UPSTREAM_FETCH_BACKOFF_UNTIL[key] = time.monotonic() + backoff_sec
        _UPSTREAM_FETCH_LAST_MONO.pop(key, None)
    _update_persisted_upstream_fetch_entry(
        cfg,
        key,
        backoff_until_epoch=time.time() + backoff_sec,
        clear_last_ok=True,
    )


def _should_skip_coalesced_fetch(
    repo_dir: Path,
    *,
    min_interval_sec: float = _UPSTREAM_FETCH_COALESCE_SEC,
    remote_url: str | None = None,
    target_ref: str = _DEFAULT_UPSTREAM_TARGET_REF,
    git_bin: str = "git",
    cfg: FleetConfig | None = None,
) -> bool:
    if min_interval_sec <= 0.0:
        return False
    if not _git_ref_exists(repo_dir, target_ref):
        return False
    eff_remote_url = (
        _resolve_git_remote_url(repo_dir, "upstream", git_bin=git_bin)
        if remote_url is None
        else remote_url
    )
    key = _upstream_fetch_cache_key(repo_dir, remote_url=eff_remote_url, target_ref=target_ref)
    now_m = time.monotonic()
    with _UPSTREAM_FETCH_LOCK:
        last_m = _UPSTREAM_FETCH_LAST_MONO.get(key)
        if last_m is not None and (now_m - last_m) < min_interval_sec:
            return True
    p_last_ok, _p_backoff = _read_persisted_upstream_fetch_entry(cfg, key)
    now_e = time.time()
    if p_last_ok > 0.0 and p_last_ok <= (now_e + 60.0) and (now_e - p_last_ok) < min_interval_sec:
        return True
    return False


def _record_upstream_fetch_ok(
    repo_dir: Path,
    *,
    remote_url: str | None = None,
    target_ref: str = _DEFAULT_UPSTREAM_TARGET_REF,
    git_bin: str = "git",
    cfg: FleetConfig | None = None,
) -> None:
    eff_remote_url = (
        _resolve_git_remote_url(repo_dir, "upstream", git_bin=git_bin)
        if remote_url is None
        else remote_url
    )
    key = _upstream_fetch_cache_key(repo_dir, remote_url=eff_remote_url, target_ref=target_ref)
    with _UPSTREAM_FETCH_LOCK:
        _UPSTREAM_FETCH_LAST_MONO[key] = time.monotonic()
        _UPSTREAM_FETCH_BACKOFF_UNTIL.pop(key, None)
    _update_persisted_upstream_fetch_entry(
        cfg,
        key,
        last_ok_epoch=time.time(),
        clear_backoff=True,
    )


def _invalidate_upstream_fetch_cache(
    repo_dir: Path,
    *,
    remote_url: str | None = None,
    target_ref: str = _DEFAULT_UPSTREAM_TARGET_REF,
    git_bin: str = "git",
    cfg: FleetConfig | None = None,
) -> None:
    eff_remote_url = (
        _resolve_git_remote_url(repo_dir, "upstream", git_bin=git_bin)
        if remote_url is None
        else remote_url
    )
    key = _upstream_fetch_cache_key(repo_dir, remote_url=eff_remote_url, target_ref=target_ref)
    with _UPSTREAM_FETCH_LOCK:
        _UPSTREAM_FETCH_LAST_MONO.pop(key, None)
    _update_persisted_upstream_fetch_entry(cfg, key, clear_last_ok=True)


def _check_upstream_conflicts(
    cfg: FleetConfig,
    oma_dir: Path,
    rel_paths: list[str],
    *,
    fetch: bool = True,
    timeout_sec: int = 25,
    holds_send_lock: bool = False,
    fetch_status: dict[str, Any] | None = None,
    coalesce_sec: float = _UPSTREAM_FETCH_COALESCE_SEC,
) -> list[str]:
    """Run shallow-aware blobless fetch (coalesced, under `claims/send.lock`) + `git ls-tree` on `upstream/main`."""
    status = fetch_status if fetch_status is not None else {}
    status.clear()
    status.update({"attempted": False, "ok": True, "reason": "", "rc": None})

    clean_paths = list(
        dict.fromkeys(str(p).replace("\\", "/").lstrip("/") for p in rel_paths if str(p).strip())
    )
    if not clean_paths:
        return []
    repo_dir: Path | None = None
    if (oma_dir / ".git").exists():
        repo_dir = oma_dir
    elif (cfg.paths.oma_root / ".git").exists():
        repo_dir = cfg.paths.oma_root
    if repo_dir is None:
        return []

    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    target_ref = _DEFAULT_UPSTREAM_TARGET_REF
    rem_url: str | None = None
    if fetch:
        rem_url = _resolve_git_remote_url(repo_dir, "upstream", git_bin=git_bin)
        in_429_backoff = bool(
            rem_url
            and _upstream_fetch_in_429_backoff(
                repo_dir,
                remote_url=rem_url,
                target_ref=target_ref,
                cfg=cfg,
            )
        )
        if in_429_backoff:
            status.update({"attempted": False, "ok": False, "reason": "rate_limit_backoff", "rc": 429})
        elif rem_url and _should_skip_coalesced_fetch(
            repo_dir,
            min_interval_sec=coalesce_sec,
            remote_url=rem_url,
            target_ref=target_ref,
            git_bin=git_bin,
            cfg=cfg,
        ):
            status.update({"attempted": False, "ok": True, "reason": "coalesced", "rc": 0})
        elif rem_url:
            try:
                lock_tok: str | None = None
                can_fetch = holds_send_lock
                if not can_fetch:
                    lock_tok = _acquire_send_lock(cfg, "conflict-check")
                    can_fetch = lock_tok is not None
                if not can_fetch:
                    status.update({"attempted": False, "ok": False, "reason": "send_lock_busy", "rc": None})
                    print(
                        "[warn] upstream conflict fetch skipped: claims/send.lock is busy; "
                        "checking cached upstream/main ref",
                        file=sys.stderr,
                        flush=True,
                    )
                else:
                    try:
                        status["attempted"] = True
                        git_env = _github_git_env(cfg)
                        is_shallow = _repo_is_shallow(repo_dir)
                        fetch_flags = (
                            ["--depth=1", "--filter=blob:none", "--no-tags"]
                            if is_shallow
                            else ["--filter=blob:none", "--no-tags"]
                        )
                        fallback_flags = ["--depth=1", "--no-tags"] if is_shallow else ["--no-tags"]
                        fres = run_managed_subprocess(
                            [
                                git_bin,
                                "-C",
                                str(repo_dir),
                                "fetch",
                                *fetch_flags,
                                "upstream",
                                "+refs/heads/main:refs/remotes/upstream/main",
                            ],
                            env=git_env,
                            timeout=timeout_sec,
                        )
                        if fres.returncode != 0 and re.search(
                            r"filter|uploadpack\.allowFilter|does not support",
                            f"{fres.stderr}\n{fres.stdout}",
                            re.I,
                        ):
                            fres = run_managed_subprocess(
                                [
                                    git_bin,
                                    "-C",
                                    str(repo_dir),
                                    "fetch",
                                    *fallback_flags,
                                    "upstream",
                                    "+refs/heads/main:refs/remotes/upstream/main",
                                ],
                                env=git_env,
                                timeout=timeout_sec,
                            )
                        status["rc"] = fres.returncode
                        if fres.returncode == 0:
                            _record_upstream_fetch_ok(
                                repo_dir,
                                remote_url=rem_url,
                                target_ref=target_ref,
                                git_bin=git_bin,
                                cfg=cfg,
                            )
                        else:
                            _invalidate_upstream_fetch_cache(
                                repo_dir,
                                remote_url=rem_url,
                                target_ref=target_ref,
                                git_bin=git_bin,
                                cfg=cfg,
                            )
                            raw_err = f"{fres.stderr}\n{fres.stdout}"
                            if re.search(
                                r"HTTP\s*429|error:\s*429|rate\s*limit",
                                raw_err,
                                re.I,
                            ):
                                _record_upstream_fetch_429_backoff(
                                    repo_dir,
                                    remote_url=rem_url,
                                    target_ref=target_ref,
                                    cfg=cfg,
                                )
                            err_note = redact_text_secrets((fres.stderr or fres.stdout).strip())[:240]
                            status.update({"ok": False, "reason": err_note or f"rc={fres.returncode}"})
                            print(
                                f"[warn] upstream conflict git fetch failed (rc={fres.returncode}): {err_note}",
                                file=sys.stderr,
                                flush=True,
                            )
                    finally:
                        if lock_tok:
                            _release_send_lock(cfg, lock_tok)
            except Exception as exc:
                _invalidate_upstream_fetch_cache(
                    repo_dir,
                    remote_url=rem_url,
                    target_ref=target_ref,
                    git_bin=git_bin,
                    cfg=cfg,
                )
                status.update({"attempted": True, "ok": False, "reason": str(exc)})
                print(
                    f"[warn] upstream conflict git fetch raised error: {exc}",
                    file=sys.stderr,
                    flush=True,
                )

    try:
        ls_res = run_managed_subprocess(
            [git_bin, "-C", str(repo_dir), "ls-tree", "--name-only", "upstream/main", "--", *clean_paths],
            timeout=min(15, timeout_sec),
        )
        if ls_res.returncode != 0:
            _invalidate_upstream_fetch_cache(
                repo_dir,
                remote_url=rem_url,
                target_ref=target_ref,
                git_bin=git_bin,
                cfg=cfg,
            )
            err_note = (ls_res.stderr or ls_res.stdout).strip()[:240]
            if status.get("ok", True):
                status.update({"ok": False, "reason": err_note or f"ls-tree rc={ls_res.returncode}"})
            print(
                f"[warn] upstream conflict git ls-tree failed (rc={ls_res.returncode}): {err_note}",
                file=sys.stderr,
                flush=True,
            )
            return []
        hits: list[str] = []
        seen: set[str] = set()
        for line in ls_res.stdout.splitlines():
            p = line.strip()
            if p and p not in seen:
                seen.add(p)
                hits.append(p)
        return hits
    except Exception as exc:
        _invalidate_upstream_fetch_cache(
            repo_dir,
            remote_url=rem_url,
            target_ref=target_ref,
            git_bin=git_bin,
        )
        if status.get("ok", True):
            status.update({"ok": False, "reason": str(exc)})
        print(
            f"[warn] upstream conflict git ls-tree raised error: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return []


def _atomic_conflict_rel_paths(items: list[tuple[str, str]]) -> list[str]:
    """Build relative paths to check on `upstream/main` for an atomic batch.

    Includes every submitted item's exact path (including reductions being submitted) plus
    non-reduction ancestor proofs (e.g., root `proofs/<root>.lean`), without falsely flagging
    an already-merged prerequisite reduction when only its child leaves are being submitted.
    """
    paths: list[str] = []
    seen: set[str] = set()

    def _add(rp: str) -> None:
        if rp not in seen:
            seen.add(rp)
            paths.append(rp)

    for raw_pid, kind in items:
        pid = clean_problem_id(raw_pid)
        if not pid:
            continue
        _add(_item_rel_path(pid, kind))
        if kind == "statement":
            continue
        for anc in ancestor_ids(pid):
            if anc != pid and not is_reduction_id(anc):
                _add(f"proofs/{anc}.lean")
    return paths


def _item_and_ancestor_lock_ids(item_ids: list[str]) -> list[tuple[str, list[str]]]:
    """For each item ID, return `(clean_id, [clean_id, reduction_parent?, ancestors..., root])`."""
    out: list[tuple[str, list[str]]] = []
    for raw in item_ids:
        pid = clean_problem_id(raw)
        if not pid:
            continue
        chain: list[str] = []
        for cid in ancestor_ids(pid):
            if cid not in chain:
                chain.append(cid)
            rpref = reduction_prefix_of(cid)
            if rpref and rpref not in chain:
                chain.append(rpref)
        out.append((pid, chain))
    return out


def _compute_top_level_parents(item_ids: list[str]) -> list[str]:
    """Return top-most reduction parent targets across `item_ids` (excluding nested sub-reductions)."""
    parents: set[str] = set()
    for raw in item_ids:
        pid = clean_problem_id(raw)
        if not pid:
            continue
        m = re.match(r"^(.+)\.R\d+$", pid)
        if m:
            parents.add(m.group(1))
    top: list[str] = []
    for p in sorted(parents):
        if not any(other != p and p.startswith(f"{other}.") for other in parents):
            top.append(p)
    return top


def _find_foreign_claim_conflicts(
    cfg: FleetConfig,
    worker: str,
    item_ids: list[str],
) -> list[tuple[str, str, str]]:
    """Return `[(item_id, locked_id, foreign_solver), ...]` aligned with reduction-branch and twin semantics.

    Conflicts on exact submitted item IDs, twinned roots/targets, non-reduction ancestor proofs,
    descendants under a non-reduction proof being submitted, and competing reduction branches
    (including leaf-only bundles), while permitting disjoint sibling leaves on the same branch.
    """
    try:
        w = normalize_worker_id(worker, allow_empty=True)
    except ValueError:
        w = ""
    active = list_active_locks(cfg)
    foreign_by_prob: dict[str, str] = {}
    for lock in active:
        solver = str(lock.get("solver") or "").strip()
        prob = clean_problem_id(str(lock.get("problem") or ""))
        if prob and solver and solver != w:
            foreign_by_prob[prob] = solver
    if not foreign_by_prob:
        return []

    twins_map = load_twins_map(cfg.paths.oma_root)
    foreign_branches: dict[str, dict[str, str]] = {
        fp: dict(all_parent_branches(fp)) for fp in foreign_by_prob
    }
    foreign_roots: dict[str, str] = {
        fp: ancestor_ids(fp)[-1] for fp in foreign_by_prob
    }
    conflicts: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    top_parents = _compute_top_level_parents(item_ids)

    def _add(it_id: str, locked_id: str, owner: str) -> None:
        rec = (it_id, locked_id, owner)
        if rec not in seen:
            seen.add(rec)
            conflicts.append(rec)

    for pid, chain in _item_and_ancestor_lock_ids(item_ids):
        pid_twins = set(expand_with_twins([pid], cfg.paths.oma_root, twins_map=twins_map))
        pid_root = ancestor_ids(pid)[-1]
        pid_root_twins = (
            set(expand_with_twins([pid_root], cfg.paths.oma_root, twins_map=twins_map))
            if twins_map
            else {pid_root}
        )
        # 1. Exact submitted item ID or direct twin
        for tid in pid_twins:
            if tid in foreign_by_prob:
                _add(pid, tid, foreign_by_prob[tid])
        # 2. Non-reduction ancestor proof (with twin expansion)
        for anc in lineage_ids(cfg, pid, twins_map=twins_map):
            if anc != pid and not is_reduction_id(anc):
                owner = foreign_by_prob.get(anc)
                if owner:
                    _add(pid, anc, owner)
        for anc in chain:
            if anc != pid and not is_reduction_id(anc):
                owner = foreign_by_prob.get(anc)
                if owner:
                    _add(pid, anc, owner)
        # 3. Descendant under a non-reduction proof we are submitting
        if not is_reduction_id(pid):
            pref = f"{pid}."
            for f_prob, f_owner in foreign_by_prob.items():
                if f_prob.startswith(pref):
                    _add(pid, f_prob, f_owner)
        # 4. Twin-root collision (distinct roots linked via twins.json) and competing reduction branches
        pid_branches = dict(all_parent_branches(pid))
        for f_prob, f_owner in foreign_by_prob.items():
            f_root = foreign_roots[f_prob]
            if f_root != pid_root and f_root in pid_root_twins:
                _add(pid, f_prob, f_owner)
                continue
            if pid_branches:
                f_br = foreign_branches[f_prob]
                if any(par in f_br and f_br[par] != br for par, br in pid_branches.items()):
                    _add(pid, f_prob, f_owner)

    for tp in top_parents:
        tp_twins = (
            expand_with_twins([tp], cfg.paths.oma_root, twins_map=twins_map)
            if twins_map
            else [tp]
        )
        for tid in tp_twins:
            tp_owner = foreign_by_prob.get(tid)
            if tp_owner:
                _add(tp, tid, tp_owner)
    return conflicts


def _ensure_atomic_parent_locks(
    cfg: FleetConfig,
    worker: str,
    item_ids: list[str],
) -> tuple[bool, list[str], str]:
    """Atomically ensure `claims/<top_parent>.lock` exists for `worker` so in-flight atomic batches are visible to siblings."""
    w = normalize_worker_id(worker, allow_empty=False)
    top_parents = _compute_top_level_parents(item_ids)
    if not top_parents:
        return True, [], ""
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    auto_created: list[str] = []
    auto_created_meta: list[tuple[str, int | None, str]] = []
    for tp in top_parents:
        lp = cfg.paths.claims_dir / f"{tp}.lock"
        nonce = uuid.uuid4().hex
        payload = (
            json.dumps(
                {
                    "problem": tp,
                    "solver": w,
                    "claimed_utc": utc_now_iso(),
                    "claimed_ns": time.time_ns(),
                    "pid": os.getpid(),
                    "nonce": nonce,
                    "source": "atomic_submit",
                },
                separators=(",", ":"),
            )
            + "\n"
        )
        try:
            fd = os.open(str(lp), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            st_ino: int | None = None
            write_ok = False
            try:
                os.write(fd, payload.encode("utf-8"))
                try:
                    os.fsync(fd)
                except OSError:
                    pass
                try:
                    st_ino = os.fstat(fd).st_ino
                except OSError:
                    st_ino = None
                write_ok = True
            finally:
                os.close(fd)
                if not write_ok:
                    try:
                        lp.unlink(missing_ok=True)
                    except OSError:
                        pass
            auto_created.append(tp)
            auto_created_meta.append((tp, st_ino, nonce))
        except FileExistsError:
            try:
                meta = json.loads(lp.read_text(encoding="utf-8", errors="replace"))
                owner = normalize_worker_id(str(meta.get("solver", ""))) if isinstance(meta, dict) and meta.get("solver") else ""
            except Exception:
                owner = ""
            if owner == w:
                try:
                    os.utime(lp, None)
                except OSError:
                    pass
                continue
            for created_tp, created_ino, created_nonce in auto_created_meta:
                _unlink_own_claim_lock(
                    cfg.paths.claims_dir / f"{created_tp}.lock",
                    expected_ino=created_ino,
                    expected_nonce=created_nonce,
                    expected_solver=w,
                )
            return False, [], f"FOREIGN_CLAIM_ABORT: top-level parent {tp} is already claimed by worker '{owner or 'unknown'}'"
    return True, auto_created, ""


def _heartbeat_atomic_batch_locks(cfg: FleetConfig, worker: str, item_ids: list[str]) -> int:
    """Refresh mtime on worker claim locks (batch items, reduction parents, and roots) during long atomic batches."""
    try:
        w = normalize_worker_id(worker, allow_empty=True)
    except ValueError:
        return 0
    if not w:
        return 0
    touched = 0
    try:
        touched = heartbeat_worker_locks(cfg, w)
    except Exception:
        touched = 0

    # Ensure matching claims/*.lock files owned by `w` for batch items + reduction parents + roots are touched
    related_ids: set[str] = set()
    for _, chain in _item_and_ancestor_lock_ids(item_ids):
        related_ids.update(chain)
    for lock in list_active_locks(cfg):
        if lock.get("solver") != w:
            continue
        if clean_problem_id(str(lock.get("problem") or "")) in related_ids:
            lp = lock.get("lock_path")
            if isinstance(lp, Path):
                try:
                    os.utime(lp, None)
                except OSError:
                    pass
    return touched


# ---------- Strict nanosecond FIFO ticket queue for multi-lane atomic verification ----------


def _ticket_sort_key(path: Path) -> tuple[int, int, str]:
    m = _TICKET_NAME_RE.match(path.name)
    if m:
        return (int(m.group(1)), int(m.group(2)), path.name)
    return (sys.maxsize, sys.maxsize, path.name)


def _bundle_conflict_key(cfg: FleetConfig, item_ids: list[str]) -> str:
    """Encode sorted canonical set of all bundle roots (expanded with `twins.json`) as a FIFO conflict key."""
    twins_map = load_twins_map(cfg.paths.oma_root)
    roots: set[str] = set()
    for raw in item_ids:
        pid = clean_problem_id(raw)
        if not pid:
            continue
        root = ancestor_ids(pid)[-1]
        roots.add(root)
        if twins_map:
            roots.update(expand_with_twins([root], cfg.paths.oma_root, twins_map=twins_map))
    return ",".join(sorted(r for r in roots if r))


def _conflict_key_set(raw_ck: str | None) -> set[str]:
    if not raw_ck:
        return set()
    return {tok.strip() for tok in str(raw_ck).split(",") if tok.strip()}


def _ticket_released_marker(ticket_path: Path) -> Path:
    return ticket_path.with_name(ticket_path.name + ".released")


def _ticket_active_marker(ticket_path: Path) -> Path:
    return ticket_path.with_name(ticket_path.name + ".active")


def _drain_deferred_ticket_unlinks() -> None:
    """Retry any FIFO tickets that previously failed Windows unlink with sharing violations."""
    with _DEFERRED_TICKET_LOCK:
        pending = list(_DEFERRED_TICKET_UNLINKS)
    if not pending:
        return
    for p in pending:
        if not p.exists():
            _unlink_with_retry(_ticket_released_marker(p), attempts=4, fallback_empty=False)
            _unlink_with_retry(_ticket_active_marker(p), attempts=4, fallback_empty=False)
            with _DEFERRED_TICKET_LOCK:
                _DEFERRED_TICKET_UNLINKS.discard(p)
            continue
        try:
            p.unlink(missing_ok=True)
            _unlink_with_retry(_ticket_released_marker(p), attempts=4, fallback_empty=False)
            _unlink_with_retry(_ticket_active_marker(p), attempts=4, fallback_empty=False)
            with _DEFERRED_TICKET_LOCK:
                _DEFERRED_TICKET_UNLINKS.discard(p)
        except FileNotFoundError:
            with _DEFERRED_TICKET_LOCK:
                _DEFERRED_TICKET_UNLINKS.discard(p)
        except OSError:
            continue


def _atomic_ticket_owner_is_alive(ticket_path: Path) -> bool:
    """Check whether the process owning `ticket_path` is still alive (cached briefly, honoring `.released`)."""
    if _ticket_released_marker(ticket_path).is_file():
        return False
    ck = os.path.normcase(os.path.abspath(str(ticket_path)))
    try:
        st = ticket_path.stat()
    except FileNotFoundError:
        with _TICKET_PROBE_LOCK:
            _TICKET_PROBE_CACHE.pop(ck, None)
        return False
    except OSError:
        return True
    now_m = time.monotonic()
    with _TICKET_PROBE_LOCK:
        cached = _TICKET_PROBE_CACHE.get(ck)
        if cached is not None:
            c_ts, c_mtime_ns, c_size, c_alive = cached
            if (now_m - c_ts) < _TICKET_PROBE_CACHE_TTL_SEC and c_mtime_ns == st.st_mtime_ns and c_size == st.st_size:
                return c_alive

    allow_perm = sys.platform == "win32"
    meta: dict[str, Any] | None = None
    read_transient_err = False
    try:
        raw = ticket_path.read_text(encoding="utf-8", errors="replace").strip()
        if raw.startswith("{"):
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                meta = parsed
    except FileNotFoundError:
        with _TICKET_PROBE_LOCK:
            _TICKET_PROBE_CACHE.pop(ck, None)
        return False
    except OSError:
        # Windows sharing violation (PermissionError) or transient I/O error while a peer writes/flushes:
        # fall back to filename PID check, and conservatively return True if unparseable!
        read_transient_err = True
    except Exception:
        meta = None

    alive = True
    if meta is not None and meta.get("pid") is not None:
        raw_pid = meta["pid"]
        if isinstance(raw_pid, bool):
            alive = False
        else:
            try:
                pid = int(raw_pid)
            except (TypeError, ValueError):
                pid = 0
            if pid <= 0:
                alive = False
            else:
                rec_boot = str(meta.get("boot_id") or "")
                cur_boot = host_boot_id()
                if rec_boot and cur_boot and not boot_id_matches(rec_boot, cur_boot):
                    alive = False
                elif not pid_is_alive(pid, treat_permission_error_alive=allow_perm):
                    alive = False
                else:
                    rec_start = str(meta.get("proc_start") or "")
                    if rec_start:
                        cur_start = process_start_id(pid)
                        if cur_start and cur_start != rec_start:
                            alive = False
    else:
        m = _TICKET_NAME_RE.match(ticket_path.name)
        if m:
            pid = int(m.group(2))
            alive = pid > 0 and pid_is_alive(pid, treat_permission_error_alive=allow_perm)
        elif read_transient_err:
            alive = True
        else:
            alive = (time.time() - st.st_mtime) < 15.0

    with _TICKET_PROBE_LOCK:
        _TICKET_PROBE_CACHE[ck] = (now_m, st.st_mtime_ns, st.st_size, alive)
    return alive


def _read_ticket_conflict_key(ticket_path: Path) -> str | None:
    """Return the ticket's `conflict_key` string, or `None` if unreadable/unparseable."""
    try:
        raw = ticket_path.read_text(encoding="utf-8", errors="replace").strip()
        if not raw.startswith("{"):
            return None
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return None
        return str(parsed.get("conflict_key") or "").strip()
    except FileNotFoundError:
        return ""
    except (OSError, ValueError, TypeError):
        return None


def _handoff_atomic_conflict_keys(cfg: FleetConfig, raw_meta: dict[str, Any]) -> set[str]:
    """Return conflict root keys for an `atomic_multi` handoff metadata object (empty for non-atomic)."""
    if raw_meta.get("bundle_type") != "atomic_multi":
        return set()
    item_ids: list[str] = []
    raw_items = raw_meta.get("items")
    if isinstance(raw_items, list):
        for it in raw_items:
            if isinstance(it, dict):
                pid = str(it.get("problem_id") or it.get("problem") or "").strip()
                if pid:
                    item_ids.append(pid)
    if not item_ids:
        for key in ("bundle_root", "problem_id", "problem"):
            val = str(raw_meta.get(key) or "").strip()
            if val:
                item_ids.append(val)
                break
    if not item_ids:
        return set()
    return _conflict_key_set(_bundle_conflict_key(cfg, item_ids))


def _active_atomic_conflict_keys(cfg: FleetConfig) -> set[str]:
    """Collect conflict root keys held by live atomic FIFO tickets or in-flight atomic handoffs."""
    keys: set[str] = set()
    tdir = cfg.paths.atomic_tickets_dir
    if tdir.is_dir():
        for tp in tdir.glob("*.ticket"):
            try:
                if _ticket_released_marker(tp).is_file() or not _atomic_ticket_owner_is_alive(tp):
                    continue
                keys.update(_conflict_key_set(_read_ticket_conflict_key(tp)))
            except OSError:
                continue
    pdir = cfg.paths.handoff_processing
    if pdir.is_dir():
        for pf in pdir.glob("*.json"):
            try:
                if is_link_or_junction(pf):
                    continue
                meta = json.loads(pf.read_text(encoding="utf-8", errors="replace"))
                if isinstance(meta, dict):
                    keys.update(_handoff_atomic_conflict_keys(cfg, meta))
            except (OSError, ValueError, TypeError):
                continue
    return keys


def _acquire_atomic_fifo_ticket(
    cfg: FleetConfig,
    label: str,
    timeout_sec: float = 900.0,
    *,
    poll_sec: float = 0.5,
    heartbeat_fn: Callable[[], None] | None = None,
    heartbeat_interval_sec: float = 300.0,
    max_concurrency: int = 1,
    conflict_key: str = "",
) -> Path:
    """Acquire a strict nanosecond FIFO verification ticket in `cfg.paths.atomic_tickets_dir`."""
    _drain_deferred_ticket_unlinks()
    tdir = cfg.paths.atomic_tickets_dir
    tdir.mkdir(parents=True, exist_ok=True)
    pid = os.getpid()
    boot = host_boot_id()
    pstart = process_start_id(pid)
    eff_slots = max(1, int(max_concurrency or 1))
    my_ck = str(conflict_key or "").strip()
    my_ck_set = _conflict_key_set(my_ck)

    my_ticket: Path | None = None
    for _ in range(10):
        ts_ns = time.time_ns()
        nonce = uuid.uuid4().hex[:8]
        cand = tdir / f"{ts_ns:020d}_{pid}_{nonce}.ticket"
        payload = (
            json.dumps(
                {
                    "label": str(label or "atomic"),
                    "pid": pid,
                    "boot_id": boot,
                    "proc_start": pstart,
                    "ts_ns": ts_ns,
                    "ts_epoch": round(time.time(), 3),
                    "conflict_key": my_ck,
                },
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
        try:
            fd = os.open(str(cand), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            write_ok = False
            try:
                view = memoryview(payload)
                written = 0
                while written < len(payload):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write allocating FIFO ticket")
                    written += n
                try:
                    os.fsync(fd)
                except OSError:
                    pass
                write_ok = True
            except BaseException:
                try:
                    os.close(fd)
                except OSError:
                    pass
                if not write_ok:
                    _unlink_with_retry(cand, attempts=6, fallback_empty=False)
                raise
            else:
                os.close(fd)
            my_ticket = cand
            break
        except FileExistsError:
            continue

    if my_ticket is None:
        raise RuntimeError(f"Could not allocate atomic FIFO ticket in {tdir}")

    wait_start = time.monotonic()
    last_hb = wait_start
    hb_interval = max(0.01, float(heartbeat_interval_sec))
    deadline = wait_start + max(0.05, float(timeout_sec))
    try:
        while True:
            _drain_deferred_ticket_unlinks()
            tickets = sorted(tdir.glob("*.ticket"), key=_ticket_sort_key)
            blocked = False
            active_older = 0
            for tp in tickets:
                if tp == my_ticket:
                    break
                if _ticket_released_marker(tp).is_file():
                    if _unlink_with_retry(tp, attempts=2, fallback_empty=False):
                        _unlink_with_retry(_ticket_released_marker(tp), attempts=2, fallback_empty=False)
                        _unlink_with_retry(_ticket_active_marker(tp), attempts=2, fallback_empty=False)
                    continue
                if not _atomic_ticket_owner_is_alive(tp):
                    try:
                        tp.unlink(missing_ok=True)
                        _unlink_with_retry(_ticket_active_marker(tp), attempts=2, fallback_empty=False)
                        _unlink_with_retry(_ticket_released_marker(tp), attempts=2, fallback_empty=False)
                        continue
                    except OSError:
                        blocked = True
                        active_older += 1
                        break
                is_active = _ticket_active_marker(tp).is_file()
                if eff_slots <= 1:
                    blocked = True
                    break
                if is_active:
                    active_older += 1
                    if active_older >= eff_slots:
                        blocked = True
                        break
                other_ck = _read_ticket_conflict_key(tp)
                other_ck_set = _conflict_key_set(other_ck)
                if other_ck is None or not my_ck_set or not other_ck_set or bool(my_ck_set & other_ck_set):
                    blocked = True
                    break
            if not blocked:
                try:
                    atomic_write_text(_ticket_active_marker(my_ticket), f"{pid}\n")
                except OSError:
                    pass
                return my_ticket
            now_m = time.monotonic()
            remaining = deadline - now_m
            if remaining <= 0:
                raise TimeoutError(
                    f"Timed out after {timeout_sec:.0f}s waiting for atomic FIFO ticket ({label})"
                )
            if (now_m - last_hb) >= hb_interval:
                live_list = [tp for tp in tickets if tp == my_ticket or _atomic_ticket_owner_is_alive(tp)]
                pos = (live_list.index(my_ticket) + 1) if my_ticket in live_list else 1
                elapsed = int(now_m - wait_start)
                print(
                    f"[atomic-queue] waiting in FIFO pos={pos}/{max(1, len(live_list))} "
                    f"elapsed={elapsed}s ({label}) - NOT hung",
                    flush=True,
                )
                if callable(heartbeat_fn):
                    try:
                        heartbeat_fn()
                    except Exception:
                        pass
                last_hb = now_m
            time.sleep(min(max(0.05, float(poll_sec)), remaining))
    except BaseException:
        _release_atomic_fifo_ticket(my_ticket)
        raise


def _release_atomic_fifo_ticket(ticket_path: Path | None) -> None:
    """Release a previously acquired atomic FIFO verification ticket (40-attempt retry + tombstone)."""
    if ticket_path is None:
        return
    p = Path(ticket_path)
    _unlink_with_retry(_ticket_active_marker(p), attempts=6, fallback_empty=False)
    last_exc: OSError | None = None
    for attempt in range(40):
        try:
            p.unlink(missing_ok=True)
            _unlink_with_retry(_ticket_released_marker(p), attempts=4, fallback_empty=False)
            with _DEFERRED_TICKET_LOCK:
                _DEFERRED_TICKET_UNLINKS.discard(p)
            return
        except FileNotFoundError:
            _unlink_with_retry(_ticket_released_marker(p), attempts=4, fallback_empty=False)
            with _DEFERRED_TICKET_LOCK:
                _DEFERRED_TICKET_UNLINKS.discard(p)
            return
        except OSError as exc:
            last_exc = exc
            if not (isinstance(exc, PermissionError) or getattr(exc, "winerror", None) in (5, 32, 33)):
                break
            if attempt + 1 < 40:
                time.sleep(min(0.05, 0.005 * (attempt + 1)))
    # All 40 retries failed: write released tombstone honored by waiters and queue for retry!
    try:
        atomic_write_text(_ticket_released_marker(p), f"{os.getpid()} {time.time():.3f}\n")
    except OSError:
        pass
    with _DEFERRED_TICKET_LOCK:
        _DEFERRED_TICKET_UNLINKS.add(p)
    print(
        f"[warn] deferred unlink of FIFO ticket {p.name} after 40 attempts (tombstone written): {last_exc}",
        file=sys.stderr,
        flush=True,
    )


def _has_site_wait_rows(batch_dir: Path) -> bool:
    return _count_tsv_rows(batch_dir / "site-wait.tsv") > 0


def _try_sync_fork_upstream(
    cfg: FleetConfig,
    reason: str,
    *,
    cooldown_sec: float | None = None,
) -> dict[str, Any] | None:
    """Best-effort fork `main` sync with cooldown and `api.github.com` backoff gating."""
    sub_cfg = cfg.data.get("submission", {}) if isinstance(cfg.data, dict) else {}
    if isinstance(sub_cfg, dict) and not bool(sub_cfg.get("fork_sync_enabled", True)):
        return None
    if cooldown_sec is None:
        raw_cd = sub_cfg.get("fork_sync_cooldown_sec", _FORK_SYNC_COOLDOWN_SEC) if isinstance(sub_cfg, dict) else _FORK_SYNC_COOLDOWN_SEC
        try:
            eff_cd = float(raw_cd)
            if not math.isfinite(eff_cd) or eff_cd < 0.0:
                eff_cd = _FORK_SYNC_COOLDOWN_SEC
        except (TypeError, ValueError):
            eff_cd = _FORK_SYNC_COOLDOWN_SEC
    else:
        eff_cd = max(0.0, float(cooldown_sec))

    try:
        if time.time() < _read_api_backoff_until(cfg, host="api.github.com"):
            return {"ok": False, "skipped": True, "status": "backoff", "message": "api.github.com backoff active"}
    except Exception:
        pass

    cd_key = os.path.normcase(os.path.abspath(str(cfg.paths.api_backoff_file)))
    blocked_key = f"{cd_key}::blocked_until"
    now_m = time.monotonic()
    now_e = time.time()
    with _FORK_SYNC_LOCK:
        blocked_until_m = _FORK_SYNC_BLOCKED_UNTIL_MONO.get(cd_key, 0.0)
        if blocked_until_m > now_m:
            return {"ok": False, "skipped": True, "status": "cooldown", "message": "fork sync scope-blocked cooldown active"}
        last_m = _FORK_SYNC_LAST_MONO.get(cd_key)
        if eff_cd > 0.0 and last_m is not None and (now_m - last_m) < eff_cd:
            return {"ok": False, "skipped": True, "status": "cooldown", "message": "fork sync cooldown active"}

    fs_file = cfg.paths.claims_dir / "fork_sync_state.json"
    fs_lock = fs_file.with_name(fs_file.name + ".lock")
    if not is_link_or_junction(fs_file) and fs_file.is_file():
        try:
            fs_data = json.loads(fs_file.read_text(encoding="utf-8", errors="replace"))
            if isinstance(fs_data, dict):
                raw_blocked_e = float(fs_data.get(blocked_key) or 0.0)
                if math.isfinite(raw_blocked_e) and raw_blocked_e > now_e and raw_blocked_e <= (now_e + _FORK_SYNC_WORKFLOW_SCOPE_COOLDOWN_SEC + 60.0):
                    with _FORK_SYNC_LOCK:
                        _FORK_SYNC_BLOCKED_UNTIL_MONO[cd_key] = now_m + (raw_blocked_e - now_e)
                    return {"ok": False, "skipped": True, "status": "cooldown", "message": "fork sync scope-blocked cooldown active"}
                if eff_cd > 0.0:
                    prev_e = float(fs_data.get(cd_key) or 0.0)
                    if math.isfinite(prev_e) and prev_e > 0.0 and prev_e <= (now_e + 60.0) and (now_e - prev_e) < eff_cd:
                        return {"ok": False, "skipped": True, "status": "cooldown", "message": "fork sync cooldown active"}
        except (OSError, ValueError, TypeError):
            pass

    def _persist_fs_fields(updates: dict[str, float]) -> None:
        if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(fs_file) or is_link_or_junction(fs_lock):
            return
        try:
            fs_file.parent.mkdir(parents=True, exist_ok=True)
            with file_lock(fs_lock, timeout_sec=5.0) as have_lock:
                if have_lock and not is_link_or_junction(fs_file):
                    fs_data: dict[str, Any] = {}
                    if fs_file.is_file():
                        try:
                            parsed = json.loads(fs_file.read_text(encoding="utf-8", errors="replace"))
                            if isinstance(parsed, dict):
                                fs_data = parsed
                        except (OSError, ValueError, TypeError):
                            fs_data = {}
                    fs_data.update(updates)
                    atomic_write_text(fs_file, json.dumps(fs_data, sort_keys=True, separators=(",", ":")) + "\n")
        except OSError:
            pass

    with _FORK_SYNC_LOCK:
        _FORK_SYNC_LAST_MONO[cd_key] = now_m
    _persist_fs_fields({cd_key: round(now_e, 3)})

    try:
        res = sync_github_fork_upstream(cfg)
        st = str(res.get("status") or "")
        msg = str(res.get("message") or "")
        if not res.get("ok") and not res.get("skipped"):
            if st == "http_422" and "workflow" in msg.lower():
                with _FORK_SYNC_LOCK:
                    _FORK_SYNC_BLOCKED_UNTIL_MONO[cd_key] = now_m + _FORK_SYNC_WORKFLOW_SCOPE_COOLDOWN_SEC
                _persist_fs_fields({blocked_key: round(now_e + _FORK_SYNC_WORKFLOW_SCOPE_COOLDOWN_SEC, 3)})
            elif st == "http_429" or (st == "http_403" and re.search(r"rate\s*limit|secondary|abuse", msg, re.I)):
                _record_api_backoff(cfg, 60.0, f"merge-upstream {st}: {msg[:120]}", host="api.github.com")
            print(
                f"[warn] fork sync ({reason}) did not succeed ({st}): "
                f"{msg[:160]}",
                file=sys.stderr,
                flush=True,
            )
        return res
    except Exception as exc:
        print(f"[warn] fork sync ({reason}) raised error: {exc}", file=sys.stderr, flush=True)
        return {"ok": False, "status": "error", "message": str(exc)}


def seed_oma_upstream_ref(
    sub_oma: Path,
    *,
    git_bin: str = "git",
    git_env: dict[str, str] | None = None,
    cfg: FleetConfig | None = None,
    holds_send_lock: bool = False,
) -> str:
    """Ensure `refs/oma/upstream/lefttosolve2/open-math-agents` and its `.oma` stamp match local upstream main."""
    tip_sha = ""
    rem_sha = ""
    oma_sha = ""
    for ref_name in ("refs/remotes/upstream/main", "refs/oma/upstream/lefttosolve2/open-math-agents"):
        try:
            rev = run_managed_subprocess(
                [git_bin, "-C", str(sub_oma), "rev-parse", "--verify", f"{ref_name}^{{commit}}"],
                env=git_env,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        cand = (rev.stdout or "").strip() if rev.returncode == 0 else ""
        if re.fullmatch(r"[0-9a-f]{40}", cand):
            if ref_name == "refs/remotes/upstream/main":
                rem_sha = cand
            else:
                oma_sha = cand
    tip_sha = rem_sha or oma_sha
    if not tip_sha:
        return ""
    update_ok = True
    if rem_sha and oma_sha != rem_sha:
        lock_tok: str | None = None
        if cfg is not None and not holds_send_lock:
            lock_tok = _acquire_send_lock(cfg, "seed-oma-ref")
            if lock_tok is None:
                return oma_sha
        try:
            try:
                upd = run_managed_subprocess(
                    [git_bin, "-C", str(sub_oma), "update-ref", "refs/oma/upstream/lefttosolve2/open-math-agents", rem_sha],
                    env=git_env,
                    timeout=10,
                )
                update_ok = upd.returncode == 0
            except (OSError, subprocess.SubprocessError):
                update_ok = False
        finally:
            if lock_tok:
                _release_send_lock(cfg, lock_tok)
    stamp_sha = rem_sha if (rem_sha and update_ok) else oma_sha
    if not stamp_sha:
        return ""
    try:
        stamp_path = sub_oma / ".oma" / "upstream.lefttosolve2.open-math-agents"
        if not is_link_or_junction(stamp_path.parent) and not is_link_or_junction(stamp_path):
            stamp_path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_text(stamp_path, f"{int(time.time())} {stamp_sha}\n")
    except OSError:
        pass
    return stamp_sha


def _resolve_send_credit_identity(cfg: FleetConfig) -> tuple[str, str]:
    """Derive clean non-empty `(OMA_AGENT, OMA_MODEL)` attribution for `oma.sh send`."""
    harnesses = sorted({str(p.get("harness") or "").strip().lower() for p in cfg.pools if isinstance(p, dict) and p.get("harness")})
    models = sorted(
        {
            str(p.get("model") or "").strip()
            for p in cfg.pools
            if isinstance(p, dict) and str(p.get("model") or "").strip() and str(p.get("model") or "").strip().lower() != "default"
        }
    )
    agent = harnesses[0] if len(harnesses) == 1 else "lts-fleet"
    if len(models) == 1:
        model = models[0]
    elif models:
        model = "+".join(models[:3])
    elif len(harnesses) == 1:
        model = f"{harnesses[0]}-default"
    else:
        model = "+".join(harnesses[:3]) or "lts-fleet"
    return agent, model


def _find_unmerged_parent_reductions(
    sub_oma: Path,
    problem_id: str,
    *,
    git_bin: str,
    git_env: dict[str, str],
) -> tuple[list[str], bool]:
    """Return `(missing_parent_reductions, has_upstream_main_ref)` using tree-only `git ls-tree`."""
    chk = run_managed_subprocess(
        [git_bin, "-C", str(sub_oma), "rev-parse", "--verify", "-q", "refs/remotes/upstream/main"],
        env=git_env,
        timeout=10,
    )
    if chk.returncode != 0:
        return [], False
    candidates: list[str] = []
    seen: set[str] = set()
    for base_id, branch in all_parent_branches(problem_id):
        if not base_id or not branch:
            continue
        red_id = f"{base_id}.{branch}"
        if red_id == problem_id or red_id in seen or not is_reduction_id(red_id):
            continue
        seen.add(red_id)
        candidates.append(red_id)
    if not candidates:
        return [], True
    rel_paths = [f"reductions/{red_id}.lean" for red_id in candidates]
    ls_env = dict(git_env)
    ls_env["GIT_NO_LAZY_FETCH"] = "1"
    ex = run_managed_subprocess(
        [git_bin, "-C", str(sub_oma), "ls-tree", "--name-only", "refs/remotes/upstream/main", "--", *rel_paths],
        env=ls_env,
        timeout=10,
    )
    if ex.returncode != 0:
        return [], False
    present = {line.strip().replace("\\", "/") for line in (ex.stdout or "").splitlines() if line.strip()}
    missing = [red_id for red_id in candidates if f"reductions/{red_id}.lean" not in present]
    return missing, True


def _parent_reductions_accepted_locally(cfg: FleetConfig, parent_ids: list[str]) -> bool:
    """Return True iff every `parent_id` already appears in local `site.tsv` or `sent.tsv`."""
    if not parent_ids:
        return True
    accepted_rels: set[str] = set()
    for oma_repo in cfg.paths.all_oma_repos():
        bdir = oma_repo / ".oma" / "batch"
        if not bdir.is_dir() or is_link_or_junction(bdir):
            continue
        for bf in ("site.tsv", "sent.tsv"):
            fp = bdir / bf
            if not fp.is_file() or is_link_or_junction(fp):
                continue
            rels, _ = parse_batch_tsv_entries(fp, is_site_tsv=(bf == "site.tsv"))
            accepted_rels.update(rels)
    return all(f"reductions/{pid}.lean" in accepted_rels for pid in parent_ids)


def _repo_upstream_is_blobless(repo_dir: Path, *, git_bin: str = "git") -> bool:
    """Return True if `repo_dir` configures `remote.upstream` as a blobless promisor remote."""
    del git_bin  # Pure-Python config read avoids extra git subprocesses.
    common_dir = _resolve_git_common_dir(repo_dir)
    if common_dir is None:
        return False
    cfg_path = common_dir / "config"
    if is_link_or_junction(cfg_path) or not cfg_path.is_file():
        return False
    try:
        text = cfg_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    in_upstream = False
    has_blob_none = False
    has_promisor = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            hdr = line[1:-1].strip()
            in_upstream = bool(re.fullmatch(r'remote\s+"upstream"', hdr, re.I))
            continue
        if not in_upstream or "=" not in line:
            continue
        key, val = line.split("=", 1)
        k_norm = key.strip().lower()
        v_norm = val.strip().lower()
        if k_norm == "partialclonefilter":
            has_blob_none = v_norm == "blob:none"
        elif k_norm == "promisor":
            has_promisor = v_norm == "true"
    return has_blob_none and has_promisor


def _run_oma_send(
    cfg: FleetConfig,
    sub_oma: Path,
    sub_fc: Path,
    watchdog_sec: int,
    *,
    sync_fork: bool = False,
    skip_pre_fetch: bool = False,
    batch_send_limit: int | None = None,
) -> tuple[int, str]:
    """Run upstream `oma.sh send` with process-tree timeout cleanup, dual lockdir cleanup, fork sync, and CRLF fix."""
    reload_fn = getattr(cfg, "reload_if_changed", None)
    if callable(reload_fn):
        try:
            reload_fn()
        except Exception:
            pass
    bash = cfg.resolve_bash()
    if not bash:
        return 127, "ERROR: bash not found for oma.sh send"
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    batch_dir = sub_oma / ".oma" / "batch"
    _cleanup_dead_batch_locks(sub_oma, after_kill=False)
    normalize_batch_tsv_crlf(batch_dir, cfg=cfg, holds_checkout_lock=True)

    sub_cfg = cfg.data.get("submission", {}) if isinstance(cfg.data, dict) else {}
    if not isinstance(sub_cfg, dict):
        sub_cfg = {}
    submit_mode = str(sub_cfg.get("mode", "site")).strip().lower()
    fork_sync_enabled = bool(sub_cfg.get("fork_sync_enabled", True))
    fork_synced = False
    if fork_sync_enabled and (sync_fork or submit_mode == "pr"):
        _try_sync_fork_upstream(cfg, reason=("pr_mode" if submit_mode == "pr" else "pre_send_fallback"))
        fork_synced = True

    pre_target_ref = _DEFAULT_UPSTREAM_TARGET_REF
    pre_rem_url = _resolve_git_remote_url(sub_oma, "upstream", git_bin=git_bin)
    sub_is_shallow = _repo_is_shallow(sub_oma)
    sub_is_blobless = _repo_upstream_is_blobless(sub_oma, git_bin=git_bin)

    # Shallow-aware blobless pre-sync of upstream/main (coalesced + 429-gated across processes)
    if not skip_pre_fetch:
        if pre_rem_url and not _upstream_fetch_in_429_backoff(
            sub_oma,
            remote_url=pre_rem_url,
            target_ref=pre_target_ref,
            cfg=cfg,
        ) and not _should_skip_coalesced_fetch(
            sub_oma,
            remote_url=pre_rem_url,
            target_ref=pre_target_ref,
            git_bin=git_bin,
            cfg=cfg,
        ):
            git_env = _github_git_env(cfg)
            pre_fetch_flags = (
                ["--depth=1", "--filter=blob:none", "--no-tags"]
                if sub_is_shallow
                else ["--filter=blob:none", "--no-tags"]
            )
            fallback_flags = ["--depth=1", "--no-tags"] if sub_is_shallow else ["--no-tags"]
            fres = run_managed_subprocess(
                [
                    git_bin,
                    "-C",
                    str(sub_oma),
                    "fetch",
                    *pre_fetch_flags,
                    "upstream",
                    "+refs/heads/main:refs/remotes/upstream/main",
                    "+refs/heads/main:refs/oma/upstream/lefttosolve2/open-math-agents",
                ],
                env=git_env,
                timeout=30,
            )
            if fres.returncode != 0 and re.search(
                r"filter|uploadpack\.allowFilter|does not support",
                f"{fres.stderr}\n{fres.stdout}",
                re.I,
            ):
                fres = run_managed_subprocess(
                    [
                        git_bin,
                        "-C",
                        str(sub_oma),
                        "fetch",
                        *fallback_flags,
                        "upstream",
                        "+refs/heads/main:refs/remotes/upstream/main",
                        "+refs/heads/main:refs/oma/upstream/lefttosolve2/open-math-agents",
                    ],
                    env=git_env,
                    timeout=30,
                )
            if fres.returncode == 0:
                _record_upstream_fetch_ok(
                    sub_oma,
                    remote_url=pre_rem_url,
                    target_ref=pre_target_ref,
                    git_bin=git_bin,
                    cfg=cfg,
                )
            else:
                _invalidate_upstream_fetch_cache(
                    sub_oma,
                    remote_url=pre_rem_url,
                    target_ref=pre_target_ref,
                    git_bin=git_bin,
                    cfg=cfg,
                )
                raw_err = f"{fres.stderr}\n{fres.stdout}"
                if re.search(r"HTTP\s*429|error:\s*429|rate\s*limit", raw_err, re.I):
                    _record_upstream_fetch_429_backoff(
                        sub_oma,
                        remote_url=pre_rem_url,
                        target_ref=pre_target_ref,
                        cfg=cfg,
                    )
                err_note = redact_text_secrets((fres.stderr or fres.stdout).strip())[:200]
                print(f"[warn] pre-send git fetch upstream failed (rc={fres.returncode}): {err_note}", file=sys.stderr, flush=True)

    seed_oma_upstream_ref(sub_oma, git_bin=git_bin, git_env=_github_git_env(cfg), cfg=cfg, holds_send_lock=True)

    send_agent, send_model = _resolve_send_credit_identity(cfg)
    env = cfg.resolve_oma_env(
        sub_fc,
        bash_bin=bash,
        disable_auto_send=False,
        agent=send_agent,
        model=send_model,
    )
    if "OMA_GIT_TIMEOUT" not in os.environ:
        env["OMA_GIT_TIMEOUT"] = str(max(180, min(240, int(watchdog_sec) - 30)))
    env.setdefault("OMA_HINT_SECONDS", "15")
    if "OMA_BATCH_SEND_LIMIT" not in os.environ:
        eff_batch_limit = 15 if batch_send_limit is None else max(4, min(50, int(batch_send_limit)))
        env["OMA_BATCH_SEND_LIMIT"] = str(eff_batch_limit)
    if pre_rem_url and pre_rem_url.startswith("https://") and (sub_is_shallow or sub_is_blobless):
        norm_url = pre_rem_url if pre_rem_url.endswith(".git") else f"{pre_rem_url}.git"
        env["LTS_OMA_FAST_UPSTREAM_URL"] = norm_url
        env["LTS_OMA_FAST_UPSTREAM_REMOTE"] = "upstream"
        env["LTS_OMA_FAST_UPSTREAM_SHALLOW"] = "1" if sub_is_shallow else "0"
        env["LTS_OMA_FAST_UPSTREAM_BLOBLESS"] = "1" if sub_is_blobless else "0"
    oma_sh = sub_oma / "tools" / "oma.sh"
    if not oma_sh.is_file():
        return 2, f"ERROR: tools/oma.sh not found at {oma_sh}"

    try:
        backoff_unit = float(sub_cfg.get("send_retry_backoff_sec", 15.0))
        if not math.isfinite(backoff_unit) or backoff_unit < 0.0:
            backoff_unit = 15.0
    except (TypeError, ValueError):
        backoff_unit = 15.0

    overall_budget = max(10.0, float(watchdog_sec))
    deadline = time.monotonic() + overall_budget
    try:
        for attempt in range(3):
            rem_timeout = deadline - time.monotonic()
            if rem_timeout <= 0.0:
                cleaned = _cleanup_dead_batch_locks(sub_oma, after_kill=True)
                clean_note = f" [cleaned {', '.join(cleaned)}]" if cleaned else ""
                return 124, f"WATCHDOG_TIMEOUT: oma.sh send exceeded {watchdog_sec}s{clean_note}".strip()
            normalize_batch_tsv_crlf(batch_dir, cfg=cfg, holds_checkout_lock=True)
            proc = run_managed_subprocess(
                [bash, str(oma_sh), "send"],
                cwd=sub_oma,
                env=env,
                timeout=max(1.0, rem_timeout),
            )
            out = (proc.stdout + "\n" + proc.stderr).strip()
            if proc.timed_out:
                # Full child process tree is already killed; clean both lockdirs and return 124 immediately
                # so the daemon releases claims/send.lock and backs off outside the lock.
                cleaned = _cleanup_dead_batch_locks(sub_oma, after_kill=True)
                clean_note = f" [cleaned {', '.join(cleaned)}]" if cleaned else ""
                return 124, f"WATCHDOG_TIMEOUT: oma.sh send exceeded {watchdog_sec}s{clean_note}\n{out}".strip()

            if (
                fork_sync_enabled
                and not fork_synced
                and not _SITE_PENDING_CAP_429_RE.search(out)
                and _SITE_CAP_OR_PR_FALLBACK_RE.search(out)
            ):
                _try_sync_fork_upstream(cfg, reason="site_cap_or_pr_fallback")
                fork_synced = True

            if proc.returncode == 0:
                try:
                    oma_rev = run_managed_subprocess(
                        [
                            git_bin,
                            "-C",
                            str(sub_oma),
                            "rev-parse",
                            "--verify",
                            "refs/oma/upstream/lefttosolve2/open-math-agents^{commit}",
                        ],
                        timeout=10,
                    )
                    oma_sha = (oma_rev.stdout or "").strip() if oma_rev.returncode == 0 else ""
                    if re.fullmatch(r"[0-9a-f]{40}", oma_sha):
                        run_managed_subprocess(
                            [git_bin, "-C", str(sub_oma), "update-ref", _DEFAULT_UPSTREAM_TARGET_REF, oma_sha],
                            timeout=10,
                        )
                        if pre_rem_url:
                            _record_upstream_fetch_ok(
                                sub_oma,
                                remote_url=pre_rem_url,
                                target_ref=_DEFAULT_UPSTREAM_TARGET_REF,
                                git_bin=git_bin,
                                cfg=cfg,
                            )
                except (OSError, subprocess.SubprocessError):
                    pass
                return 0, out
            # Retry AT MOST ONCE for local ref/index/shallow lock contention when sufficient budget remains
            sleep_s = min(3.0, backoff_unit)
            if (
                attempt == 0
                and re.search(r"cannot lock ref|index\.lock|shallow\.lock|Another git process", out, re.I)
                and (deadline - time.monotonic()) > min(30.0, overall_budget * 0.5) + sleep_s
            ):
                _cleanup_stale_git_and_batch_locks(
                    cfg,
                    sub_oma,
                    holds_sub_checkout_lock=True,
                    include_oma_root=False,
                )
                time.sleep(sleep_s)
                continue
            # Bounded LF-normalized retry (up to 3 total attempts) strictly for fast HTTP 429 rate-limits
            # while sending.tsv / queue.tsv still holds unsent rows (slow 429s or site pending-cap 429s
            # release claims/send.lock immediately so other submitters and daemon backoff take over).
            has_pending = (_count_tsv_rows(batch_dir / "sending.tsv") > 0) or (_count_tsv_rows(batch_dir / "queue.tsv") > 0)
            if (
                attempt < 2
                and has_pending
                and not _SITE_PENDING_CAP_429_RE.search(out)
                and re.search(r"http\s*429|too many requests|rate limit", out, re.I)
            ):
                delay = backoff_unit * (attempt + 1)
                if (deadline - time.monotonic() - delay) >= (overall_budget * 0.5):
                    normalize_batch_tsv_crlf(batch_dir, cfg=cfg, holds_checkout_lock=True)
                    if delay > 0:
                        time.sleep(delay)
                    continue
            return proc.returncode, out
    finally:
        normalize_batch_tsv_crlf(batch_dir, cfg=cfg, holds_checkout_lock=True)
    return 1, "unexpected exit from _run_oma_send"


def _acquire_daemon_singleton_lock(cfg: FleetConfig, sub_name: str) -> tuple[Path | None, str]:
    if is_link_or_junction(cfg.paths.handoff_dir):
        return None, f"Refusing to use symlink/junction handoff directory: {cfg.paths.handoff_dir}"
    lock_p = cfg.paths.handoff_dir / f"daemon_{sub_name}.lock"
    if is_link_or_junction(lock_p):
        return None, f"Refusing to use symlink/junction daemon lock: {lock_p}"
    lock_p.parent.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(lock_p):
        return None, f"Refusing to use symlink/junction daemon lock: {lock_p}"

    def _is_stale(lp: Path) -> bool:
        try:
            st = lp.stat()
            raw = lp.read_text(encoding="utf-8", errors="replace").strip()
        except FileNotFoundError:
            return True
        except OSError:
            return False
        age = time.time() - st.st_mtime
        if not raw or not raw.startswith("{"):
            return age > _LOCK_WRITE_GRACE_SEC
        try:
            meta = json.loads(raw, parse_constant=reject_json_constant)
        except (json.JSONDecodeError, ValueError, TypeError):
            return age > _LOCK_WRITE_GRACE_SEC
        if not isinstance(meta, dict):
            return age > _LOCK_WRITE_GRACE_SEC
        if meta.get("sub") and str(meta.get("sub")).strip().lower() != sub_name.strip().lower():
            return True
        if meta.get("pid"):
            return not lock_owner_is_alive(meta, require_verified_identity=True)
        return age > _LOCK_WRITE_GRACE_SEC

    token = uuid.uuid4().hex
    payload = (
        json.dumps(
            {
                "sub": sub_name,
                "pid": os.getpid(),
                "boot_id": host_boot_id(),
                "proc_start": process_start_id(os.getpid()),
                "token": token,
                "ts": time.time(),
            }
        )
        + "\n"
    )
    fd = acquire_reapable_lock(
        lock_p,
        payload=payload,
        is_stale_fn=_is_stale,
        timeout_sec=0.0,
    )
    if fd is None:
        try:
            meta = json.loads(lock_p.read_text(encoding="utf-8", errors="replace"))
            if isinstance(meta, dict) and meta.get("pid"):
                return None, f"Submitter '{sub_name}' is already running (pid={meta.get('pid')})."
        except Exception:
            pass
        return None, f"Submitter '{sub_name}' lock held concurrently."
    try:
        os.close(fd)
    except OSError:
        pass
    return lock_p, token


def _daemon_owner_is_dead(cfg: FleetConfig, owner_name: str) -> bool:
    lp = cfg.paths.handoff_dir / f"daemon_{owner_name}.lock"
    if not lp.is_file():
        # Check heartbeat fallback if no lock exists
        hb = cfg.paths.handoff_dir / f"daemon_{owner_name}.heartbeat"
        if not hb.is_file():
            return True
        try:
            return (time.time() - hb.stat().st_mtime) > 300.0
        except OSError:
            return True
    try:
        raw = lp.read_text(encoding="utf-8", errors="replace").strip()
        if not raw:
            return (time.time() - lp.stat().st_mtime) > _LOCK_WRITE_GRACE_SEC
        meta = json.loads(raw)
        if not isinstance(meta, dict) or not meta.get("pid"):
            return (time.time() - lp.stat().st_mtime) > _LOCK_WRITE_GRACE_SEC
        return not lock_owner_is_alive(meta)
    except FileNotFoundError:
        hb = cfg.paths.handoff_dir / f"daemon_{owner_name}.heartbeat"
        if not hb.is_file():
            return True
        try:
            return (time.time() - hb.stat().st_mtime) > 300.0
        except OSError:
            return True
    except Exception:
        try:
            return (time.time() - lp.stat().st_mtime) > _LOCK_WRITE_GRACE_SEC
        except OSError:
            return False


def _resolve_stage_path(cfg: FleetConfig, raw_stage: str, fallback_dir: Path) -> Path | None:
    """Resolve a staged `.lean` file strictly inside `fallback_dir` or `handoff/pending/`.

    Rejects external absolute paths, path traversal (`..`), multi-segment relative paths,
    UNC/network paths, symlinks, NTFS junctions, and non-regular files by returning `None`.
    """
    if not isinstance(raw_stage, str):
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_stage):
        return None
    raw_s = raw_stage.strip()
    if not raw_s or "\x00" in raw_s or is_unc_or_network_path(raw_s):
        return None

    parts_norm = [seg for seg in raw_s.replace("\\", "/").split("/") if seg]
    if not parts_norm or any(seg == ".." for seg in parts_norm):
        return None

    allowed_bases: list[Path] = []
    seen_bases: set[Path] = set()
    for base in (fallback_dir, cfg.paths.handoff_pending):
        if base is None or is_link_or_junction(base) or not base.is_dir():
            continue
        try:
            b_res = base.resolve()
        except (OSError, RuntimeError):
            continue
        if b_res not in seen_bases:
            seen_bases.add(b_res)
            allowed_bases.append(b_res)
    if not allowed_bases:
        return None

    # Normal case: single-segment bare filename inside fallback_dir or handoff/pending
    if "/" not in raw_s and "\\" not in raw_s and ":" not in raw_s and raw_s not in (".", ".."):
        for base in allowed_bases:
            cand = base / raw_s
            if is_link_or_junction(cand):
                return None
            try:
                resolved = ensure_contained_path(cand, base, allow_missing=False, require_file=True)
            except ValueError:
                continue
            if resolved.parent == base:
                return resolved
        return None

    # Absolute path: ONLY accept if it ALREADY resolves directly inside fallback_dir or handoff/pending
    p = Path(raw_s)
    if p.is_absolute():
        if is_link_or_junction(p):
            return None
        for base in allowed_bases:
            try:
                resolved = ensure_contained_path(p, base, allow_missing=False, require_file=True)
            except ValueError:
                continue
            if resolved.parent == base:
                return resolved
    return None


def _cleanup_lease_on_drop(
    cfg: FleetConfig,
    sub_oma: Path,
    prob: str,
    lease_uuid: str,
    reason: str = "other",
    *,
    unlink_local: bool = True,
) -> None:
    clean_lease = _sanitize_lease_token(lease_uuid)
    if clean_lease:
        release_desk_lease(clean_lease, reason=reason, cfg=cfg)
    if not unlink_local or not clean_lease:
        return
    try:
        safe_prob = validate_problem_id(prob)
    except ValueError:
        return
    # Never wipe an active or restored local lease file if it holds a different lease
    # or if `clean_lease` is still referenced by queue.tsv / sending.tsv.
    bdir = sub_oma / ".oma" / "batch"
    for bf_name in ("queue.tsv", "sending.tsv"):
        bf = bdir / bf_name
        if bf.is_file() and not is_link_or_junction(bf):
            try:
                if clean_lease in _collect_tsv_leases(bf.read_bytes()):
                    return
            except OSError:
                return
    leases_dir = sub_oma / ".oma" / "leases"
    if leases_dir.is_dir() and not is_link_or_junction(leases_dir):
        lf = leases_dir / lease_target_id(safe_prob)
        if not is_link_or_junction(lf) and lf.is_file():
            try:
                cur_val = _sanitize_lease_token(lf.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                return
            if cur_val == clean_lease:
                _unlink_with_retry(lf, fallback_empty=False)


def _rollback_queue_rows(
    batch_dir: Path,
    *,
    drop_rels: set[str] | None = None,
    drop_keys: set[tuple[str, str, str]] | None = None,
) -> None:
    norm_rels = {r.replace("\\", "/") for r in (drop_rels or set()) if r}
    norm_keys = set(drop_keys or set())
    if not norm_rels and not norm_keys:
        return
    guard_path = batch_dir / "lock.guard"
    with file_lock(guard_path, timeout_sec=10.0) as have_lock:
        if not have_lock or _oma_batch_lock_is_live(batch_dir / "lock"):
            return
        q_path = batch_dir / "queue.tsv"
        if not q_path.is_file() or is_link_or_junction(q_path):
            return
        try:
            lines = [
                ln.rstrip("\r\n")
                for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip()
            ]
        except OSError:
            return
        kept: list[str] = []
        for ln in lines:
            if norm_keys and _queue_row_dedup_key(ln) in norm_keys:
                continue
            if norm_rels:
                cols = ln.split("\t")
                rel = (
                    cols[1].strip()
                    if len(cols) >= 2 and cols[0].strip().isdigit()
                    else cols[0].strip()
                ).replace("\\", "/")
                if rel in norm_rels:
                    continue
            kept.append(ln)
        if kept != lines:
            if not kept:
                _unlink_with_retry(q_path, fallback_empty=True)
            else:
                try:
                    atomic_write_bytes(q_path, ("\n".join(kept) + "\n").encode("utf-8"))
                except OSError:
                    pass


def _atomic_journals_dir(sub_oma: Path) -> Path:
    return sub_oma / ".oma" / "batch" / "journals"


def _atomic_journal_path(sub_oma: Path, orig_name: str) -> Path:
    digest = hashlib.sha256(str(orig_name).encode("utf-8", errors="replace")).hexdigest()[:24]
    return _atomic_journals_dir(sub_oma) / f"{digest}.json"


def _has_atomic_journal_on_disk(sub_oma: Path, orig_name: str) -> bool:
    """Return True if an unrecovered atomic bundle journal still exists on disk for `orig_name`."""
    if not orig_name:
        return False
    jp = _atomic_journal_path(sub_oma, orig_name)
    return jp.is_file() and not is_link_or_junction(jp)


def _write_atomic_journal(sub_oma: Path, orig_name: str, data: dict[str, Any]) -> Path:
    jp = _atomic_journal_path(sub_oma, orig_name)
    jp.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(jp, json.dumps(data, separators=(",", ":")) + "\n")
    return jp


def _strip_leading_iso_tsv_col(line: str) -> str:
    """Strip a leading ISO-8601 timestamp column (e.g. from `quarantined.tsv`) when present."""
    s = (line or "").rstrip("\r\n")
    if not s:
        return ""
    cols = s.split("\t")
    if len(cols) >= 2:
        c0 = cols[0].strip()
        if (
            c0
            and not c0.isdigit()
            and "/" not in c0
            and "\\" not in c0
            and not c0.endswith(".lean")
            and ("T" in c0 or "Z" in c0 or "-" in c0)
        ):
            return "\t".join(cols[1:])
    return s


def _parse_manifest_row_rel_sha(bf: str, line: str) -> tuple[str, str, str]:
    """Parse one non-`site.tsv` batch manifest row into `(rel_path, blob_sha_lower, target)`.

    - `sent.tsv`: canonical `<ts>\t<sub>\t<rel>\t<blob_sha>...` (`cols[2]=rel`, `cols[3]=sha`),
      falling back to queue-style or path-only when SHA is unavailable.
    - `quarantined.tsv`, `dropped.tsv`, `site-wait.tsv`: strip optional leading ISO timestamp column
      before `_queue_row_dedup_key`, matching by `(rel, sha)` whenever a valid blob SHA is present
      and falling back to path-only when SHA is unavailable.
    - `queue.tsv`, `sending.tsv`: canonical `_queue_row_dedup_key`.
    """
    s = (line or "").rstrip("\r\n")
    if not s:
        return "", "", ""
    if bf in ("queue.tsv", "sending.tsv"):
        key = _queue_row_dedup_key(s)
        return key if key is not None else ("", "", "")

    if bf == "sent.tsv":
        cols = s.split("\t")
        if len(cols) >= 4:
            rel = cols[2].strip().replace("\\", "/")
            sha = cols[3].strip().lower()
            if rel and _HEX_BLOB_RE.fullmatch(sha):
                stem = Path(rel).stem
                return rel, sha, lease_target_id(stem) if stem else ""
        if len(cols) >= 3 and cols[0].strip().isdigit():
            rel = cols[1].strip().replace("\\", "/")
            sha = cols[2].strip().lower()
            if rel and _HEX_BLOB_RE.fullmatch(sha):
                target = cols[3].strip() if len(cols) >= 4 else (lease_target_id(Path(rel).stem) if Path(rel).stem else "")
                return rel, sha, target
        for col in cols:
            c = col.strip().replace("\\", "/")
            if c.startswith(("proofs/", "reductions/", "statements/")) and c.endswith(".lean"):
                stem = Path(c).stem
                return c, "", lease_target_id(stem) if stem else ""
        return "", "", ""

    # quarantined.tsv / dropped.tsv / site-wait.tsv
    stripped = _strip_leading_iso_tsv_col(s)
    key = _queue_row_dedup_key(stripped)
    if key is not None and key[0] and key[1] and _HEX_BLOB_RE.fullmatch(key[1]):
        return key
    for cand_line in (stripped, s):
        cols = cand_line.split("\t")
        if len(cols) >= 4:
            rel = cols[2].strip().replace("\\", "/")
            sha = cols[3].strip().lower()
            if rel.startswith(("proofs/", "reductions/", "statements/")) and rel.endswith(".lean") and _HEX_BLOB_RE.fullmatch(sha):
                stem = Path(rel).stem
                return rel, sha, lease_target_id(stem) if stem else ""
    for col in stripped.split("\t"):
        c = col.strip().replace("\\", "/")
        if c.startswith(("proofs/", "reductions/", "statements/")) and c.endswith(".lean"):
            stem = Path(c).stem
            return c, "", lease_target_id(stem) if stem else ""
    return "", "", ""


def _load_oma_checkout_rel_paths(oma_dir: Path) -> tuple[set[str], set[str], set[tuple[str, str, str]], set[str]]:
    """Return `(active_rels, all_rels, row_keys, site_rels)` for one submitter checkout.

    Includes `sent.tsv` (`cols[2]=rel`, `cols[3]=sha`), accepted `site.tsv` (`receipt ` rows),
    `quarantined.tsv` (with or without leading ISO timestamp), `dropped.tsv`, and `site-wait.tsv`
    so crash recovery matches by `(rel, sha)` whenever a blob SHA is available and falls back to
    path-only (`site_rels`) only when no SHA is recorded.
    """
    active_rels: set[str] = set()
    all_rels: set[str] = set()
    row_keys: set[tuple[str, str, str]] = set()
    site_rels: set[str] = set()
    bdir = oma_dir / ".oma" / "batch"
    for bf in ("queue.tsv", "sending.tsv", "sent.tsv", "site.tsv", "quarantined.tsv", "dropped.tsv", "site-wait.tsv"):
        fp = bdir / bf
        if is_link_or_junction(fp) or not fp.is_file():
            continue
        is_site = bf == "site.tsv"
        rels, _ = parse_batch_tsv_entries(fp, is_site_tsv=is_site)
        if bf in ("queue.tsv", "sending.tsv", "sent.tsv", "site.tsv"):
            all_rels.update(rels)
        if bf in ("queue.tsv", "sending.tsv"):
            active_rels.update(rels)
        if is_site:
            site_rels.update(rels)
            continue
        try:
            for ln in fp.read_text(encoding="utf-8", errors="replace").splitlines():
                rel, sha, target = _parse_manifest_row_rel_sha(bf, ln)
                if not rel:
                    continue
                if sha and _HEX_BLOB_RE.fullmatch(sha):
                    row_keys.add((rel, sha, target))
                elif bf in ("queue.tsv", "sending.tsv"):
                    row_keys.add((rel, "", target))
                else:
                    site_rels.add(rel)
        except OSError:
            pass
    return active_rels, all_rels, row_keys, site_rels


def _load_oma_checkout_recovery_manifests(oma_dir: Path) -> dict[str, Any]:
    """Load per-checkout promotable vs terminal manifest maps for `_recover_orphaned_processing`."""
    promote_shas: dict[str, set[str]] = {}
    promote_path_only_rels: set[str] = set()
    promote_all_rels: set[str] = set()
    terminal_shas: dict[str, set[str]] = {}
    terminal_path_only_rels: set[str] = set()
    terminal_sources: dict[str, set[str]] = {}

    bdir = oma_dir / ".oma" / "batch"
    for bf in ("queue.tsv", "sending.tsv", "sent.tsv", "site.tsv", "site-wait.tsv"):
        fp = bdir / bf
        if is_link_or_junction(fp) or not fp.is_file():
            continue
        is_site = bf == "site.tsv"
        rels, _ = parse_batch_tsv_entries(fp, is_site_tsv=is_site)
        promote_all_rels.update(rels)
        if is_site:
            promote_path_only_rels.update(rels)
            continue
        try:
            for ln in fp.read_text(encoding="utf-8", errors="replace").splitlines():
                rel, sha, _target = _parse_manifest_row_rel_sha(bf, ln)
                if not rel:
                    continue
                promote_all_rels.add(rel)
                if sha and _HEX_BLOB_RE.fullmatch(sha):
                    promote_shas.setdefault(rel, set()).add(sha)
                elif bf in ("sent.tsv", "site-wait.tsv"):
                    promote_path_only_rels.add(rel)
        except OSError:
            continue

    for bf in ("quarantined.tsv", "dropped.tsv"):
        fp = bdir / bf
        if is_link_or_junction(fp) or not fp.is_file():
            continue
        try:
            for ln in fp.read_text(encoding="utf-8", errors="replace").splitlines():
                rel, sha, _target = _parse_manifest_row_rel_sha(bf, ln)
                if not rel:
                    continue
                terminal_sources.setdefault(rel, set()).add(bf)
                if sha and _HEX_BLOB_RE.fullmatch(sha):
                    terminal_shas.setdefault(rel, set()).add(sha)
                else:
                    terminal_path_only_rels.add(rel)
        except OSError:
            continue

    return {
        "promote_shas": promote_shas,
        "promote_path_only_rels": promote_path_only_rels,
        "promote_all_rels": promote_all_rels,
        "terminal_shas": terminal_shas,
        "terminal_path_only_rels": terminal_path_only_rels,
        "terminal_sources": terminal_sources,
    }


def _load_oma_checkout_blob_shas(oma_dir: Path) -> dict[str, set[str]]:
    """Return `{rel_path: {blob_sha_lower, ...}}` from `queue.tsv`, `sending.tsv`, and `sent.tsv`."""
    out: dict[str, set[str]] = {}
    bdir = oma_dir / ".oma" / "batch"
    for bf in ("queue.tsv", "sending.tsv", "sent.tsv"):
        fp = bdir / bf
        if is_link_or_junction(fp) or not fp.is_file():
            continue
        try:
            for ln in fp.read_text(encoding="utf-8", errors="replace").splitlines():
                s = ln.rstrip("\r\n")
                if not s:
                    continue
                cols = s.split("\t")
                rel = ""
                sha = ""
                if bf == "sent.tsv" and len(cols) >= 4:
                    rel = cols[2].strip().replace("\\", "/")
                    sha = cols[3].strip().lower()
                elif len(cols) >= 3 and cols[0].strip().isdigit():
                    rel = cols[1].strip().replace("\\", "/")
                    sha = cols[2].strip().lower()
                if rel and _HEX_BLOB_RE.fullmatch(sha):
                    out.setdefault(rel, set()).add(sha)
        except OSError:
            continue
    return out


def _surface_quarantined_tsv_rows(cfg: FleetConfig, owner_oma: Path, *, safe_sub: str) -> None:
    """Emit a loud warning/event when `.oma/batch/quarantined.tsv` holds unrecovered rows."""
    q_tsv = owner_oma / ".oma" / "batch" / "quarantined.tsv"
    if is_link_or_junction(q_tsv) or not q_tsv.is_file():
        return
    try:
        rows = [ln.strip() for ln in q_tsv.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    except OSError:
        return
    if not rows:
        return
    rels = [_queue_row_rel_path(_strip_leading_iso_tsv_col(r)) or r[:80] for r in rows[:20]]
    print(
        f"[{utc_now_iso()}] [{safe_sub}] [warn] ATTENTION: {len(rows)} row(s) in {q_tsv} require review/reconciliation: {rels}",
        file=sys.stderr,
        flush=True,
    )
    try:
        log_event(
            cfg,
            "fleet",
            "quarantined_batch_rows_detected",
            touch_hb=False,
            submitter=safe_sub,
            count=len(rows),
            sample_rels=rels,
            path=str(q_tsv),
        )
    except Exception:
        pass


def _recover_atomic_journals(cfg: FleetConfig, owner_oma: Path, *, safe_sub: str) -> tuple[list[str], set[str]]:
    """Recover or clean up durable atomic-bundle journals after a crash or hard kill.

    Returns `(recovered_bundles, deferred_bundles)` where `deferred_bundles` contains original
    bundle filenames whose journals remain unrecovered on disk (e.g. live batch lock or I/O error).
    """
    _surface_quarantined_tsv_rows(cfg, owner_oma, safe_sub=safe_sub)
    jdir = _atomic_journals_dir(owner_oma)
    if not jdir.is_dir() or is_link_or_junction(jdir):
        return [], set()
    recovered: list[str] = []
    deferred_bundles: set[str] = set()
    batch_dir = owner_oma / ".oma" / "batch"
    for jf in sorted(jdir.glob("*.json")):
        if is_link_or_junction(jf):
            continue
        try:
            jdata = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            try:
                if (time.time() - jf.stat().st_mtime) > 30.0:
                    jf.unlink(missing_ok=True)
            except OSError:
                pass
            continue
        if not isinstance(jdata, dict):
            jf.unlink(missing_ok=True)
            continue
        orig = str(jdata.get("bundle") or "")
        owner = str(jdata.get("owner") or "")
        if owner and owner != safe_sub and not _daemon_owner_is_dead(cfg, owner):
            if orig:
                deferred_bundles.add(orig)
            continue
        if orig and (cfg.paths.handoff_done / orig).is_file():
            jf.unlink(missing_ok=True)
            continue

        phase = str(jdata.get("phase") or "staging")
        row_keys: list[tuple[str, str, str]] = []
        for rk in jdata.get("bundle_row_keys") or []:
            if isinstance(rk, list) and len(rk) == 3 and all(isinstance(v, str) for v in rk):
                row_keys.append((rk[0].replace("\\", "/"), rk[1].lower(), rk[2]))
        replaced_old_rows = [
            str(r).rstrip("\r\n")
            for r in (jdata.get("replaced_old_rows") or [])
            if isinstance(r, str) and r.strip()
        ]

        if phase == "committing" and row_keys:
            _active, _all, existing_keys, held_or_site_rels = _load_oma_checkout_rel_paths(owner_oma)
            existing_rel_shas = {(k[0], k[1]) for k in existing_keys if k[0] and k[1]}
            if all(
                (rk in existing_keys)
                or (bool(rk[1]) and (rk[0], rk[1]) in existing_rel_shas)
                or (rk[0] in held_or_site_rels)
                for rk in row_keys
            ):
                jf.unlink(missing_ok=True)
                continue

        if row_keys or replaced_old_rows:
            drop_keys = set(row_keys)
            with file_lock(batch_dir / "lock.guard", timeout_sec=10.0) as have_lock:
                if not have_lock or _oma_batch_lock_is_live(batch_dir / "lock"):
                    if orig:
                        deferred_bundles.add(orig)
                    continue
                q_path = batch_dir / "queue.tsv"
                lines: list[str] = []
                if q_path.is_file() and not is_link_or_junction(q_path):
                    try:
                        lines = [
                            ln.rstrip("\r\n")
                            for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines()
                            if ln.strip()
                        ]
                    except OSError:
                        if orig:
                            deferred_bundles.add(orig)
                        continue
                kept = [ln for ln in lines if _queue_row_dedup_key(ln) not in drop_keys]
                if replaced_old_rows:
                    kept.extend(replaced_old_rows)
                merged = _dedup_queue_tsv_lines(kept)
                if merged != lines:
                    try:
                        if not merged:
                            if not _unlink_with_retry(q_path, fallback_empty=True):
                                if orig:
                                    deferred_bundles.add(orig)
                                continue
                        else:
                            atomic_write_bytes(q_path, ("\n".join(merged) + "\n").encode("utf-8"))
                    except OSError:
                        if orig:
                            deferred_bundles.add(orig)
                        continue
        elif _oma_batch_lock_is_live(batch_dir / "lock"):
            if orig:
                deferred_bundles.add(orig)
            continue

        for section in ("worktree_backups", "lease_backups"):
            for entry in jdata.get(section) or []:
                if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                    continue
                try:
                    target = ensure_contained_path(
                        Path(entry["path"]),
                        owner_oma,
                        allow_missing=True,
                    )
                except ValueError:
                    continue
                prev_b64 = entry.get("prev_b64")
                if prev_b64 is None:
                    _unlink_with_retry(target, fallback_empty=False)
                elif isinstance(prev_b64, str):
                    try:
                        atomic_write_bytes(target, base64.b64decode(prev_b64.encode("ascii"), validate=True))
                    except Exception:
                        pass

        beats_dir = batch_dir / "beats"
        if beats_dir.is_dir():
            protected_leases: set[str] = set()
            for name in ("queue.tsv", "sending.tsv"):
                fp = batch_dir / name
                if fp.is_file():
                    try:
                        protected_leases.update(_collect_tsv_leases(fp.read_bytes()))
                    except OSError:
                        pass
            for bname in jdata.get("beat_names") or []:
                if isinstance(bname, str) and _is_safe_lease_filename(bname) and bname not in protected_leases:
                    _unlink_with_retry(beats_dir / bname, fallback_empty=False)

        _unlink_with_retry(jf, fallback_empty=False)
        recovered.append(orig or jf.name)
    return recovered, deferred_bundles


def _collect_meta_stages_and_leases(
    cfg: FleetConfig,
    meta: dict[str, Any] | None,
    existing_staged: list[Path] | None = None,
) -> tuple[list[Path], list[tuple[str, str]]]:
    all_staged: list[Path] = list(existing_staged or [])
    seen_staged: set[Path] = set(all_staged)
    lease_targets: list[tuple[str, str]] = []
    if not isinstance(meta, dict):
        return all_staged, lease_targets
    if meta.get("bundle_type") == "atomic_multi" or isinstance(meta.get("items"), list):
        for it in meta.get("items") or []:
            if not isinstance(it, dict):
                continue
            raw_st = it.get("stage_file")
            if raw_st:
                sp = _resolve_stage_path(cfg, str(raw_st), cfg.paths.handoff_pending)
                if sp is not None and sp not in seen_staged:
                    seen_staged.add(sp)
                    all_staged.append(sp)
            raw_p = it.get("problem")
            if raw_p:
                lease_targets.append((str(raw_p), _sanitize_lease_token(it.get("lease"))))
    else:
        raw_st = meta.get("proof_stage")
        if raw_st:
            sp = _resolve_stage_path(cfg, str(raw_st), cfg.paths.handoff_pending)
            if sp is not None and sp not in seen_staged:
                seen_staged.add(sp)
                all_staged.append(sp)
        raw_p = meta.get("problem")
        if raw_p:
            lease_targets.append((str(raw_p), _sanitize_lease_token(meta.get("lease"))))
    return all_staged, lease_targets


def _quarantine_bundle_on_error(
    cfg: FleetConfig,
    sub_oma: Path,
    *,
    sub_name: str,
    claimed_json: Path | None,
    orig_name: str,
    exc: BaseException,
    meta: dict[str, Any] | None = None,
    staged_paths: list[Path] | None = None,
    event_name: str = "submit_fail",
    reason: str = "UNEXPECTED_ERROR",
) -> None:
    """Move a failed/unexpected-error bundle and its staged files to `handoff/failed/` and release desk leases."""
    eff_meta = meta if isinstance(meta, dict) else None
    if eff_meta is None and claimed_json is not None and claimed_json.is_file() and not is_link_or_junction(claimed_json):
        try:
            parsed = json.loads(claimed_json.read_text(encoding="utf-8", errors="replace"))
            if isinstance(parsed, dict):
                eff_meta = parsed
        except Exception:
            eff_meta = None

    worker_tag = str((eff_meta or {}).get("worker", "fleet") or "fleet")
    all_staged, lease_targets = _collect_meta_stages_and_leases(cfg, eff_meta, staged_paths)
    seen_leases: set[str] = set()
    for raw_p, lease_u in lease_targets:
        eff_l = lease_u if (lease_u and lease_u not in seen_leases) else ""
        if eff_l:
            seen_leases.add(eff_l)
        try:
            _cleanup_lease_on_drop(cfg, sub_oma, raw_p, eff_l)
        except Exception:
            pass

    if claimed_json is not None and claimed_json.is_file():
        _move_atomic_bundle_to_dir(
            cfg.paths.handoff_failed,
            all_staged,
            claimed_json,
            orig_name,
            f"{reason}: {exc}\n",
        )
    else:
        cfg.paths.handoff_failed.mkdir(parents=True, exist_ok=True)
        for sp in all_staged:
            if not is_link_or_junction(sp) and sp.is_file():
                try:
                    replace_with_retry(sp, cfg.paths.handoff_failed / sp.name)
                except OSError:
                    pass
    _append_result(
        cfg,
        {
            "ts": utc_now_iso(),
            "event": event_name,
            "submitter": sub_name,
            "worker": worker_tag,
            "bundle": orig_name,
            "reason": reason,
            "error": str(exc)[:200],
        },
    )
    log_event(
        cfg,
        worker_tag,
        "submit_fail",
        touch_hb=False,
        bundle=orig_name,
        reason=reason,
        error=str(exc)[:200],
    )


def _move_atomic_bundle_to_dir(
    dst_dir: Path,
    staged_paths: list[Path],
    claimed_json: Path,
    orig_name: str,
    log_text: str = "",
) -> None:
    dst_dir.mkdir(parents=True, exist_ok=True)
    if not is_link_or_junction(claimed_json) and claimed_json.is_file():
        replace_with_retry(claimed_json, dst_dir / orig_name)
    for sp in staged_paths:
        if not is_link_or_junction(sp) and sp.is_file():
            try:
                replace_with_retry(sp, dst_dir / sp.name)
            except OSError:
                pass
    if log_text:
        atomic_write_text(dst_dir / f"{Path(orig_name).stem}.log", log_text)


def _process_atomic_multi_bundle(
    cfg: FleetConfig,
    backend: Any,
    sub_name: str,
    sub_oma: Path,
    sub_fc: Path,
    claimed_json: Path,
    orig_name: str,
    meta: dict[str, Any],
    *,
    out_state: dict[str, Any] | None = None,
) -> tuple[bool, bool]:
    """Process a queued atomic multi-file reduction+leaves bundle with transactional commit and journaled recovery.

    Returns `(succeeded, need_flush)`.
    """
    items = meta.get("items") or []
    worker_tag = str(meta.get("worker", "unknown"))
    solver_raw = str(meta.get("solver") or worker_tag or "")
    try:
        solver_w = normalize_worker_id(solver_raw, allow_empty=True)
    except ValueError:
        solver_w = ""
    batch_dir = sub_oma / ".oma" / "batch"
    q_path = batch_dir / "queue.tsv"
    staged_paths: list[Path] = []
    validated_items: list[tuple[str, str, Path, str, bytes]] = []
    pre_worktree_bytes: dict[Path, bytes | None] = {}
    pre_lease_bytes: dict[Path, bytes | None] = {}
    pending_batch_rows: list[tuple[str, str, str, str]] = []
    committed_row_keys: list[tuple[str, str, str]] = []
    replaced_old_rows: list[str] = []
    written_blob_files: list[Path] = []
    queue_committed = False
    journal_path: Path | None = None
    beats_dir = batch_dir / "beats"
    pre_beat_files: set[Path] = (
        {p for p in beats_dir.iterdir() if p.is_file()} if beats_dir.is_dir() else set()
    )
    ticket_path: Path | None = None
    checkout_lock_stack = ExitStack()
    commit_defer_stack = ExitStack()
    rolled_back = False
    committed = False

    def _release_bundle_desk_leases(*, unlink_local: bool = True) -> None:
        seen_leases: set[str] = set()
        for p2, _, _, l2, _ in validated_items:
            eff_l2 = l2 if (l2 and l2 not in seen_leases) else ""
            if eff_l2:
                seen_leases.add(eff_l2)
            _cleanup_lease_on_drop(cfg, sub_oma, p2, eff_l2, unlink_local=unlink_local)

    def _rollback_atomic_stage(*, release_desk: bool = False, unlink_local_leases: bool = True) -> None:
        nonlocal rolled_back, queue_committed
        if committed:
            return
        if rolled_back and not release_desk:
            return
        if queue_committed and committed_row_keys:
            drop_keys = set(committed_row_keys)
            with file_lock(batch_dir / "lock.guard", timeout_sec=10.0) as have_lock:
                if have_lock and not _oma_batch_lock_is_live(batch_dir / "lock"):
                    lines: list[str] = []
                    if q_path.is_file() and not is_link_or_junction(q_path):
                        try:
                            lines = [
                                ln.rstrip("\r\n")
                                for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines()
                                if ln.strip()
                            ]
                        except OSError:
                            lines = []
                    kept = [ln for ln in lines if _queue_row_dedup_key(ln) not in drop_keys]
                    if replaced_old_rows:
                        kept.extend(replaced_old_rows)
                    merged = _dedup_queue_tsv_lines(kept)
                    try:
                        if not merged:
                            if _unlink_with_retry(q_path, fallback_empty=True):
                                queue_committed = False
                        else:
                            atomic_write_bytes(q_path, ("\n".join(merged) + "\n").encode("utf-8"))
                            queue_committed = False
                    except OSError:
                        pass

        if queue_committed:
            if out_state is not None:
                out_state["item_committed"] = True
            print(
                f"[{utc_now_iso()}] [{sub_name}] [warn] ROLLBACK INCOMPLETE for {orig_name}: "
                f"queue.tsv still holds committed rows; preserving worktree, leases, journal, and beats/",
                file=sys.stderr,
                flush=True,
            )
            try:
                log_event(
                    cfg,
                    "fleet",
                    "atomic_rollback_incomplete",
                    touch_hb=False,
                    submitter=sub_name,
                    bundle=orig_name,
                )
            except Exception:
                pass
            rolled_back = True
            return

        if out_state is not None:
            out_state["item_committed"] = False

        for wf, prev_b in pre_worktree_bytes.items():
            if prev_b is None:
                _unlink_with_retry(wf, fallback_empty=False)
            else:
                try:
                    atomic_write_bytes(wf, prev_b)
                except OSError:
                    pass
        for lf, prev_b in pre_lease_bytes.items():
            if prev_b is None:
                _unlink_with_retry(lf, fallback_empty=False)
            else:
                try:
                    atomic_write_bytes(lf, prev_b)
                except OSError:
                    pass

        protected_leases: set[str] = set()
        protected_shas: set[str] = set()
        for name in ("queue.tsv", "sending.tsv"):
            fp = batch_dir / name
            if fp.is_file() and not is_link_or_junction(fp):
                try:
                    raw_b = fp.read_bytes()
                    protected_leases.update(_collect_tsv_leases(raw_b))
                    for ln in raw_b.decode("utf-8", errors="replace").splitlines():
                        cols = ln.split("\t")
                        if len(cols) >= 3 and _HEX_BLOB_RE.fullmatch(cols[2].strip().lower()):
                            protected_shas.add(cols[2].strip().lower())
                except OSError:
                    pass
        if beats_dir.is_dir():
            try:
                for cur_bf in list(beats_dir.iterdir()):
                    if cur_bf.is_file() and cur_bf not in pre_beat_files and cur_bf.name not in protected_leases:
                        _unlink_with_retry(cur_bf, fallback_empty=False)
            except OSError:
                pass
        for bf in written_blob_files:
            if bf.name.lower() not in protected_shas:
                _unlink_with_retry(bf, fallback_empty=False)

        if journal_path is not None:
            _unlink_with_retry(journal_path, fallback_empty=False)

        if release_desk:
            _release_bundle_desk_leases(unlink_local=unlink_local_leases)
        rolled_back = True

    def _requeue_atomic_infra(pid_label: str, reason: str, *, release_on_exhaust: bool = False) -> tuple[bool, bool]:
        retries = int(meta.get("_retries", 0)) + 1
        is_lock_busy = (
            "CHECKOUT_SYNC_LOCK_BUSY" in (reason or "")
            or "BATCH_COMMIT_DEFERRED" in (reason or "")
        )
        max_retries = _MAX_LOCK_TIMEOUT_RETRIES if is_lock_busy else _MAX_TRANSIENT_RETRIES
        _rollback_atomic_stage(release_desk=(release_on_exhaust and retries > max_retries))
        if queue_committed:
            if out_state is not None:
                out_state["item_committed"] = True
            print(
                f"[{utc_now_iso()}] [{sub_name}] [warn] Leaving {orig_name} in processing/ for recovery "
                f"(queue.tsv still holds committed rows after {reason[:160]})",
                file=sys.stderr,
                flush=True,
            )
            return False, True
        if retries <= max_retries:
            meta["_retries"] = retries
            backoff_sec = min(60.0, 15.0 * retries) if is_lock_busy else _retry_backoff_sec(retries)
            meta["_next_retry_epoch"] = round(time.time() + backoff_sec, 2)
            backoff_note = f", backoff={backoff_sec:.0f}s"
            _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_pending / orig_name, meta)
            log_event(
                cfg,
                "fleet",
                "submit_infra_requeue",
                touch_hb=False,
                problem=pid_label,
                retries=retries,
                reason=reason[:160],
            )
            print(
                f"[{utc_now_iso()}] [{sub_name}] REQUEUED atomic bundle {orig_name} "
                f"(infra/lock retry {retries}/{max_retries}{backoff_note}): {reason[:160]}",
                flush=True,
            )
            return False, False
        meta.pop("_next_retry_epoch", None)
        is_inject_err = "TRANSFER_BATCH_INJECT_FAILED" in (reason or "")
        preserve_lease = not release_on_exhaust
        reason_tag = "TRANSFER_BATCH_INJECT_FAILED" if is_inject_err else "INFRA_REQUEUE_EXHAUSTED"
        log_body = f"{reason}\n"
        if preserve_lease:
            log_body = (
                f"QUARANTINE_NEEDS_ATTENTION ({reason_tag}): "
                f"exhausted {max_retries} requeue retries; verified proof and lease preserved.\n"
                f"{reason}\n"
            )
            meta["_retries"] = retries
            meta["_status"] = "quarantine_needs_attention"
            meta["_reason"] = reason_tag
            meta["_lease_preserved"] = True
            if not is_link_or_junction(claimed_json) and claimed_json.is_file():
                atomic_write_text(claimed_json, json.dumps(meta, indent=2) + "\n")
        _move_atomic_bundle_to_dir(
            cfg.paths.handoff_failed,
            staged_paths,
            claimed_json,
            orig_name,
            log_body,
        )
        res_entry: dict[str, Any] = {
            "ts": utc_now_iso(),
            "event": "atomic_bundle_fail",
            "submitter": sub_name,
            "failed_item": pid_label,
            "rc": 1,
            "tail": reason[-600:],
        }
        ev_kwargs: dict[str, Any] = {"touch_hb": False, "problem": pid_label, "rc": 1}
        if preserve_lease:
            res_entry["status"] = "quarantine_needs_attention"
            res_entry["reason"] = reason_tag
            res_entry["lease_preserved"] = True
            ev_kwargs["status"] = "quarantine_needs_attention"
            ev_kwargs["reason"] = reason_tag
            ev_kwargs["lease_preserved"] = True
        _append_result(cfg, res_entry)
        log_event(cfg, worker_tag, "submit_fail", **ev_kwargs)
        return False, False

    try:
        # 1. Validate all staged files, problem_ids, and SHA-256 checksums BEFORE writing anything into sub_oma
        if not isinstance(items, list) or not items:
            raise ValueError("atomic bundle items must be a non-empty list")
        try:
            for it in items:
                if not isinstance(it, dict):
                    raise ValueError("atomic bundle item must be a JSON object")
                pid = validate_problem_id(it.get("problem"))
                kind = str(it.get("kind", "proof"))
                if kind not in ("proof", "reduction", "statement"):
                    raise ValueError(f"invalid kind {kind!r} for atomic item {pid}")
                raw_stage = it.get("stage_file")
                st_p = _resolve_stage_path(cfg, str(raw_stage or ""), cfg.paths.handoff_pending)
                if st_p is None:
                    raise ValueError(f"invalid or missing staged file for atomic item {pid}: {raw_stage!r}")
                staged_paths.append(st_p)
                if it.get("sha256") and _sha256_file(st_p) != str(it["sha256"]):
                    raise ValueError(f"SHA-256 mismatch on staged atomic item {pid}")
                file_bytes = st_p.read_bytes()
                subdir = (
                    "reductions"
                    if kind == "reduction"
                    else ("statements" if kind == "statement" else "proofs")
                )
                dst = ensure_contained_path(
                    sub_oma / subdir / f"{pid}.lean",
                    sub_oma,
                    allow_missing=True,
                )
                lease_u = _sanitize_lease_token(it.get("lease"))
                validated_items.append((pid, kind, dst, lease_u, file_bytes))
        except ValueError as exc:
            _quarantine_bundle_on_error(
                cfg,
                sub_oma,
                sub_name=sub_name,
                claimed_json=claimed_json,
                orig_name=orig_name,
                exc=exc,
                meta=meta,
                staged_paths=staged_paths,
                event_name="atomic_bundle_fail",
                reason="INVALID_ATOMIC_BUNDLE",
            )
            return False, False

        item_ids = [p for p, _, _, _, _ in validated_items]
        raw_root = meta.get("root")
        if raw_root is not None and str(raw_root).strip():
            clean_root = clean_problem_id(str(raw_root))
            bundle_root = validate_problem_id(clean_root) if clean_root else ""
            if not bundle_root:
                raise ValueError(f"invalid atomic bundle root {raw_root!r}")
        else:
            bundle_root = ancestor_ids(item_ids[0])[-1] if item_ids else "atomic"
        conflict_paths = _atomic_conflict_rel_paths([(p, k) for p, k, _, _, _ in validated_items])

        # 1b. Objective degenerate-split gate: allow genuine multi-lemma incremental reductions,
        # refuse only single-hypothesis wrappers or trivial tautology/prefix-peel splits.
        bundle_items_text = [(p, k, fb.decode("utf-8", errors="replace")) for p, k, _d, _l, fb in validated_items]
        degen_reds = _find_degenerate_partial_reductions(bundle_items_text)
        if degen_reds:
            detail = "; ".join(f"{rid}: {why}" for rid, why in degen_reds)
            msg = (
                f"DEGENERATE_REDUCTION_REFUSED: {detail}. Incremental reductions must decompose into "
                ">= 2 genuine simpler mathematical sub-lemmas (not 1-hyp re-wraps, tautologies, or small prefix peel-offs).\n"
            )
            _rollback_atomic_stage(release_desk=True, unlink_local_leases=False)
            _move_atomic_bundle_to_dir(cfg.paths.handoff_failed, staged_paths, claimed_json, orig_name, msg)
            _append_result(
                cfg,
                {
                    "ts": utc_now_iso(),
                    "event": "atomic_bundle_fail",
                    "submitter": sub_name,
                    "failed_item": degen_reds[0][0],
                    "rc": 2,
                    "tail": msg.strip(),
                },
            )
            log_event(
                cfg,
                worker_tag,
                "submit_fail",
                touch_hb=False,
                problem=degen_reds[0][0],
                rc=2,
                reason="DEGENERATE_REDUCTION_REFUSED",
            )
            return False, False

        # 1c. Closed-reduction gate: every reduction submitted to LeftToSolve must close
        # all declared H1..Hk; unfinished verified helpers stay local via '--rescue'.
        deep_unclosed = _find_deep_unclosed_reductions(bundle_items_text)
        if deep_unclosed:
            detail = "; ".join(
                f"{rid} (depth {reduction_depth(rid)}) leaves [{', '.join(missing)}] unclosed"
                for rid, missing in deep_unclosed
            )
            msg = (
                f"UNCLOSED_REDUCTION_REFUSED: {detail}. Every reduction submitted to LeftToSolve "
                "must close all declared H1..Hk (or inline into proofs/<root>.lean). "
                "Checkpoint unfinished verified helpers locally with '--rescue' instead.\n"
            )
            _rollback_atomic_stage(release_desk=True, unlink_local_leases=False)
            _move_atomic_bundle_to_dir(cfg.paths.handoff_failed, staged_paths, claimed_json, orig_name, msg)
            _append_result(
                cfg,
                {
                    "ts": utc_now_iso(),
                    "event": "atomic_bundle_fail",
                    "submitter": sub_name,
                    "failed_item": deep_unclosed[0][0],
                    "rc": 2,
                    "tail": msg.strip(),
                },
            )
            log_event(
                cfg,
                worker_tag,
                "submit_fail",
                touch_hb=False,
                problem=deep_unclosed[0][0],
                rc=2,
                reason="UNCLOSED_REDUCTION_REFUSED",
            )
            return False, False

        # 2. Foreign-claim guard (abort before touching sub_oma if another worker holds a conflicting lock)
        if solver_w:
            foreign = _find_foreign_claim_conflicts(cfg, solver_w, item_ids)
            if foreign:
                msg = "; ".join(f"{it_id} (lock on {anc} held by '{owner}')" for it_id, anc, owner in foreign)
                _rollback_atomic_stage(release_desk=True, unlink_local_leases=False)
                _move_atomic_bundle_to_dir(
                    cfg.paths.handoff_raced,
                    staged_paths,
                    claimed_json,
                    orig_name,
                    f"FOREIGN_CLAIM_ABORT: {msg}\n",
                )
                _append_result(
                    cfg,
                    {
                        "ts": utc_now_iso(),
                        "event": "atomic_bundle_raced",
                        "phase": "foreign_claim",
                        "submitter": sub_name,
                        "worker": worker_tag,
                        "detail": msg,
                    },
                )
                log_event(
                    cfg,
                    worker_tag,
                    "submit_raced",
                    touch_hb=False,
                    problem=bundle_root,
                    phase="foreign_claim",
                    reason=msg[:200],
                )
                return False, False

        # 2b. Sibling-batch dedup guard (active entries only, excluding this bundle's own claimed file)
        if not bool(meta.get("allow_shorter", False)):
            sib_hits: list[str] = []
            self_names = {claimed_json.name, orig_name}
            for p_it, k_it, _, _, _ in validated_items:
                if k_it == "statement":
                    continue
                sh = find_sibling_batch_hit(cfg, p_it, active_only=True, exact_or_proof_only=True)
                if sh and not any(sn and sn in sh for sn in self_names):
                    sib_hits.append(f"{p_it}: {sh}")
            if sib_hits:
                msg = "; ".join(sib_hits)
                _rollback_atomic_stage(release_desk=True, unlink_local_leases=False)
                _move_atomic_bundle_to_dir(
                    cfg.paths.handoff_raced,
                    staged_paths,
                    claimed_json,
                    orig_name,
                    f"SIBLING_BATCH_DUP (pre-verify): {msg}\n",
                )
                _append_result(
                    cfg,
                    {
                        "ts": utc_now_iso(),
                        "event": "atomic_bundle_raced",
                        "phase": "sibling_batch_dup",
                        "submitter": sub_name,
                        "worker": worker_tag,
                        "detail": msg[:600],
                    },
                )
                log_event(
                    cfg,
                    worker_tag,
                    "submit_raced",
                    touch_hb=False,
                    problem=bundle_root,
                    phase="sibling_batch_dup",
                    reason=msg[:200],
                )
                return False, False

        # 3. Phase 1 upstream-conflict guard (pre-verify, before touching sub_oma)
        pre_fetch_status: dict[str, Any] = {}
        pre_conflicts = _check_upstream_conflicts(
            cfg,
            sub_oma,
            conflict_paths,
            fetch_status=pre_fetch_status,
        )
        if pre_conflicts:
            detail = f"UPSTREAM_CONFLICT (pre-verify): {', '.join(pre_conflicts)}"
            print(f"[{utc_now_iso()}] [{sub_name}] ABORTED {orig_name} — {detail}", flush=True)
            _rollback_atomic_stage(release_desk=True, unlink_local_leases=False)
            for cp in pre_conflicts:
                c_stem = Path(cp).stem
                if c_stem:
                    add_raced_cache(cfg, c_stem, detail, permanent=True)
                    _try_resolve_rescue(cfg, c_stem, status="abandoned", worker=solver_w)
            _move_atomic_bundle_to_dir(
                cfg.paths.handoff_raced,
                staged_paths,
                claimed_json,
                orig_name,
                detail + "\n",
            )
            _append_result(
                cfg,
                {
                    "ts": utc_now_iso(),
                    "event": "atomic_bundle_raced",
                    "phase": "pre_verify",
                    "submitter": sub_name,
                    "worker": worker_tag,
                    "conflicts": pre_conflicts,
                },
            )
            log_event(
                cfg,
                worker_tag,
                "submit_raced",
                touch_hb=False,
                problem=bundle_root,
                phase="pre_verify",
                conflicts=pre_conflicts,
            )
            return False, False
        if not pre_fetch_status.get("ok", True):
            log_event(
                cfg,
                "fleet",
                "upstream_conflict_fetch_warn",
                touch_hb=False,
                phase="pre_verify",
                submitter=sub_name,
                reason=str(pre_fetch_status.get("reason") or "")[:200],
            )

        # 3b. Pre-verify live `/api/pending` + `/api/desk/taken` race check before expensive multi-file Lean verify
        if time.time() >= _read_api_backoff_until(cfg):
            live_check_ids = list(
                dict.fromkeys(
                    p for p, k, _, _, _ in validated_items if k != "statement"
                )
            )
            if live_check_ids:
                try:
                    live_raced, _live_ok, _live_err = check_live_race_status(
                        cfg,
                        live_check_ids,
                        timeout=8,
                        include_desk_taken=True,
                        update_cache=True,
                    )
                except Exception as exc:
                    err_msg = f"{type(exc).__name__}: {exc}"[:200]
                    print(
                        f"[{utc_now_iso()}] [{sub_name}] [warn] live race check failed for {orig_name} ({err_msg}); proceeding unverified",
                        file=sys.stderr,
                        flush=True,
                    )
                    log_event(
                        cfg,
                        "fleet",
                        "submit_race_check_unverified",
                        touch_hb=False,
                        bundle=orig_name,
                        submitter=sub_name,
                        reason=err_msg,
                    )
                    live_raced = {}
                if live_raced:
                    detail = "; ".join(f"{k}: {v}" for k, v in sorted(live_raced.items()))
                    print(
                        f"[{utc_now_iso()}] [{sub_name}] ABORTED {orig_name} — LIVE_RACE: {detail}",
                        flush=True,
                    )
                    _rollback_atomic_stage(release_desk=True, unlink_local_leases=False)
                    for r_id in live_raced:
                        _try_resolve_rescue(cfg, r_id, status="abandoned", worker=solver_w)
                    _move_atomic_bundle_to_dir(
                        cfg.paths.handoff_raced,
                        staged_paths,
                        claimed_json,
                        orig_name,
                        f"LIVE_RACE (pre-verify): {detail}\n",
                    )
                    _append_result(
                        cfg,
                        {
                            "ts": utc_now_iso(),
                            "event": "atomic_bundle_raced",
                            "phase": "live_race",
                            "submitter": sub_name,
                            "worker": worker_tag,
                            "detail": detail[:600],
                        },
                    )
                    log_event(
                        cfg,
                        worker_tag,
                        "submit_raced",
                        touch_hb=False,
                        problem=bundle_root,
                        phase="live_race",
                        reason=detail[:200],
                    )
                    return False, False

        # 4. Acquire strict nanosecond FIFO verification ticket + checkout sync lock + journal backups, THEN stage
        _be_name_ticket = str(getattr(backend, "name", "local") or "local").strip().lower()
        _atomic_ticket_slots = (
            max(1, min(len(cfg.submitter_names), MAX_SUBMITTERS)) if _be_name_ticket != "local" else 1
        )
        ticket_path = _acquire_atomic_fifo_ticket(
            cfg,
            f"atomic:{sub_name}:{bundle_root}",
            max_concurrency=_atomic_ticket_slots,
            conflict_key=_bundle_conflict_key(cfg, item_ids),
        )
        print(
            f"[{utc_now_iso()}] [{sub_name}] ATOMIC_VERIFYING {bundle_root} "
            f"({len(item_ids)} items, from {worker_tag})...",
            flush=True,
        )

        have_checkout_lock = checkout_lock_stack.enter_context(
            file_lock(checkout_sync_lock_path(cfg, sub_oma), timeout_sec=30.0)
        )
        if not have_checkout_lock:
            return _requeue_atomic_infra(
                item_ids[0],
                f"CHECKOUT_SYNC_LOCK_BUSY: timed out acquiring checkout lock for {sub_oma}",
                release_on_exhaust=False,
            )

        if solver_w and cfg.paths.worker_oma(solver_w).is_dir():
            bundle_red_ids = {p for p, k, _, _, _ in validated_items if k == "reduction"}
            synced_chains: set[tuple[str, tuple[str, ...]]] = set()
            for pid, _k, _d, _l, _b in validated_items:
                p_root, p_reds = prerequisite_chain(pid)
                chain_key = (p_root, tuple(r for r in p_reds if r not in bundle_red_ids))
                if chain_key not in synced_chains:
                    synced_chains.add(chain_key)
                    if not _sync_prereqs_to_submitters(
                        cfg,
                        solver_w,
                        pid,
                        exclude_reductions=bundle_red_ids,
                        target_sub_oma=sub_oma,
                        holds_checkout_lock=True,
                    ):
                        return _requeue_atomic_infra(
                            pid,
                            f"PREREQ_SYNC_FAILED: could not sync/index-track prerequisites for {pid} in {sub_oma}",
                            release_on_exhaust=False,
                        )

        ldir = sub_oma / ".oma" / "leases"
        wt_backup_records: list[dict[str, Any]] = []
        lease_backup_records: list[dict[str, Any]] = []
        beat_names: list[str] = []
        for pid, _kind, dst, lease_u, _file_bytes in validated_items:
            if dst not in pre_worktree_bytes:
                prev_wt = dst.read_bytes() if dst.is_file() else None
                pre_worktree_bytes[dst] = prev_wt
                wt_backup_records.append(
                    {
                        "path": str(dst),
                        "prev_b64": base64.b64encode(prev_wt).decode("ascii") if prev_wt is not None else None,
                    }
                )
            if lease_u:
                lf = ldir / lease_target_id(pid)
                if lf not in pre_lease_bytes:
                    prev_lf = lf.read_bytes() if lf.is_file() else None
                    pre_lease_bytes[lf] = prev_lf
                    lease_backup_records.append(
                        {
                            "path": str(lf),
                            "prev_b64": base64.b64encode(prev_lf).decode("ascii") if prev_lf is not None else None,
                        }
                    )
                if _is_safe_lease_filename(lease_u) and lease_u not in beat_names:
                    beat_names.append(lease_u)

        journal_data: dict[str, Any] = {
            "bundle": orig_name,
            "owner": sub_name,
            "phase": "staging",
            "worktree_backups": wt_backup_records,
            "lease_backups": lease_backup_records,
            "beat_names": beat_names,
            "bundle_row_keys": [],
            "ts_epoch": round(time.time(), 3),
        }
        journal_path = _write_atomic_journal(sub_oma, orig_name, journal_data)

        for pid, _kind, dst, lease_u, file_bytes in validated_items:
            atomic_write_bytes(dst, file_bytes)
            if lease_u:
                ldir.mkdir(parents=True, exist_ok=True)
                atomic_write_text(ldir / lease_target_id(pid), lease_u + "\n")

        # 5. Verify each item parent-before-children (deferring queue.tsv & beats/ writes until Step 7 commit!)
        normalize_batch_tsv_crlf(batch_dir, cfg=cfg, holds_checkout_lock=True)
        earlier_items: list[tuple[str, str, str, str, tuple[tuple[str, str], ...]]] = []
        candidate_scopes = _verify_cache_scopes_for_backend(cfg, backend)
        cache_hits = 0
        git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
        prereq_cache_ctx: dict[str, Any] = {}

        for pid, kind, dst, lease_u, file_bytes in validated_items:
            rel_path = _item_rel_path(pid, kind)
            prereq_hashes = _collect_item_prereq_hashes(
                sub_oma,
                pid,
                fc_dir=sub_fc,
                file_bytes=file_bytes,
                git_bin=git_bin,
                cache_ctx=prereq_cache_ctx,
                cfg=cfg,
            )
            earlier_hashes = _relevant_earlier_hashes(pid, file_bytes, earlier_items)
            cached_entry: dict[str, Any] | None = None
            for sc_name, sc_digest in candidate_scopes:
                ck = _atomic_item_cache_key(
                    pid,
                    rel_path,
                    file_bytes,
                    prereq_hashes,
                    earlier_hashes,
                    backend_name=sc_name,
                    backend_scope=sc_digest,
                )
                cached_entry = _load_verify_cache_entry(cfg, ck, expected_bytes=file_bytes)
                if cached_entry is not None:
                    break

            prepared_row: tuple[str, str, str, str] | None = None
            if cached_entry is not None:
                try:
                    prepared_row = _prepare_batch_item_blob(cfg, sub_oma, cached_entry, lease_token=lease_u)
                    bf_cand = batch_dir / "files" / prepared_row[2]
                    if bf_cand.is_file():
                        written_blob_files.append(bf_cand)
                    cache_hits += 1
                    print(
                        f"[{utc_now_iso()}] [{sub_name}] [cache-hit] {pid} verified blob staged (<8h exact SHA-256)",
                        flush=True,
                    )
                except Exception as exc:
                    print(
                        f"[{utc_now_iso()}] [{sub_name}] [cache-fallback] {pid} materialization failed ({exc}); re-verifying",
                        file=sys.stderr,
                        flush=True,
                    )

            if prepared_row is None:
                def _log_retry(att: int, mx: int, delay: float, vr: VerifyResult, _p: str = pid) -> None:
                    print(
                        f"[{utc_now_iso()}] [{sub_name}] RETRYING atomic item {_p} in-place "
                        f"({att}/{mx}, rc={vr.exit_code}, sleep={delay:.1f}s)",
                        flush=True,
                    )

                # Use side-effect-free `oma.sh check` (zero per-item GitHub ls-remote calls) and
                # commit all verified 5-col queue.tsv rows atomically in Step 7 below.
                _be_name_atomic = str(getattr(backend, "name", "local") or "local")
                _track_atomic_ctx = (
                    track_remote_compile(
                        cfg,
                        worker=sub_name,
                        file_path=dst,
                        backend_name=_be_name_atomic,
                        priority="verify",
                    )
                    if _be_name_atomic != "local"
                    else ExitStack()
                )
                with _track_atomic_ctx:
                    vres = _verify_with_inplace_retries(
                        backend,
                        VerifyRequest(
                            submitter_name=sub_name,
                            problem_id=pid,
                            proof_path=dst,
                            oma_dir=sub_oma,
                            fc_dir=sub_fc,
                            check_only=True,
                        ),
                        batch_dir=batch_dir,
                        sub_oma=sub_oma,
                        cfg=cfg,
                        holds_checkout_lock=True,
                        on_retry=_log_retry,
                    )

                # Remote outage: bounded exponential backoff requeue (never drop server leases pre-exhaustion!)
                if _is_remote_unavailable(vres.exit_code, vres.output):
                    _rollback_atomic_stage(release_desk=False)
                    remote_retries = int(meta.get("_remote_retries", 0)) + 1
                    meta["_remote_retries"] = remote_retries
                    if out_state is not None:
                        out_state["remote_unavailable"] = True
                        out_state["remote_unavailable_problem"] = pid
                        out_state["remote_unavailable_rc"] = vres.exit_code
                        out_state["remote_unavailable_retries"] = remote_retries
                    if remote_retries <= _MAX_REMOTE_UNAVAILABLE_RETRIES:
                        backoff_sec = _retry_backoff_sec(
                            remote_retries,
                            base_sec=_REMOTE_UNAVAILABLE_BASE_BACKOFF_SEC,
                            cap_sec=_REMOTE_UNAVAILABLE_CAP_BACKOFF_SEC,
                        )
                        meta["_next_retry_epoch"] = round(time.time() + backoff_sec, 2)
                        _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_pending / orig_name, meta)
                        if out_state is None or not out_state.get("suppress_remote_event"):
                            log_event(
                                cfg,
                                "fleet",
                                "submit_remote_unavailable_requeue",
                                touch_hb=False,
                                problem=pid,
                                rc=vres.exit_code,
                                retries=remote_retries,
                                backoff_sec=backoff_sec,
                            )
                        print(
                            f"[{utc_now_iso()}] [{sub_name}] REMOTE_UNAVAILABLE on atomic item {pid} "
                            f"(rc={vres.exit_code}, retry {remote_retries}/{_MAX_REMOTE_UNAVAILABLE_RETRIES}, backoff={backoff_sec:.0f}s); "
                            f"requeued {orig_name} to pending/",
                            flush=True,
                        )
                    else:
                        meta["_status"] = "quarantine_needs_attention"
                        meta["_reason"] = "REMOTE_UNAVAILABLE"
                        meta["_lease_preserved"] = True
                        meta.pop("_next_retry_epoch", None)
                        _move_atomic_bundle_to_dir(
                            cfg.paths.handoff_failed,
                            staged_paths,
                            claimed_json,
                            orig_name,
                            (
                                f"QUARANTINE_NEEDS_ATTENTION (REMOTE_UNAVAILABLE): "
                                f"exhausted {_MAX_REMOTE_UNAVAILABLE_RETRIES} remote outage retries; verified bundle and leases preserved.\n"
                                f"{vres.output}\n"
                            ),
                        )
                        atomic_write_text(cfg.paths.handoff_failed / orig_name, json.dumps(meta, indent=2) + "\n")
                        _append_result(
                            cfg,
                            {
                                "ts": utc_now_iso(),
                                "event": "atomic_bundle_fail",
                                "submitter": sub_name,
                                "failed_item": pid,
                                "rc": vres.exit_code,
                                "status": "quarantine_needs_attention",
                                "reason": "REMOTE_UNAVAILABLE",
                                "lease_preserved": True,
                                "tail": vres.output[-600:],
                            },
                        )
                        log_event(
                            cfg,
                            worker_tag,
                            "submit_fail",
                            touch_hb=False,
                            problem=pid,
                            rc=vres.exit_code,
                            status="quarantine_needs_attention",
                            reason="REMOTE_UNAVAILABLE",
                            lease_preserved=True,
                        )
                        if out_state is not None:
                            out_state["remote_unavailable_quarantined"] = True
                        print(
                            f"[{utc_now_iso()}] [{sub_name}] QUARANTINED {orig_name} on {pid} "
                            f"(REMOTE_UNAVAILABLE exhausted {_MAX_REMOTE_UNAVAILABLE_RETRIES} retries; leases preserved)",
                            flush=True,
                        )
                    return False, False

                if vres.exit_code != 0 and _INFRA_REQUEUE_RE.search(vres.output):
                    return _requeue_atomic_infra(pid, vres.output, release_on_exhaust=False)

                if vres.exit_code != 0:
                    _rollback_atomic_stage(release_desk=True)
                    if _PROOF_RACED_RE.search(vres.output):
                        add_raced_cache(cfg, pid, vres.output[-200:], permanent=True)
                        _try_resolve_rescue(cfg, pid, status="abandoned", worker=solver_w)
                        _move_atomic_bundle_to_dir(
                            cfg.paths.handoff_raced,
                            staged_paths,
                            claimed_json,
                            orig_name,
                            vres.output,
                        )
                        _append_result(
                            cfg,
                            {
                                "ts": utc_now_iso(),
                                "event": "atomic_bundle_raced",
                                "phase": "verify",
                                "submitter": sub_name,
                                "failed_item": pid,
                                "rc": vres.exit_code,
                                "tail": vres.output[-600:],
                            },
                        )
                        log_event(
                            cfg,
                            worker_tag,
                            "submit_raced",
                            touch_hb=False,
                            problem=pid,
                            phase="verify",
                            rc=vres.exit_code,
                            reason=vres.output[-200:],
                        )
                        return False, False

                    _move_atomic_bundle_to_dir(
                        cfg.paths.handoff_failed,
                        staged_paths,
                        claimed_json,
                        orig_name,
                        vres.output,
                    )
                    _append_result(
                        cfg,
                        {
                            "ts": utc_now_iso(),
                            "event": "atomic_bundle_fail",
                            "submitter": sub_name,
                            "failed_item": pid,
                            "rc": vres.exit_code,
                            "tail": vres.output[-600:],
                        },
                    )
                    log_event(cfg, worker_tag, "submit_fail", touch_hb=False, problem=pid, rc=vres.exit_code)
                    return False, False

                # Reject any unexpected remote transfer_batch rows without mutating queue.tsv mid-bundle
                if getattr(vres, "transfer_batch", None):
                    inj_ok, inj_err = _maybe_inject_transfer_batch(
                        cfg,
                        sub_oma,
                        vres,
                        expected_problem_id=pid,
                        allowed_rel_paths={rel_path},
                        validate_only=True,
                    )
                    if not inj_ok:
                        return _requeue_atomic_infra(
                            pid,
                            f"TRANSFER_BATCH_INJECT_FAILED: {inj_err}\n{vres.output}".strip(),
                            release_on_exhaust=False,
                        )

                # Populate 8h exact-SHA256 verification cache (keyed on actual executing backend/node!) & write blob
                blob_sha = _git_blob_sha1(file_bytes)
                eff_lease = _sanitize_lease_token(lease_u) or "none"
                q_row = f"{int(time.time())}\t{rel_path}\t{blob_sha}\t{lease_target_id(pid)}\t{eff_lease}"
                save_scope = _verify_cache_save_scope(cfg, backend, vres)
                if save_scope is not None:
                    save_name, save_digest = save_scope
                    save_key = _atomic_item_cache_key(
                        pid,
                        rel_path,
                        file_bytes,
                        prereq_hashes,
                        earlier_hashes,
                        backend_name=save_name,
                        backend_scope=save_digest,
                    )
                    _save_verify_cache_entry(
                        cfg,
                        save_key,
                        item_id=pid,
                        rel_path=rel_path,
                        queue_row=q_row,
                        blob_bytes=file_bytes,
                        blob_sha=blob_sha,
                    )
                saved_entry = {
                    "item_id": pid,
                    "rel_path": rel_path,
                    "queue_row": q_row,
                    "blob_sha": blob_sha,
                    "blob_b64": base64.b64encode(file_bytes).decode("ascii"),
                }
                try:
                    pre_bf = batch_dir / "files" / blob_sha
                    existed_before = pre_bf.is_file()
                    prepared_row = _prepare_batch_item_blob(cfg, sub_oma, saved_entry, lease_token=lease_u)
                    post_bf = batch_dir / "files" / prepared_row[2]
                    if post_bf.is_file() and (not existed_before or post_bf != pre_bf):
                        written_blob_files.append(post_bf)
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    return _requeue_atomic_infra(
                        pid,
                        f"TRANSFER_BATCH_INJECT_FAILED: {exc}",
                        release_on_exhaust=False,
                    )

            pending_batch_rows.append(prepared_row)
            earlier_items.append((pid, kind, rel_path, hashlib.sha256(file_bytes).hexdigest(), tuple(earlier_hashes)))

        # 6. Phase 2 upstream-conflict guard (pre-send — right before single atomic queue.tsv commit!)
        # Release checkout_sync_lock around the upstream fetch so claims/send.lock is never acquired inside it.
        checkout_lock_stack.close()
        post_fetch_status: dict[str, Any] = {}
        post_conflicts = _check_upstream_conflicts(
            cfg,
            sub_oma,
            conflict_paths,
            fetch_status=post_fetch_status,
        )
        have_checkout_lock = checkout_lock_stack.enter_context(
            file_lock(checkout_sync_lock_path(cfg, sub_oma), timeout_sec=30.0)
        )
        if not have_checkout_lock:
            return _requeue_atomic_infra(
                item_ids[0],
                f"CHECKOUT_SYNC_LOCK_BUSY: timed out re-acquiring checkout lock for {sub_oma}",
                release_on_exhaust=False,
            )
        if post_conflicts:
            detail = f"UPSTREAM_CONFLICT (pre-send): {', '.join(post_conflicts)}"
            print(f"[{utc_now_iso()}] [{sub_name}] ABORTED {orig_name} — {detail}", flush=True)
            _rollback_atomic_stage(release_desk=True)
            for cp in post_conflicts:
                c_stem = Path(cp).stem
                if c_stem:
                    add_raced_cache(cfg, c_stem, detail, permanent=True)
                    _try_resolve_rescue(cfg, c_stem, status="abandoned", worker=solver_w)
            _move_atomic_bundle_to_dir(
                cfg.paths.handoff_raced,
                staged_paths,
                claimed_json,
                orig_name,
                detail + "\n",
            )
            _append_result(
                cfg,
                {
                    "ts": utc_now_iso(),
                    "event": "atomic_bundle_raced",
                    "phase": "pre_send",
                    "submitter": sub_name,
                    "worker": worker_tag,
                    "conflicts": post_conflicts,
                },
            )
            log_event(
                cfg,
                worker_tag,
                "submit_raced",
                touch_hb=False,
                problem=bundle_root,
                phase="pre_send",
                conflicts=post_conflicts,
            )
            return False, False
        if not post_fetch_status.get("ok", True):
            log_event(
                cfg,
                "fleet",
                "upstream_conflict_fetch_warn",
                touch_hb=False,
                phase="pre_send",
                submitter=sub_name,
                reason=str(post_fetch_status.get("reason") or "")[:200],
            )

        # 7. Transactional single-rewrite commit into queue.tsv under batch lock guard
        row_keys_list: list[list[str]] = []
        new_rows: list[str] = []
        new_rels: set[str] = set()
        now_epoch = str(int(time.time()))
        for refreshed_row, rel_path, _blob_sha, _eff_lease in pending_batch_rows:
            cols = refreshed_row.split("\t")
            cols[0] = now_epoch
            final_row = "\t".join(cols)
            new_rows.append(final_row)
            new_rels.add(rel_path)
            dk = _queue_row_dedup_key(final_row)
            if dk is not None:
                committed_row_keys.append(dk)
                row_keys_list.append(list(dk))

        journal_data["phase"] = "committing"
        journal_data["bundle_row_keys"] = row_keys_list
        journal_path = _write_atomic_journal(sub_oma, orig_name, journal_data)

        try:
            with file_lock(batch_dir / "lock.guard", timeout_sec=10.0) as have_lock:
                if not have_lock:
                    raise TimeoutError(f"Timed out waiting for batch lock guard in {batch_dir}")
                if _oma_batch_lock_is_live(batch_dir / "lock"):
                    raise TimeoutError("another tools/oma.sh in this clone is using the batch")
                existing_lines: list[str] = []
                if q_path.is_file():
                    try:
                        for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines():
                            s = ln.rstrip("\r\n")
                            if not s:
                                continue
                            row_cols = s.split("\t")
                            row_rel = (
                                row_cols[1].replace("\\", "/")
                                if len(row_cols) >= 2 and row_cols[0].isdigit()
                                else row_cols[0].replace("\\", "/")
                            )
                            if row_rel in new_rels:
                                replaced_old_rows.append(s)
                                continue
                            existing_lines.append(s)
                    except OSError:
                        existing_lines = []
                existing_lines.extend(new_rows)
                merged = _dedup_queue_tsv_lines(existing_lines)
                if replaced_old_rows:
                    journal_data["replaced_old_rows"] = list(replaced_old_rows)
                    journal_path = _write_atomic_journal(sub_oma, orig_name, journal_data)
                commit_defer_stack.enter_context(_defer_shutdown_signal())
                if out_state is not None:
                    out_state["item_committed"] = True
                atomic_write_bytes(q_path, ("\n".join(merged) + "\n").encode("utf-8"))
                queue_committed = True
                if bool(meta.get("allow_shorter", False)):
                    _record_allow_shorter_markers(
                        batch_dir,
                        [(rp, bs) for _r, rp, bs, _fl in pending_batch_rows],
                        holds_lock_guard=True,
                    )

                for _refreshed_row, _rel_path, _blob_sha, eff_lease in pending_batch_rows:
                    if eff_lease != "none" and _is_safe_lease_filename(eff_lease):
                        beats_dir.mkdir(parents=True, exist_ok=True)
                        atomic_write_text(beats_dir / eff_lease, now_epoch + "\n")
        except (TimeoutError, OSError) as exc:
            return _requeue_atomic_infra(item_ids[0], f"BATCH_COMMIT_DEFERRED: {exc}", release_on_exhaust=False)

        # Commit durable done/ JSON BEFORE unlinking staged .lean files or removing the journal!
        replace_with_retry(claimed_json, cfg.paths.handoff_done / orig_name)
        committed = True
        for sp in staged_paths:
            if sp.is_file():
                try:
                    sp.unlink(missing_ok=True)
                except OSError:
                    pass
        if journal_path is not None:
            try:
                journal_path.unlink(missing_ok=True)
            except OSError:
                pass
        _record_done_index_many(cfg, item_ids)
        _record_bundle_completed_counter(cfg)
        _atomic_ok_attr = _extract_meta_attr(meta) or _worker_attribution_meta(cfg, solver_w)
        _append_result(
            cfg,
            {
                "ts": utc_now_iso(),
                "event": "atomic_bundle_ok",
                "submitter": sub_name,
                "worker": worker_tag,
                "items": item_ids,
                "cache_hits": cache_hits,
                **_atomic_ok_attr,
            },
        )
        _ok_items_text = [(p, k, fb.decode("utf-8", errors="replace")) for p, k, _d, _l, fb in validated_items]
        _ok_has_reds = any(k == "reduction" for _p, k, _t in _ok_items_text)
        _ok_unclosed = _find_unclosed_reduction_hyps(_ok_items_text) if _ok_has_reds else []
        _ok_red_meta: dict[str, Any] = {}
        if _ok_has_reds:
            _ok_red_meta["is_unclosed_partial"] = bool(_ok_unclosed)
            if _ok_unclosed:
                _ok_red_meta["unclosed_reductions"] = {rid: missing for rid, missing in _ok_unclosed}
        log_event(
            cfg,
            worker_tag,
            "atomic_submit_ok",
            touch_hb=False,
            count=len(item_ids),
            items=item_ids,
            cache_hits=cache_hits,
            **_ok_red_meta,
            **_atomic_ok_attr,
        )
        for pid in item_ids:
            _try_resolve_rescue(cfg, pid, status="solved", worker=solver_w)
        commit_defer_stack.close()
        return True, True
    except (TimeoutError, OSError):
        if not committed:
            _rollback_atomic_stage(release_desk=False)
        raise
    except Exception as exc:
        if not committed:
            _rollback_atomic_stage(release_desk=False)
            if not queue_committed:
                _quarantine_bundle_on_error(
                    cfg,
                    sub_oma,
                    sub_name=sub_name,
                    claimed_json=claimed_json,
                    orig_name=orig_name,
                    exc=exc,
                    meta=meta,
                    staged_paths=staged_paths,
                    event_name="atomic_bundle_fail",
                    reason="UNEXPECTED_ERROR",
                )
                return False, False
            raise
        raise
    except BaseException:
        if not committed:
            _rollback_atomic_stage(release_desk=False)
        raise
    finally:
        checkout_lock_stack.close()
        _release_atomic_fifo_ticket(ticket_path)
        commit_defer_stack.close()


def _scan_stage_names_in_dir(hdir: Path) -> tuple[set[str], bool]:
    names: set[str] = set()
    had_read_error = False
    if not hdir.is_dir() or is_link_or_junction(hdir):
        return names, had_read_error
    try:
        entries = list(hdir.glob("*.json"))
    except OSError:
        return names, True
    for jf in entries:
        if is_link_or_junction(jf):
            continue
        try:
            meta = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(meta, dict):
                continue
            ps = meta.get("proof_stage")
            if isinstance(ps, str) and ps.strip():
                names.add(Path(ps).name)
            raw_items = meta.get("items")
            if isinstance(raw_items, list):
                for it in raw_items:
                    if isinstance(it, dict) and isinstance(it.get("stage_file"), str):
                        names.add(Path(it["stage_file"]).name)
        except Exception:
            had_read_error = True
            continue
    return names, had_read_error


def _referenced_pending_stage_names(cfg: FleetConfig) -> tuple[set[str], bool]:
    """Collect every stage `.lean` filename referenced by live JSON bundles in `pending/` or `processing/`.

    Scans `pending/` -> `processing/` -> `pending/` and returns `(names, had_read_error)` so
    unreadable bundle JSONs abort orphan deletion rather than dropping live staged `.lean` files.
    """
    names: set[str] = set()
    had_err = False
    for d in (cfg.paths.handoff_pending, cfg.paths.handoff_processing, cfg.paths.handoff_pending):
        cur_names, cur_err = _scan_stage_names_in_dir(d)
        names.update(cur_names)
        if cur_err:
            had_err = True
    return names, had_err


def _live_handoff_stems(cfg: FleetConfig) -> set[str]:
    """Collect live bundle stems across `pending/` and `processing/` (union across two pending passes)."""
    stems: set[str] = set()

    def _collect(hdir: Path, *, strip_owner: bool) -> None:
        if not hdir.is_dir() or is_link_or_junction(hdir):
            return
        for jf in hdir.glob("*.json"):
            if is_link_or_junction(jf):
                continue
            stems.add(jf.stem)
            if strip_owner and "__" in jf.stem:
                stems.add(jf.stem.split("__", 1)[1])

    _collect(cfg.paths.handoff_pending, strip_owner=False)
    _collect(cfg.paths.handoff_processing, strip_owner=True)
    _collect(cfg.paths.handoff_pending, strip_owner=False)
    return stems


def _sweep_pending_orphans(cfg: FleetConfig) -> int:
    """Sweep aged orphan `.lean` / `.tmp` debris in `handoff/pending/` with read-error safety."""
    if not cfg.paths.handoff_pending.is_dir() or is_link_or_junction(cfg.paths.handoff_pending):
        return 0
    now_t = time.time()
    live_stems = _live_handoff_stems(cfg)
    live_stage_names, scan_err = _referenced_pending_stage_names(cfg)
    if scan_err:
        return 0

    def _matches_live_stem(orphan_path: Path, stems: set[str]) -> bool:
        if orphan_path.stem in stems:
            return True
        if orphan_path.suffix == ".lean":
            m = re.match(r"^(.+)_\d+_.+$", orphan_path.stem)
            if m and m.group(1) in stems:
                return True
        return False

    orphan_candidates: list[Path] = []
    for orphan in list(cfg.paths.handoff_pending.glob("*.lean")) + list(cfg.paths.handoff_pending.glob("*.tmp")):
        if is_link_or_junction(orphan):
            continue
        try:
            if (
                (now_t - orphan.stat().st_mtime) > _ORPHAN_STAGE_GRACE_SEC
                and not _matches_live_stem(orphan, live_stems)
                and orphan.name not in live_stage_names
            ):
                orphan_candidates.append(orphan)
        except OSError:
            continue
    removed = 0
    if orphan_candidates:
        recheck_stage_names, recheck_err = _referenced_pending_stage_names(cfg)
        if recheck_err:
            return 0
        recheck_stems = live_stems | _live_handoff_stems(cfg)
        recheck_stages = live_stage_names | recheck_stage_names
        for orphan in orphan_candidates:
            if is_link_or_junction(orphan):
                continue
            try:
                if (
                    (time.time() - orphan.stat().st_mtime) > _ORPHAN_STAGE_GRACE_SEC
                    and not _matches_live_stem(orphan, recheck_stems)
                    and orphan.name not in recheck_stages
                ):
                    if _unlink_with_retry(orphan, fallback_empty=False):
                        removed += 1
            except OSError:
                continue
    return removed


def _pending_json_retries_tuple(meta: dict[str, Any]) -> tuple[int, int]:
    try:
        r1 = int(meta.get("_retries") or 0)
    except (TypeError, ValueError):
        r1 = 0
    try:
        r2 = int(meta.get("_remote_retries") or 0)
    except (TypeError, ValueError):
        r2 = 0
    return (r1, r2)


def _recover_orphaned_processing(
    cfg: FleetConfig,
    safe_sub: str,
    sub_oma: Path,
    *,
    watchdog_sec: int = 300,
    periodic: bool = False,
) -> dict[str, Any]:
    """Recover dead batch locks, atomic journals, orphaned `handoff/processing/` items, and stale pending debris."""
    batch_dir = sub_oma / ".oma" / "batch"
    cleaned: list[str] = []
    journals_recovered: list[str] = []
    deferred_by_oma: dict[Path, set[str]] = {}
    own_journals_checked = False

    if not periodic:
        with file_lock(checkout_sync_lock_path(cfg, sub_oma), nonblocking=True) as have_own_sync:
            if have_own_sync:
                cleaned = _cleanup_dead_batch_locks(sub_oma, after_kill=False)
                normalize_batch_tsv_crlf(batch_dir, cfg=cfg, holds_checkout_lock=True)
                try:
                    sub_fc = cfg.paths.submitter_fc(safe_sub)
                    if sub_fc.is_dir() and not is_link_or_junction(sub_fc):
                        for fp in sub_fc.glob("OMASubmission_*"):
                            if is_link_or_junction(fp):
                                continue
                            if fp.is_file():
                                _unlink_with_retry(fp, fallback_empty=False)
                except (OSError, ValueError):
                    pass
                s_tok = _acquire_send_lock(cfg, safe_sub, stale_sec=max(600, watchdog_sec * 2 + 120))
                if s_tok:
                    try:
                        extra_cleaned = _cleanup_stale_git_and_batch_locks(
                            cfg,
                            sub_oma,
                            holds_sub_checkout_lock=True,
                        )
                        for c in extra_cleaned:
                            if c not in cleaned:
                                cleaned.append(c)
                    finally:
                        _release_send_lock(cfg, s_tok)
                journals_recovered, own_deferred = _recover_atomic_journals(cfg, sub_oma, safe_sub=safe_sub)
                own_journals_checked = True
                if own_deferred:
                    deferred_by_oma.setdefault(sub_oma, set()).update(own_deferred)
            else:
                print(
                    f"[{utc_now_iso()}] [{safe_sub}] Checkout sync lock busy; deferring own-checkout startup recovery",
                    flush=True,
                )

        if cleaned:
            print(f"[{utc_now_iso()}] [{safe_sub}] Cleaned stale locks: {cleaned}", flush=True)
        if journals_recovered:
            print(f"[{utc_now_iso()}] [{safe_sub}] Recovered uncommitted atomic journal(s): {journals_recovered}", flush=True)

    prefix = f"{safe_sub}__"
    owner_manifest_cache: dict[Path, dict[str, Any]] = {}
    all_sub_manifest_cache: list[dict[str, Any]] | None = None
    promoted: list[str] = []
    terminal: list[str] = []
    recovered: list[str] = []

    def _get_owner_manifests(owner_oma: Path) -> dict[str, Any]:
        if owner_oma not in owner_manifest_cache:
            owner_manifest_cache[owner_oma] = _load_oma_checkout_recovery_manifests(owner_oma)
        return owner_manifest_cache[owner_oma]

    def _get_all_submitter_manifests() -> list[dict[str, Any]]:
        nonlocal all_sub_manifest_cache
        if all_sub_manifest_cache is None:
            m_list: list[dict[str, Any]] = []
            seen_omas: set[Path] = set()
            for sname in cfg.submitter_names:
                s_oma = cfg.paths.submitter_oma(sname)
                if s_oma.is_dir() and not is_link_or_junction(s_oma):
                    try:
                        s_res = s_oma.resolve()
                    except (OSError, RuntimeError):
                        continue
                    if s_res not in seen_omas:
                        seen_omas.add(s_res)
                        m_list.append(_get_owner_manifests(s_oma))
            all_sub_manifest_cache = m_list
        return all_sub_manifest_cache

    def _item_manifest_status(
        mstate: dict[str, Any],
        *,
        rel: str,
        blob_sha: str,
        has_sha_meta: bool,
        allow_shorter: bool,
    ) -> tuple[str, str]:
        """Classify one item against one checkout's manifests: `('promote'|'terminal'|'none', source)`."""
        if not allow_shorter:
            if blob_sha:
                if blob_sha in mstate["promote_shas"].get(rel, set()):
                    return "promote", "sha"
                if rel in mstate["promote_path_only_rels"]:
                    return "promote", "site_or_wait"
            elif not has_sha_meta:
                if rel in mstate["promote_all_rels"]:
                    return "promote", "legacy_rel"
            else:
                if rel in mstate["promote_path_only_rels"]:
                    return "promote", "site_or_wait"
        else:
            if blob_sha and blob_sha in mstate["promote_shas"].get(rel, set()):
                return "promote", "sha"

        srcs = sorted(mstate["terminal_sources"].get(rel, set()))
        src_label = ",".join(srcs) if srcs else "quarantined.tsv"
        if blob_sha:
            if blob_sha in mstate["terminal_shas"].get(rel, set()):
                return "terminal", src_label
            if not allow_shorter and rel in mstate["terminal_path_only_rels"]:
                return "terminal", src_label
        elif not allow_shorter:
            if rel in mstate["terminal_shas"] or rel in mstate["terminal_path_only_rels"]:
                return "terminal", src_label

        return "none", ""

    def _staged_blob_sha1(raw_stage: Any) -> str:
        if not raw_stage:
            return ""
        sp = _resolve_stage_path(cfg, str(raw_stage), cfg.paths.handoff_pending)
        if sp is None or not sp.is_file() or is_link_or_junction(sp):
            return ""
        try:
            return _git_blob_sha1(sp.read_bytes())
        except OSError:
            return ""

    if cfg.paths.handoff_processing.is_dir() and not is_link_or_junction(cfg.paths.handoff_processing):
        for p in list(cfg.paths.handoff_processing.glob("*.json")):
            if is_link_or_junction(p):
                continue
            adopt = False
            orig = p.name
            owner_name = safe_sub
            owner_oma = sub_oma
            if p.name.startswith(prefix):
                if periodic:
                    continue
                adopt = True
                orig = p.name[len(prefix) :]
            elif "__" in p.name:
                cand_owner, rest = p.name.split("__", 1)
                if _daemon_owner_is_dead(cfg, cand_owner):
                    adopt = True
                    owner_name = cand_owner
                    orig = rest
            elif safe_sub == "submitter":
                # Only adopt unprefixed legacy items (never steal custom-named live daemons!)
                adopt = True
                orig = p.name
            if not adopt:
                continue

            sib_lock_path: Path | None = None
            sib_lock_tok = ""
            adoption_stack = ExitStack()
            try:
                if owner_name != safe_sub:
                    sib_lock_path, sib_lock_tok = _acquire_daemon_singleton_lock(cfg, owner_name)
                    if sib_lock_path is None:
                        continue
                    try:
                        cand_oma = cfg.paths.submitter_oma(owner_name)
                        if cand_oma.is_dir() and not is_link_or_junction(cand_oma):
                            owner_oma = cand_oma
                            if not adoption_stack.enter_context(
                                file_lock(checkout_sync_lock_path(cfg, owner_oma), nonblocking=True)
                            ):
                                continue
                            owner_recovered, owner_deferred = _recover_atomic_journals(cfg, owner_oma, safe_sub=safe_sub)
                            if owner_deferred:
                                deferred_by_oma.setdefault(owner_oma, set()).update(owner_deferred)
                            if owner_recovered:
                                journals_recovered.extend(owner_recovered)
                                print(
                                    f"[{utc_now_iso()}] [{safe_sub}] Recovered uncommitted atomic journal(s) for {owner_name}: {owner_recovered}",
                                    flush=True,
                                )
                                owner_manifest_cache.pop(owner_oma, None)
                                all_sub_manifest_cache = None
                    except ValueError:
                        pass
                else:
                    if not adoption_stack.enter_context(
                        file_lock(checkout_sync_lock_path(cfg, sub_oma), nonblocking=True)
                    ):
                        continue
                    if not periodic and not own_journals_checked:
                        late_rec, late_def = _recover_atomic_journals(cfg, sub_oma, safe_sub=safe_sub)
                        own_journals_checked = True
                        if late_def:
                            deferred_by_oma.setdefault(sub_oma, set()).update(late_def)
                        if late_rec:
                            journals_recovered.extend(late_rec)
                            print(
                                f"[{utc_now_iso()}] [{safe_sub}] Recovered uncommitted atomic journal(s): {late_rec}",
                                flush=True,
                            )
                            owner_manifest_cache.pop(sub_oma, None)
                            all_sub_manifest_cache = None

                # Never move a processing/ item whose atomic journal is deferred or still on disk
                if orig in deferred_by_oma.get(owner_oma, set()) or _has_atomic_journal_on_disk(owner_oma, orig):
                    continue

                if not p.is_file() or is_link_or_junction(p):
                    continue

                # Avoid resurrecting already-terminal items or overwriting a newer pending copy with higher retries
                try:
                    m = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                except Exception as exc:
                    err_msg = f"{type(exc).__name__}: {exc}"[:200]
                    print(
                        f"[{utc_now_iso()}] [{safe_sub}] [warn] deferring interrupted item {orig} after read/parse error: {err_msg}",
                        file=sys.stderr,
                        flush=True,
                    )
                    log_event(
                        cfg,
                        "fleet",
                        "recover_processing_error",
                        touch_hb=False,
                        submitter=safe_sub,
                        bundle=orig,
                        error=err_msg,
                    )
                    continue

                done_dst = cfg.paths.handoff_done / orig
                failed_dst = cfg.paths.handoff_failed / orig
                raced_dst = cfg.paths.handoff_raced / orig
                pending_dst = cfg.paths.handoff_pending / orig
                if (
                    (done_dst.is_file() and not is_link_or_junction(done_dst))
                    or (failed_dst.is_file() and not is_link_or_junction(failed_dst))
                    or (raced_dst.is_file() and not is_link_or_junction(raced_dst))
                ):
                    _unlink_with_retry(p, fallback_empty=False)
                    continue

                # Consult queue/sending/sent/site (accepted `receipt ` only)/site-wait/quarantined/dropped
                # before requeueing to pending/. Require exact blob SHA-1 match whenever SHA is present.
                promote_ids: list[str] = []
                terminal_sources_found: set[str] = set()
                staged_files: list[Path] = []
                inspect_failed = False

                try:
                    bundle_allow_shorter = bool(m.get("allow_shorter", False)) if isinstance(m, dict) else False
                    if isinstance(m, dict) and m.get("bundle_type") == "atomic_multi" and isinstance(m.get("items"), list):
                        expected_items: list[tuple[str, str, str, bool, bool]] = []
                        valid_bundle = len(m["items"]) > 0
                        for it in m["items"]:
                            if not isinstance(it, dict):
                                valid_bundle = False
                                break
                            it_pid = clean_problem_id(str(it.get("problem", "")))
                            it_kind = str(it.get("kind", "proof"))
                            if not it_pid or it_kind not in ("proof", "reduction", "statement"):
                                valid_bundle = False
                                break
                            it_allow_shorter = bundle_allow_shorter or bool(it.get("allow_shorter", False))
                            rel = _item_rel_path(it_pid, it_kind)
                            raw_st = it.get("stage_file")
                            has_sha_meta = bool(str(it.get("sha256") or "").strip())
                            blob_sha = _staged_blob_sha1(raw_st)
                            if blob_sha:
                                sp = _resolve_stage_path(cfg, str(raw_st), cfg.paths.handoff_pending)
                                if sp is not None:
                                    staged_files.append(sp)
                            expected_items.append((it_pid, rel, blob_sha, has_sha_meta, it_allow_shorter))
                        if valid_bundle and expected_items:
                            owner_m = _get_owner_manifests(owner_oma)
                            statuses: list[tuple[str, str]] = []
                            for _, rel, sha, has_sha_meta, it_allow_shorter in expected_items:
                                statuses.append(
                                    _item_manifest_status(
                                        owner_m,
                                        rel=rel,
                                        blob_sha=sha,
                                        has_sha_meta=has_sha_meta,
                                        allow_shorter=it_allow_shorter,
                                    )
                                )
                            if all(st == "promote" for st, _ in statuses):
                                promote_ids = [it_pid for it_pid, _, _, _, _ in expected_items]
                            else:
                                for st, src in statuses:
                                    if st == "terminal":
                                        terminal_sources_found.update(s for s in src.split(",") if s)
                    elif isinstance(m, dict):
                        prob = clean_problem_id(str(m.get("problem", "")))
                        if prob:
                            rel = f"proofs/{prob}.lean"
                            raw_st = m.get("proof_stage")
                            has_sha_meta = bool(str(m.get("sha256") or "").strip())
                            blob_sha = _staged_blob_sha1(raw_st)
                            if blob_sha:
                                sp = _resolve_stage_path(cfg, str(raw_st), cfg.paths.handoff_pending)
                                if sp is not None:
                                    staged_files.append(sp)
                            st, src = _item_manifest_status(
                                _get_owner_manifests(owner_oma),
                                rel=rel,
                                blob_sha=blob_sha,
                                has_sha_meta=has_sha_meta,
                                allow_shorter=bundle_allow_shorter,
                            )
                            if st == "none":
                                for mstate in _get_all_submitter_manifests():
                                    cand_st, cand_src = _item_manifest_status(
                                        mstate,
                                        rel=rel,
                                        blob_sha=blob_sha,
                                        has_sha_meta=has_sha_meta,
                                        allow_shorter=bundle_allow_shorter,
                                    )
                                    if cand_st == "promote":
                                        st, src = cand_st, cand_src
                                        break
                                    if cand_st == "terminal" and st == "none":
                                        st, src = cand_st, cand_src
                            if st == "promote":
                                promote_ids = [prob]
                            elif st == "terminal":
                                terminal_sources_found.update(s for s in src.split(",") if s)
                except Exception as exc:
                    inspect_failed = True
                    err_msg = f"{type(exc).__name__}: {exc}"[:200]
                    print(
                        f"[{utc_now_iso()}] [{safe_sub}] [warn] deferring interrupted item {orig} after inspection error: {err_msg}",
                        file=sys.stderr,
                        flush=True,
                    )
                    log_event(
                        cfg,
                        "fleet",
                        "recover_processing_error",
                        touch_hb=False,
                        submitter=safe_sub,
                        bundle=orig,
                        error=err_msg,
                    )

                if inspect_failed:
                    continue

                if promote_ids:
                    print(f"[{utc_now_iso()}] [{safe_sub}] PROMOTING already-queued item to done: {orig}", flush=True)
                    try:
                        replace_with_retry(p, done_dst)
                    except (FileNotFoundError, OSError):
                        continue
                    for sp in staged_files:
                        _unlink_with_retry(sp, fallback_empty=False)
                    _record_done_index_many(cfg, promote_ids)
                    _record_bundle_completed_counter(cfg)
                    _prom_solver = str((m.get("solver") or m.get("worker") or "") if isinstance(m, dict) else "")
                    for _pid in promote_ids:
                        _try_resolve_rescue(cfg, _pid, status="solved", worker=_prom_solver)
                    promoted.append(orig)
                elif terminal_sources_found:
                    src_str = ",".join(sorted(terminal_sources_found))
                    is_quar = "quarantined.tsv" in terminal_sources_found
                    term_status = "quarantine_needs_attention" if is_quar else "dropped_batch_row"
                    term_reason = "QUARANTINED_BATCH_ROW" if is_quar else "DROPPED_BATCH_ROW"
                    print(
                        f"[{utc_now_iso()}] [{safe_sub}] RECORDING terminal ({src_str}) processing item in failed/: {orig}",
                        flush=True,
                    )
                    try:
                        if isinstance(m, dict):
                            term_meta = dict(m)
                            term_meta["_status"] = term_status
                            term_meta["_reason"] = term_reason
                            term_meta["_lease_preserved"] = True
                            term_meta.pop("_next_retry_epoch", None)
                            _commit_requeue_or_quarantine(p, failed_dst, term_meta)
                        else:
                            replace_with_retry(p, failed_dst)
                    except (FileNotFoundError, OSError):
                        continue
                    for sp in staged_files:
                        if sp.is_file() and not is_link_or_junction(sp):
                            try:
                                replace_with_retry(sp, cfg.paths.handoff_failed / sp.name)
                            except OSError:
                                pass
                    try:
                        atomic_write_text(
                            cfg.paths.handoff_failed / f"{Path(orig).stem}.log",
                            f"{term_reason}: recovered from processing/ after matching {src_str}; "
                            f"recorded terminal without re-verification (lease preserved).\n",
                        )
                    except OSError:
                        pass
                    try:
                        _append_result(
                            cfg,
                            {
                                "ts": utc_now_iso(),
                                "event": "submit_fail",
                                "submitter": safe_sub,
                                "bundle": orig,
                                "status": term_status,
                                "reason": term_reason,
                                "manifest": src_str,
                                "lease_preserved": True,
                            },
                        )
                        log_event(
                            cfg,
                            "fleet",
                            "recover_processing_terminal",
                            touch_hb=False,
                            submitter=safe_sub,
                            bundle=orig,
                            status=term_status,
                            reason=term_reason,
                            manifest=src_str,
                        )
                    except Exception:
                        pass
                    terminal.append(orig)
                else:
                    if pending_dst.is_file() and not is_link_or_junction(pending_dst) and isinstance(m, dict):
                        try:
                            pend_meta = json.loads(pending_dst.read_text(encoding="utf-8", errors="replace"))
                            if isinstance(pend_meta, dict):
                                pend_r = _pending_json_retries_tuple(pend_meta)
                                proc_r = _pending_json_retries_tuple(m)
                                if pend_r > proc_r or (
                                    pend_r == proc_r and pending_dst.stat().st_mtime_ns >= p.stat().st_mtime_ns
                                ):
                                    _unlink_with_retry(p, fallback_empty=False)
                                    continue
                        except (OSError, ValueError, TypeError):
                            pass
                    print(f"[{utc_now_iso()}] [{safe_sub}] RECOVERING interrupted item back to pending: {orig}", flush=True)
                    try:
                        replace_with_retry(p, pending_dst)
                    except (FileNotFoundError, OSError):
                        continue
                    recovered.append(orig)
            finally:
                adoption_stack.close()
                if sib_lock_path is not None:
                    release_reapable_lock(
                        sib_lock_path,
                        expected_token=sib_lock_tok,
                        owner_pid=os.getpid(),
                    )

    if not periodic:
        _sweep_pending_orphans(cfg)

    all_deferred = sorted({b for bs in deferred_by_oma.values() for b in bs})
    return {
        "cleaned_locks": cleaned,
        "journals_recovered": journals_recovered,
        "journals_deferred": all_deferred,
        "promoted": promoted,
        "terminal": terminal,
        "recovered": recovered,
    }


def _prune_conflicted_atomic_rows_before_send(
    cfg: FleetConfig,
    sub_oma: Path,
    *,
    sub_name: str = "",
    dropped_out: list[str] | None = None,
    fetch_status_out: dict[str, Any] | None = None,
) -> list[str]:
    """Pre-send guard: drop any `queue.tsv` proof/reduction rows (and dependent children) conflicted on upstream/main."""
    if dropped_out is not None:
        dropped_out.clear()
    if fetch_status_out is not None:
        fetch_status_out.clear()
    batch_dir = sub_oma / ".oma" / "batch"
    q_path = batch_dir / "queue.tsv"
    if not q_path.is_file():
        return []
    if _oma_batch_lock_is_live(batch_dir / "lock"):
        print(
            "[warn] skipping pre-send conflict pruning: .oma/batch/lock is live",
            file=sys.stderr,
            flush=True,
        )
        return []
    try:
        rows = [ln.rstrip("\r\n") for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    except OSError:
        return []
    if not rows:
        return []

    allow_shorter_keys = set(_load_allow_shorter_markers_unlocked(batch_dir).keys())
    check_items: list[tuple[str, str]] = []
    for row in rows:
        cols = row.split("\t")
        rel = ""
        row_sha = cols[2].strip().lower() if len(cols) >= 3 and cols[0].strip().isdigit() else ""
        for col in cols:
            c = col.strip().replace("\\", "/")
            if c.startswith(("proofs/", "reductions/", "statements/")) and c.endswith(".lean"):
                rel = c
                break
        if rel and row_sha and f"{rel}\t{row_sha}" in allow_shorter_keys:
            continue
        if rel.startswith("reductions/") and rel.endswith(".lean"):
            rid = rel[len("reductions/") : -5]
            check_items.append((rid, "reduction"))
        elif rel.startswith("proofs/") and rel.endswith(".lean"):
            pid = rel[len("proofs/") : -5]
            check_items.append((pid, "proof"))

    if not check_items:
        return []

    check_paths = _atomic_conflict_rel_paths(check_items)
    fetch_status: dict[str, Any] = {}
    conflicts = _check_upstream_conflicts(
        cfg,
        sub_oma,
        check_paths,
        holds_send_lock=True,
        fetch_status=fetch_status,
    )
    if fetch_status_out is not None:
        fetch_status_out.update(fetch_status)
    if not fetch_status.get("ok", True):
        log_event(
            cfg,
            "fleet",
            "upstream_conflict_fetch_warn",
            touch_hb=False,
            phase="pre_send_prune",
            reason=str(fetch_status.get("reason") or "")[:200],
        )
    if not conflicts:
        return []

    conflict_set = {str(cp).replace("\\", "/") for cp in conflicts}
    bad_prefixes: set[str] = set()
    bad_proofs: set[str] = set()
    for cp in conflict_set:
        if cp.startswith("reductions/") and cp.endswith(".lean"):
            bad_prefixes.add(cp[len("reductions/") : -5])
        elif cp.startswith("proofs/") and cp.endswith(".lean"):
            bad_proofs.add(cp[len("proofs/") : -5])

    kept_parsed: list[tuple[str, str, str]] = []
    dropped_parsed: list[tuple[str, str, str]] = []
    live_leases: set[str] = set()
    live_targets: set[str] = set()
    with file_lock(batch_dir / "lock.guard", timeout_sec=10.0) as have_lock:
        if not have_lock:
            print(
                "[warn] skipping pre-send conflict pruning: timed out waiting for .oma/batch/lock.guard",
                file=sys.stderr,
                flush=True,
            )
            return []
        if _oma_batch_lock_is_live(batch_dir / "lock"):
            print(
                "[warn] skipping pre-send conflict pruning: .oma/batch/lock is live",
                file=sys.stderr,
                flush=True,
            )
            return []
        if not q_path.is_file():
            return []
        try:
            cur_rows = [
                ln.rstrip("\r\n")
                for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip()
            ]
        except OSError:
            return []

        allow_shorter_keys = set(_load_allow_shorter_markers_unlocked(batch_dir).keys())
        for row in cur_rows:
            cols = row.split("\t")
            rel = ""
            row_sha = cols[2].strip().lower() if len(cols) >= 3 and cols[0].strip().isdigit() else ""
            for col in cols:
                c = col.strip().replace("\\", "/")
                if c.startswith(("proofs/", "reductions/", "statements/")) and c.endswith(".lean"):
                    rel = c
                    break
            row_lease = ""
            if len(cols) >= 5:
                cand_lease = cols[4].strip()
                if cand_lease and cand_lease.lower() != "none":
                    row_lease = cand_lease
            if rel and row_sha and f"{rel}\t{row_sha}" in allow_shorter_keys:
                kept_parsed.append((row, rel, row_lease))
                continue
            drop = False
            if rel in conflict_set:
                drop = True
            elif rel.startswith(("proofs/", "reductions/")) and rel.endswith(".lean"):
                stem = Path(rel).stem
                if any(stem == bp or stem.startswith(f"{bp}.") for bp in bad_prefixes):
                    drop = True
                elif any(anc in bad_proofs for anc in ancestor_ids(stem)):
                    drop = True
            if drop:
                dropped_parsed.append((row, rel, row_lease))
            else:
                kept_parsed.append((row, rel, row_lease))

        if dropped_parsed:
            kept_rows = _dedup_queue_tsv_lines([r for r, _, _ in kept_parsed])
            if not kept_rows:
                _unlink_with_retry(q_path, fallback_empty=True)
            else:
                atomic_write_bytes(q_path, ("\n".join(kept_rows) + "\n").encode("utf-8"))

            active_allow_keys: set[tuple[str, str]] = set()
            for r_kept in kept_rows:
                kcols = r_kept.split("\t")
                if len(kcols) >= 3 and kcols[0].strip().isdigit():
                    active_allow_keys.add((kcols[1].strip().replace("\\", "/"), kcols[2].strip().lower()))

            live_leases = {rl for _, _, rl in kept_parsed if rl}
            for _, rel, _ in kept_parsed:
                if rel.startswith(("proofs/", "reductions/")) and rel.endswith(".lean"):
                    live_targets.add(lease_target_id(Path(rel).stem))

            sending_path = batch_dir / "sending.tsv"
            if sending_path.is_file() and not is_link_or_junction(sending_path):
                try:
                    sending_bytes = sending_path.read_bytes()
                    live_leases.update(_collect_tsv_leases(sending_bytes))
                    for ln in sending_bytes.decode("utf-8", errors="replace").splitlines():
                        scols = ln.split("\t")
                        if len(scols) >= 3 and scols[0].strip().isdigit():
                            active_allow_keys.add((scols[1].strip().replace("\\", "/"), scols[2].strip().lower()))
                        for sc in scols:
                            c = sc.strip().replace("\\", "/")
                            if c.startswith(("proofs/", "reductions/")) and c.endswith(".lean"):
                                live_targets.add(lease_target_id(Path(c).stem))
                                break
                except OSError:
                    pass
            _prune_allow_shorter_markers_unlocked(batch_dir, active_allow_keys)

            beats_dir = batch_dir / "beats"
            leases_dir = sub_oma / ".oma" / "leases"
            local_cand_leases: list[str] = []
            for _, rel, row_lease in dropped_parsed:
                stem = Path(rel).stem if rel.endswith(".lean") else ""
                target_id = lease_target_id(stem) if stem else ""
                if row_lease and row_lease not in local_cand_leases:
                    local_cand_leases.append(row_lease)
                if target_id and target_id not in live_targets:
                    lf = leases_dir / target_id
                    if lf.is_file() and not is_link_or_junction(lf):
                        try:
                            file_lease = lf.read_text(encoding="utf-8", errors="replace").strip()
                            if file_lease and file_lease.lower() != "none" and file_lease not in local_cand_leases:
                                local_cand_leases.append(file_lease)
                        except OSError:
                            pass
                        _unlink_with_retry(lf, fallback_empty=False)
            for lu in local_cand_leases:
                if lu in live_leases:
                    continue
                if beats_dir.is_dir() and _is_safe_lease_filename(lu):
                    _unlink_with_retry(beats_dir / lu, fallback_empty=False)

    if dropped_parsed:
        released_leases: set[str] = set()
        for _, _rel, row_lease in dropped_parsed:
            if row_lease and row_lease not in live_leases and row_lease not in released_leases:
                released_leases.add(row_lease)
                release_desk_lease(row_lease, reason="other", cfg=cfg)
        for cp in sorted(conflict_set):
            c_stem = Path(cp).stem
            if c_stem:
                add_raced_cache(cfg, c_stem, f"UPSTREAM_CONFLICT (pre-send): {cp}", permanent=True)
                _try_resolve_rescue(cfg, c_stem, status="abandoned")

        dropped_rels = list(dict.fromkeys(rel for _, rel, _ in dropped_parsed if rel))
        dropped_ids = [Path(rel).stem for rel in dropped_rels if rel]
        child_dropped = [rel for rel in dropped_rels if rel not in conflict_set]
        if child_dropped:
            _remove_done_index_ids(cfg, [Path(rel).stem for rel in child_dropped if rel])
        if dropped_out is not None:
            dropped_out.clear()
            dropped_out.extend(dropped_rels)

        moved_stems: set[str] = set()
        done_dir = cfg.paths.handoff_done
        raced_dir = cfg.paths.handoff_raced
        if done_dir.is_dir() and not is_link_or_junction(done_dir):
            raced_dir.mkdir(parents=True, exist_ok=True)
            dropped_id_set = {Path(r).stem for r in dropped_rels if r}
            match_tokens = set(dropped_id_set)
            for did in dropped_id_set:
                match_tokens.add(ancestor_ids(did)[-1])
            for jf in sorted(done_dir.glob("*.json")):
                if is_link_or_junction(jf):
                    continue
                jf_stem = jf.stem
                if not any(tok and tok in jf_stem for tok in match_tokens):
                    continue
                try:
                    jobj = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
                except (OSError, ValueError):
                    continue
                if not isinstance(jobj, dict):
                    continue
                jitems = jobj.get("items")
                if isinstance(jitems, list) and len(jitems) > 1:
                    continue
                jprob = str(jobj.get("problem") or jobj.get("problem_id") or "").strip()
                if not jprob and isinstance(jitems, list) and len(jitems) == 1:
                    it0 = jitems[0]
                    jprob = str(it0.get("problem") or it0.get("problem_id") or "") if isinstance(it0, dict) else str(it0 or "")
                jstem = (Path(jprob).stem if jprob.endswith(".lean") else clean_problem_id(jprob)) if jprob else ""
                if not jstem or jstem not in dropped_id_set:
                    continue
                try:
                    replace_with_retry(jf, raced_dir / jf.name)
                    moved_stems.add(jstem)
                except OSError:
                    continue
                lean_sib = jf.with_suffix(".lean")
                if lean_sib.is_file() and not is_link_or_junction(lean_sib):
                    try:
                        replace_with_retry(lean_sib, raced_dir / lean_sib.name)
                    except OSError:
                        pass

        direct_unmoved = [rel for rel in dropped_rels if rel in conflict_set and Path(rel).stem not in moved_stems]
        if child_dropped or direct_unmoved:
            ts_tag = int(time.time())
            nonce = uuid.uuid4().hex[:6]
            raced_dir.mkdir(parents=True, exist_ok=True)
            for rel in child_dropped:
                c_stem = Path(rel).stem
                if not c_stem or c_stem in moved_stems:
                    continue
                rec = {
                    "bundle_type": "pruned_child",
                    "event": "pre_send_upstream_conflict_child_dropped",
                    "problem": c_stem,
                    "rel_path": rel,
                    "conflicts": sorted(conflict_set),
                    "reason": f"dependent child dropped because upstream conflicted on {', '.join(sorted(conflict_set))}",
                    "ts": utc_now_iso(),
                }
                try:
                    atomic_write_text(
                        raced_dir / f"{ts_tag}_pruned_{nonce}_{c_stem}.json",
                        json.dumps(rec, indent=2) + "\n",
                    )
                except OSError:
                    pass
            for rel in direct_unmoved:
                d_stem = Path(rel).stem
                if not d_stem:
                    continue
                rec = {
                    "bundle_type": "upstream_conflict",
                    "event": "pre_send_upstream_conflict",
                    "problem": d_stem,
                    "rel_path": rel,
                    "conflicts": sorted(conflict_set),
                    "reason": f"dropped pre-send due to upstream conflict on {', '.join(sorted(conflict_set))}",
                    "ts": utc_now_iso(),
                }
                try:
                    atomic_write_text(
                        raced_dir / f"{ts_tag}_conflict_{nonce}_{d_stem}.json",
                        json.dumps(rec, indent=2) + "\n",
                    )
                except OSError:
                    pass
        _append_result(
            cfg,
            {
                "ts": utc_now_iso(),
                "event": "pre_send_upstream_conflict",
                "submitter": sub_name or sub_oma.parent.name,
                "conflicts": conflicts,
                "dropped_rels": dropped_rels,
                "dropped_ids": dropped_ids,
                "dropped_children": child_dropped,
            },
        )
        log_event(
            cfg,
            "fleet",
            "pre_send_upstream_conflict",
            touch_hb=False,
            submitter=sub_name or sub_oma.parent.name,
            conflicts=conflicts,
            dropped_rels=dropped_rels,
            dropped_ids=dropped_ids,
            dropped_children=child_dropped,
        )
    elif conflicts:
        _append_result(
            cfg,
            {
                "ts": utc_now_iso(),
                "event": "pre_send_upstream_conflict",
                "submitter": sub_name or sub_oma.parent.name,
                "conflicts": conflicts,
                "dropped_rels": [],
                "dropped_ids": [],
                "dropped_children": [],
            },
        )
        log_event(
            cfg,
            "fleet",
            "pre_send_upstream_conflict",
            touch_hb=False,
            submitter=sub_name or sub_oma.parent.name,
            conflicts=conflicts,
            dropped_rels=[],
            dropped_ids=[],
            dropped_children=[],
        )

    return conflicts


def _pending_handoff_sort_key(
    path: Path,
    now_epoch: float,
    *,
    age_promote_sec: float = 600.0,
) -> tuple[int, str]:
    """Sort shallowest pending proofs first, promoting aged deep proofs to prevent starvation."""
    depth = len(re.findall(r"\.R\d+", path.name))
    if depth > 0:
        lead = path.name.split("_", 1)[0]
        handoff_ts: float | None = None
        if lead.isdigit():
            handoff_ts = float(int(lead))
        else:
            try:
                handoff_ts = path.stat().st_mtime
            except OSError:
                handoff_ts = None
        if handoff_ts is not None and (now_epoch - handoff_ts) >= age_promote_sec:
            depth = 0
    return (depth, path.name)


def run_submitter_daemon(
    cfg: FleetConfig,
    *,
    sub_name: str = "submitter",
    poll_sec: int = 5,
    flush_min: int | None = None,
    flush_idle: int | None = None,
    once: bool = False,
    flush_only: bool = False,
) -> int:
    """Dedicated background submitter loop draining `handoff/pending` and flushing batches cleanly."""
    cfg.paths.ensure_runtime_dirs()
    safe_sub = normalize_worker_id(sub_name, allow_empty=False)
    if (
        safe_sub in RESERVED_WORKER_IDS
        or safe_sub.startswith(("pool_", "overseer_"))
        or (is_reserved_worker_id(safe_sub) and not safe_sub.startswith("submitter"))
    ):
        print(
            f"ERROR: Submitter name {safe_sub!r} collides with a reserved daemon/prefix namespace.",
            file=sys.stderr,
        )
        return 2
    sub_oma = cfg.paths.submitter_oma(safe_sub)
    sub_fc = cfg.paths.submitter_fc(safe_sub)
    if not sub_oma.is_dir():
        print(f"ERROR: Submitter checkout missing: {sub_oma}. Run `lts-fleet init` first.", file=sys.stderr)
        return 2

    # 1. Exclusive per-instance singleton lock (prevents --once or duplicate restart worktree collisions!)
    daemon_lock_path, daemon_token = _acquire_daemon_singleton_lock(cfg, safe_sub)
    if daemon_lock_path is None:
        print(f"[{utc_now_iso()}] [{safe_sub}] {daemon_token} Exiting cleanly.", flush=True)
        return 0

    def _reload_submit_cfg() -> tuple[int, int, int]:
        reload_fn = getattr(cfg, "reload_if_changed", None)
        if callable(reload_fn):
            try:
                reload_fn()
            except Exception:
                pass
        sc = cfg.data.get("submission", {})
        if not isinstance(sc, dict):
            sc = {}
        try:
            cur_f_min = int(flush_min if flush_min is not None else sc.get("flush_min_files", 5))
        except (TypeError, ValueError):
            cur_f_min = 5
        try:
            cur_f_idle = int(flush_idle if flush_idle is not None else sc.get("flush_idle_sec", 90))
        except (TypeError, ValueError):
            cur_f_idle = 90
        try:
            cur_watchdog = int(sc.get("send_watchdog_sec", 300))
        except (TypeError, ValueError):
            cur_watchdog = 300
        return cur_f_min, cur_f_idle, cur_watchdog

    def _is_excess_submitter() -> bool:
        if once or flush_only:
            return False
        return safe_sub not in set(cfg.submitter_names)

    f_min, f_idle, watchdog_sec = _reload_submit_cfg()
    sub_cfg = cfg.data.get("submission", {}) or {}

    # Shared state for 30s background heartbeat thread (throttles redundant identical-state writes)
    cfg_lock = getattr(cfg, "_lock", None) or nullcontext()
    with cfg_lock:
        init_paths = cfg.paths
    hb_file = init_paths.handoff_dir / f"daemon_{safe_sub}.heartbeat"
    hb_state = {"state": "starting"}
    hb_lock = threading.Lock()
    hb_meta = {"state": "", "mono": 0.0}
    hb_stop = threading.Event()

    def _write_hb(*, force: bool = False) -> None:
        with hb_lock:
            cur_state = hb_state["state"]
            now_m = time.monotonic()
            if not force and hb_meta["state"] == cur_state and (now_m - hb_meta["mono"]) < 25.0:
                return
            with cfg_lock:
                cur_hb_file = cfg.paths.handoff_dir / f"daemon_{safe_sub}.heartbeat"
            ext_blk = read_external_blocker(cfg)
            payload: dict[str, Any] = {
                "sub": safe_sub,
                "pid": os.getpid(),
                "boot_id": host_boot_id(),
                "proc_start": process_start_id(os.getpid()),
                "ts": utc_now_iso(),
                "ts_epoch": round(time.time(), 2),
                "state": cur_state,
            }
            if ext_blk:
                payload["blocked_external"] = ext_blk
            elif is_paused(cfg):
                payload["paused"] = True
            try:
                atomic_write_text(cur_hb_file, json.dumps(payload, separators=(",", ":")) + "\n")
                hb_meta["state"] = cur_state
                hb_meta["mono"] = now_m
            except OSError:
                pass

    def _hb_loop() -> None:
        while not hb_stop.wait(30.0):
            _write_hb()

    _write_hb(force=True)
    hb_thread = threading.Thread(target=_hb_loop, daemon=True)
    hb_thread.start()

    prev_sigterm: Any = None
    installed_sigterm = False
    shutting_down = False
    if hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread():
        def _handle_sigterm(signum: int, _frame: Any) -> None:
            nonlocal shutting_down
            global _PENDING_SHUTDOWN_SIGNAL
            with _DEFER_SHUTDOWN_LOCK:
                if _DEFER_SHUTDOWN_DEPTH > 0:
                    if _PENDING_SHUTDOWN_SIGNAL is None:
                        _PENDING_SHUTDOWN_SIGNAL = _ShutdownSignal(f"Received SIGTERM ({signum})")
                    shutting_down = True
                    return
            if shutting_down:
                return
            shutting_down = True
            raise _ShutdownSignal(f"Received SIGTERM ({signum})")

        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
            installed_sigterm = True
        except (OSError, ValueError):
            installed_sigterm = False

    try:
        # 2. Startup log rotation & recovery: dual dead batch lock cleanup, CRLF fix, stale ref locks, dead-submitter adoption
        _maybe_rotate_daemon_log(cfg, safe_sub)
        last_log_rotate = time.monotonic()
        last_periodic_maint = last_log_rotate
        last_dead_adopt = last_log_rotate
        batch_dir = sub_oma / ".oma" / "batch"
        if not flush_only:
            _recover_orphaned_processing(cfg, safe_sub, sub_oma, watchdog_sec=watchdog_sec)
        prune_verify_cache(cfg)

        backend = load_backend(cfg)
        last_queue_activity = time.monotonic()
        send_cooldown = 30.0
        # Initialize negative so freshly booted hosts and `--once` flush immediately!
        last_send_attempt = time.monotonic() - send_cooldown - 1.0
        send_consec_fails = 0
        site_hold_active = False
        need_atomic_flush = False
        remote_unavail_streak = 0
        remote_unavail_until_mono = 0.0
        last_remote_unavail_event_mono = -1e9
        last_unsent_digest = ""
        force_flush_next = False
        need_fork_sync = False

        print(
            f"[{utc_now_iso()}] Submitter '{safe_sub}' started (backend={backend.name}, "
            f"flush>={f_min} or idle>={f_idle}s, watchdog={watchdog_sec}s, mode={sub_cfg.get('mode', 'site')})",
            flush=True,
        )

        stop_file = cfg.paths.daemons_dir / f"{safe_sub}.stop"
        my_pid = os.getpid()
        my_boot = host_boot_id()
        my_start = process_start_id(my_pid)

        def _stop_requested() -> bool:
            return _stop_sentinel_matches_self(stop_file, my_pid=my_pid, my_boot=my_boot, my_start=my_start)

        def _sleep_interruptible(seconds: float) -> bool:
            deadline = time.monotonic() + max(0.0, float(seconds))
            while True:
                if _stop_requested():
                    return True
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return False
                time.sleep(min(0.2, remaining))

        def _sync_flush_state(unsent: int, cur_digest: str) -> None:
            nonlocal site_hold_active, last_unsent_digest, send_cooldown, send_consec_fails
            nonlocal force_flush_next, need_atomic_flush
            if unsent == 0:
                site_hold_active = False
                last_unsent_digest = ""
                send_cooldown = 30.0
                send_consec_fails = 0
                force_flush_next = False
                need_atomic_flush = False
            elif cur_digest and cur_digest != last_unsent_digest:
                site_hold_active = False
                if send_cooldown > 30.0:
                    send_cooldown = 30.0
                if need_atomic_flush:
                    force_flush_next = True
                    need_atomic_flush = False
                    send_cooldown = 0.0

        def _try_flush_batch(
            q_cnt: int,
            s_cnt: int,
            unsent: int,
            *,
            wait_lock_sec: float = 0.0,
        ) -> tuple[bool, bool, bool]:
            """Acquire `claims/send.lock` and flush queued rows; returns `(did_flush, lock_busy, send_failed)`."""
            nonlocal f_min, f_idle, watchdog_sec, force_flush_next, need_atomic_flush
            nonlocal last_unsent_digest, site_hold_active, send_cooldown, send_consec_fails
            nonlocal need_fork_sync, last_queue_activity, last_send_attempt
            active_cap = _read_site_upload_backoff(cfg)
            if active_cap is not None:
                rem_cap = float(active_cap["until_epoch"]) - time.time()
                send_cooldown = max(send_cooldown, min(300.0, max(30.0, rem_cap)))
                last_send_attempt = time.monotonic()
                return False, False, False
            deadline = time.monotonic() + max(0.0, float(wait_lock_sec))
            lock_tok: str | None = None
            while True:
                lock_tok = _acquire_send_lock(cfg, safe_sub, stale_sec=max(600, watchdog_sec * 2 + 120))
                if lock_tok:
                    break
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    return False, True, False
                if _sleep_interruptible(min(1.0, rem)):
                    raise _ShutdownSignal("Stop sentinel requested shutdown")
            send_failed = False
            try:
                active_cap_post = _read_site_upload_backoff(cfg)
                if active_cap_post is not None:
                    rem_cap = float(active_cap_post["until_epoch"]) - time.time()
                    send_cooldown = max(send_cooldown, min(300.0, max(30.0, rem_cap)))
                    last_send_attempt = time.monotonic()
                    return False, False, False
                with file_lock(checkout_sync_lock_path(cfg, sub_oma), timeout_sec=30.0) as have_send_sync_lock:
                    if not have_send_sync_lock:
                        print(
                            f"[{utc_now_iso()}] [{safe_sub}] Checkout sync lock busy; deferring batch flush",
                            flush=True,
                        )
                        last_send_attempt = time.monotonic()
                        return False, True, False
                    f_min, f_idle, watchdog_sec = _reload_submit_cfg()
                    # Pre-send upstream-conflict guard for any queued atomic reduction trees
                    pre_send_dropped: list[str] = []
                    pre_send_fetch_status: dict[str, Any] = {}
                    pre_send_conflicts = _prune_conflicted_atomic_rows_before_send(
                        cfg,
                        sub_oma,
                        sub_name=safe_sub,
                        dropped_out=pre_send_dropped,
                        fetch_status_out=pre_send_fetch_status,
                    )
                    if pre_send_conflicts:
                        child_dropped = [
                            r for r in pre_send_dropped if r not in set(pre_send_conflicts)
                        ]
                        print(
                            f"[{utc_now_iso()}] [{safe_sub}] PRE_SEND_UPSTREAM_CONFLICT dropped conflicted rows: "
                            f"{', '.join(pre_send_conflicts)}"
                            + (
                                f" (dependent children dropped: {', '.join(child_dropped)})"
                                if child_dropped
                                else ""
                            ),
                            flush=True,
                        )
                        q_cnt = _count_tsv_rows(batch_dir / "queue.tsv")
                        s_cnt = _count_tsv_rows(batch_dir / "sending.tsv")
                        unsent = q_cnt + s_cnt
                        if unsent == 0:
                            force_flush_next = False
                            need_atomic_flush = False
                            last_unsent_digest = ""
                            site_hold_active = False
                            send_cooldown = 30.0
                            send_consec_fails = 0
                            return False, False, False

                    if unsent < 1:
                        return False, False, False

                    hb_state["state"] = "sending"
                    _write_hb()
                    force_flush_next = False
                    pre_digest = _batch_state_digest(batch_dir)
                    skip_pf = bool(
                        pre_send_fetch_status.get("attempted")
                        or pre_send_fetch_status.get("reason") in ("coalesced", "rate_limit_backoff")
                    )
                    print(f"[{utc_now_iso()}] [{safe_sub}] FLUSHING {unsent} file(s) (queue={q_cnt}, sending={s_cnt})...", flush=True)
                    t0 = time.monotonic()
                    adaptive_limit = 15 if send_consec_fails <= 0 else (8 if send_consec_fails == 1 else 4)
                    if need_fork_sync:
                        src_rc, send_out = _run_oma_send(
                            cfg,
                            sub_oma,
                            sub_fc,
                            watchdog_sec,
                            sync_fork=True,
                            skip_pre_fetch=skip_pf,
                            batch_send_limit=adaptive_limit,
                        )
                    else:
                        src_rc, send_out = _run_oma_send(
                            cfg,
                            sub_oma,
                            sub_fc,
                            watchdog_sec,
                            skip_pre_fetch=skip_pf,
                            batch_send_limit=adaptive_limit,
                        )
                    el = round(time.monotonic() - t0, 1)
                    post_digest = _batch_state_digest(batch_dir)
                    post_unsent = _count_tsv_rows(batch_dir / "queue.tsv") + _count_tsv_rows(batch_dir / "sending.tsv")
                    last_unsent_digest = post_digest if post_unsent > 0 else ""

                    send_out_safe = redact_text_secrets(send_out)
                    need_fork_sync = bool(
                        not _SITE_PENDING_CAP_429_RE.search(send_out)
                        and _SITE_CAP_OR_PR_FALLBACK_RE.search(send_out)
                    )
                    is_site_cap = False
                    if src_rc == 0:
                        _clear_site_upload_backoff(cfg)
                        send_consec_fails = 0
                        if post_unsent == 0:
                            site_hold_active = False
                            send_cooldown = 30.0
                            last_unsent_digest = ""
                        # Detect site.later / held rows with zero forward progress -> avoid 14-day 30-90s busy loop!
                        elif post_digest == pre_digest or re.search(
                            r"waits until|wait for another author|identical_to_a_queued_receipt",
                            send_out,
                            re.I,
                        ):
                            site_hold_active = True
                            send_cooldown = min(3600.0, max(900.0, send_cooldown * 2.0))
                        else:
                            site_hold_active = False
                            send_cooldown = 30.0
                    else:
                        send_failed = True
                        send_consec_fails += 1
                        is_site_cap = bool(_SITE_PENDING_CAP_429_RE.search(send_out))
                        if is_site_cap:
                            base_cd = min(1800.0, 600.0 * (2 ** min(1, max(0, send_consec_fails - 1))))
                        else:
                            base_cd = min(240.0, 30.0 * (2 ** min(3, send_consec_fails)))
                        send_cooldown = round(base_cd * random.uniform(0.85, 1.15), 1)
                        if is_site_cap:
                            _record_site_upload_backoff(
                                cfg,
                                backoff_sec=send_cooldown,
                                reason="site_pending_cap",
                                submitter_name=safe_sub,
                            )
                    summary = re.sub(r"\r?\n", " | ", send_out_safe)[:240]
                    print(f"[{utc_now_iso()}] [{safe_sub}] SEND rc={src_rc} ({el}s, next_cooldown={int(send_cooldown)}s): {summary}", flush=True)
                    result_rec: dict[str, Any] = {
                        "ts": utc_now_iso(),
                        "event": "send",
                        "submitter": safe_sub,
                        "files": unsent,
                        "rc": src_rc,
                        "elapsed_s": el,
                        "output": send_out_safe[:500],
                    }
                    if is_site_cap:
                        result_rec["defer_reason"] = "site_pending_cap"
                    _append_result(cfg, result_rec)
                    last_queue_activity = time.monotonic()
                    last_send_attempt = time.monotonic()
                    return True, False, send_failed
            finally:
                _release_send_lock(cfg, lock_tok)

        while True:
            _raise_if_pending_shutdown()
            if _stop_requested():
                raise _ShutdownSignal("Stop sentinel requested shutdown")
            claimed_json: Path | None = None
            meta: dict[str, Any] | None = None
            orig_name = ""
            item_committed = False
            active_bundle_state: dict[str, Any] | None = None
            saw_remote_unavailable = False
            had_send_failure = False

            def _current_item_committed() -> bool:
                return bool(
                    item_committed
                    or (active_bundle_state is not None and active_bundle_state.get("item_committed"))
                    or _has_atomic_journal_on_disk(sub_oma, orig_name)
                )
            try:
                f_min, f_idle, watchdog_sec = _reload_submit_cfg()
                draining_excess = _is_excess_submitter()
                _drain_deferred_ticket_unlinks()
                now_maint = time.monotonic()
                if (now_maint - last_log_rotate) >= 60.0:
                    _maybe_rotate_daemon_log(cfg, safe_sub)
                    last_log_rotate = now_maint
                if (now_maint - last_dead_adopt) >= 60.0:
                    _recover_orphaned_processing(cfg, safe_sub, sub_oma, watchdog_sec=watchdog_sec, periodic=True)
                    last_dead_adopt = now_maint
                if (now_maint - last_periodic_maint) >= 300.0:
                    prune_verify_cache(cfg)
                    _sweep_pending_orphans(cfg)
                    last_periodic_maint = now_maint
                hb_state["state"] = "draining" if draining_excess else "idle"
                _write_hb()

                if flush_only:
                    q_top = _count_tsv_rows(batch_dir / "queue.tsv")
                    s_top = _count_tsv_rows(batch_dir / "sending.tsv")
                    unsent_top = q_top + s_top
                    if unsent_top < 1:
                        return 0
                    _did_flush_top, _lock_busy_top, send_failed_top = _try_flush_batch(
                        q_top, s_top, unsent_top, wait_lock_sec=30.0
                    )
                    return 1 if send_failed_top else 0

                # Drain ready sending/queued backlogs BEFORE claiming more handoffs so busy submitters
                # do not pile new verifications on top of stranded batches.
                if not once:
                    q_top = _count_tsv_rows(batch_dir / "queue.tsv")
                    s_top = _count_tsv_rows(batch_dir / "sending.tsv")
                    unsent_top = q_top + s_top
                    now_top = time.monotonic()
                    _sync_flush_state(unsent_top, _batch_state_digest(batch_dir) if unsent_top > 0 else "")
                    if (
                        unsent_top >= 1
                        and not site_hold_active
                        and (now_top - last_send_attempt) >= send_cooldown
                        and (s_top >= 1 or unsent_top >= f_min or force_flush_next or draining_excess)
                    ):
                        wait_s = 15.0 if (s_top >= 1 or unsent_top >= max(f_min * 2, 10)) else 0.0
                        did_flush_top, lock_busy_top, send_failed_top = _try_flush_batch(
                            q_top, s_top, unsent_top, wait_lock_sec=wait_s
                        )
                        had_send_failure = had_send_failure or send_failed_top
                        if did_flush_top:
                            continue
                        if lock_busy_top and unsent_top >= max(f_min * 4, 20):
                            if _sleep_interruptible(2.0):
                                raise _ShutdownSignal("Stop sentinel requested shutdown")
                            continue

                # Atomically claim shallowest pending proof first (prioritize tree closures!),
                # skipping new claims while per-daemon REMOTE_UNAVAILABLE backoff is active
                # or while this excess submitter is draining after scale-down.
                now_mono_loop = time.monotonic()
                if not flush_only and not draining_excess and now_mono_loop >= remote_unavail_until_mono:
                    now_epoch = time.time()
                    candidates = sorted(
                        (
                            p
                            for p in cfg.paths.handoff_pending.glob("*.json")
                            if not is_link_or_junction(p)
                        ),
                        key=lambda p: _pending_handoff_sort_key(p, now_epoch),
                    )
                    # Prefer immediately ready items first; skip atomic bundles whose root is already
                    # being verified by another submitter so disjoint roots make progress in parallel.
                    active_atomic_cks = _active_atomic_conflict_keys(cfg)
                    deferred_fallback: list[Path] = []
                    for cand in candidates:
                        try:
                            raw_meta = json.loads(cand.read_text(encoding="utf-8", errors="replace"))
                            if isinstance(raw_meta, dict):
                                next_retry = float(raw_meta.get("_next_retry_epoch") or 0.0)
                                is_remote_backoff = bool(raw_meta.get("_remote_retries"))
                                if math.isfinite(next_retry) and next_retry > now_epoch:
                                    if once and not is_remote_backoff:
                                        deferred_fallback.append(cand)
                                    continue
                                cand_cks = _handoff_atomic_conflict_keys(cfg, raw_meta)
                                if cand_cks and (cand_cks & active_atomic_cks):
                                    if once:
                                        deferred_fallback.append(cand)
                                    continue
                        except FileNotFoundError:
                            continue
                        except (OSError, ValueError, TypeError):
                            pass
                        dst = cfg.paths.handoff_processing / f"{safe_sub}__{cand.name}"
                        try:
                            cand.replace(dst)
                            claimed_json = dst
                            orig_name = cand.name
                            break
                        except OSError:
                            continue
                    if claimed_json is None and once and deferred_fallback:
                        for cand in deferred_fallback:
                            dst = cfg.paths.handoff_processing / f"{safe_sub}__{cand.name}"
                            try:
                                cand.replace(dst)
                                claimed_json = dst
                                orig_name = cand.name
                                break
                            except OSError:
                                continue

                if claimed_json is not None:
                    hb_state["state"] = "verifying"
                    _write_hb()
                    item_defer_stack = ExitStack()
                    try:
                        try:
                            meta = json.loads(claimed_json.read_text(encoding="utf-8"))
                            if not isinstance(meta, dict):
                                raise ValueError("handoff metadata must be a JSON object")
                        except (json.JSONDecodeError, ValueError) as exc:
                            # Poison-pill quarantine: corrupt JSON goes straight to failed/
                            try:
                                replace_with_retry(claimed_json, cfg.paths.handoff_failed / orig_name)
                            except OSError:
                                pass
                            atomic_write_text(cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log", f"CORRUPT_JSON: {exc}\n")
                            _append_result(
                                cfg,
                                {
                                    "ts": utc_now_iso(),
                                    "event": "submit_fail",
                                    "submitter": safe_sub,
                                    "bundle": orig_name,
                                    "reason": "CORRUPT_JSON",
                                    "error": str(exc)[:200],
                                },
                            )
                            log_event(
                                cfg,
                                "fleet",
                                "submit_fail",
                                touch_hb=False,
                                bundle=orig_name,
                                reason="CORRUPT_JSON",
                                error=str(exc)[:200],
                            )
                            claimed_json = None
                            continue

                        if meta.get("bundle_type") == "atomic_multi":
                            suppress_ev = (
                                time.monotonic() - last_remote_unavail_event_mono
                            ) < _REMOTE_UNAVAILABLE_EVENT_MIN_INTERVAL_SEC
                            bundle_state: dict[str, Any] = {"suppress_remote_event": suppress_ev}
                            active_bundle_state = bundle_state
                            ok_b, need_f = _process_atomic_multi_bundle(
                                cfg,
                                backend,
                                safe_sub,
                                sub_oma,
                                sub_fc,
                                claimed_json,
                                orig_name,
                                meta,
                                out_state=bundle_state,
                            )
                            claimed_json = None
                            active_bundle_state = None
                            if bundle_state.get("remote_unavailable"):
                                saw_remote_unavailable = True
                                if not suppress_ev:
                                    last_remote_unavail_event_mono = time.monotonic()
                            else:
                                remote_unavail_streak = 0
                                remote_unavail_until_mono = 0.0
                            if ok_b:
                                last_queue_activity = time.monotonic()
                                if need_f:
                                    need_atomic_flush = True
                                    if send_consec_fails == 0 and not site_hold_active:
                                        force_flush_next = True
                                        need_atomic_flush = False
                                        send_cooldown = 0.0
                        else:
                            try:
                                prob = validate_problem_id(meta.get("problem"))
                            except ValueError as exc:
                                w_bad = str(meta.get("worker", "unknown"))
                                try:
                                    replace_with_retry(claimed_json, cfg.paths.handoff_failed / orig_name)
                                except OSError:
                                    pass
                                atomic_write_text(
                                    cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log",
                                    f"INVALID_PROBLEM_ID: {exc}\n",
                                )
                                _append_result(
                                    cfg,
                                    {
                                        "ts": utc_now_iso(),
                                        "event": "submit_fail",
                                        "submitter": safe_sub,
                                        "worker": w_bad,
                                        "bundle": orig_name,
                                        "reason": "INVALID_PROBLEM_ID",
                                        "error": str(exc)[:200],
                                    },
                                )
                                log_event(
                                    cfg,
                                    w_bad,
                                    "submit_fail",
                                    touch_hb=False,
                                    bundle=orig_name,
                                    reason="INVALID_PROBLEM_ID",
                                    error=str(exc)[:200],
                                )
                                claimed_json = None
                                continue

                            raw_stage = meta.get("proof_stage")
                            stage_lean = _resolve_stage_path(
                                cfg, str(raw_stage or ""), cfg.paths.handoff_pending
                            )
                            worker_tag = str(meta.get("worker", "unknown"))
                            allow_shorter = bool(meta.get("allow_shorter", False))
                            lease_uuid = _sanitize_lease_token(meta.get("lease"))
                            expected_sha = str(meta.get("sha256") or "")

                            if stage_lean is None:
                                try:
                                    replace_with_retry(claimed_json, cfg.paths.handoff_failed / orig_name)
                                except OSError:
                                    pass
                                atomic_write_text(
                                    cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log",
                                    f"INVALID_OR_MISSING_STAGE_FILE: {raw_stage!r}\n",
                                )
                                _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                _append_result(
                                    cfg,
                                    {
                                        "ts": utc_now_iso(),
                                        "event": "submit_fail",
                                        "submitter": safe_sub,
                                        "problem": prob,
                                        "worker": worker_tag,
                                        "reason": "INVALID_OR_MISSING_STAGE_FILE",
                                    },
                                )
                                log_event(
                                    cfg,
                                    worker_tag,
                                    "submit_fail",
                                    touch_hb=False,
                                    problem=prob,
                                    reason="INVALID_OR_MISSING_STAGE_FILE",
                                )
                                claimed_json = None
                                continue

                            if expected_sha and _sha256_file(stage_lean) != expected_sha:
                                replace_with_retry(claimed_json, cfg.paths.handoff_failed / orig_name)
                                replace_with_retry(stage_lean, cfg.paths.handoff_failed / stage_lean.name)
                                atomic_write_text(
                                    cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log",
                                    f"SHA256_MISMATCH: expected {expected_sha}\n",
                                )
                                _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                _append_result(
                                    cfg,
                                    {
                                        "ts": utc_now_iso(),
                                        "event": "submit_fail",
                                        "submitter": safe_sub,
                                        "problem": prob,
                                        "worker": worker_tag,
                                        "reason": "SHA256_MISMATCH",
                                    },
                                )
                                log_event(
                                    cfg,
                                    worker_tag,
                                    "submit_fail",
                                    touch_hb=False,
                                    problem=prob,
                                    reason="SHA256_MISMATCH",
                                )
                                claimed_json = None
                                continue

                            print(f"[{utc_now_iso()}] [{safe_sub}] SUBMITTING {prob} (from {worker_tag})...", flush=True)

                            # Refresh live config before race check & verification
                            f_min, f_idle, watchdog_sec = _reload_submit_cfg()

                            # Pre-check live race with lineage + twins (skipped when allow_shorter=True!)
                            pre_raced_msg = ""
                            if not allow_shorter:
                                raced_map, race_api_ok, race_err = check_live_race_status(
                                    cfg,
                                    [prob],
                                    timeout=5,
                                    include_desk_taken=is_valid_github_handle(getattr(cfg, "github_handle", "")),
                                    update_cache=True,
                                )
                                if not race_api_ok:
                                    err_txt = str(race_err or "API unavailable").strip()[:200]
                                    print(
                                        f"[{utc_now_iso()}] [{safe_sub}] [warn] live race check unavailable for {prob} "
                                        f"({err_txt}); proceeding unverified",
                                        file=sys.stderr,
                                        flush=True,
                                    )
                                    log_event(
                                        cfg,
                                        "fleet",
                                        "submit_race_check_unverified",
                                        touch_hb=False,
                                        problem=prob,
                                        submitter=safe_sub,
                                        reason=err_txt,
                                    )
                                pre_raced_msg = raced_map.get(prob, "")

                            if pre_raced_msg:
                                print(f"[{utc_now_iso()}] [{safe_sub}] RACED {prob}: {pre_raced_msg}", flush=True)
                                _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                replace_with_retry(claimed_json, cfg.paths.handoff_raced / orig_name)
                                if stage_lean.is_file():
                                    replace_with_retry(stage_lean, cfg.paths.handoff_raced / stage_lean.name)
                                _append_result(
                                    cfg,
                                    {"ts": utc_now_iso(), "event": "submit_raced_pr", "submitter": safe_sub, "problem": prob, "tail": pre_raced_msg},
                                )
                                log_event(
                                    cfg,
                                    worker_tag,
                                    "submit_raced",
                                    touch_hb=False,
                                    problem=prob,
                                    phase="pre_verify",
                                    reason=pre_raced_msg[:200],
                                )
                                if re.search(
                                    r"already (?:solved|merged|refuted|settled|proved|on (?:upstream )?main)|on_main",
                                    pre_raced_msg,
                                    re.I,
                                ):
                                    _try_resolve_rescue(cfg, prob, status="abandoned", worker=str(meta.get("solver") or worker_tag or ""))
                                claimed_json = None
                            else:
                                dst_proof = ensure_contained_path(
                                    sub_oma / "proofs" / f"{prob}.lean",
                                    sub_oma,
                                    allow_missing=True,
                                )
                                solver_raw = str(meta.get("solver") or worker_tag or "")
                                try:
                                    solver_w = normalize_worker_id(solver_raw, allow_empty=True)
                                except ValueError:
                                    solver_w = ""
                                q_tsv_path = batch_dir / "queue.tsv"
                                expected_rel = f"proofs/{prob}.lean"
                                inject_res: tuple[bool, str, list[str], set[tuple[str, str, str]]] | None = None

                                def _log_single_retry(att: int, mx: int, delay: float, vr: VerifyResult, _p: str = prob) -> None:
                                    print(
                                        f"[{utc_now_iso()}] [{safe_sub}] RETRYING {_p} in-place "
                                        f"({att}/{mx}, rc={vr.exit_code}, sleep={delay:.1f}s)",
                                        flush=True,
                                    )

                                with file_lock(checkout_sync_lock_path(cfg, sub_oma), timeout_sec=30.0) as have_sync_lock:
                                    if not have_sync_lock:
                                        raise TimeoutError(f"Timed out waiting for checkout sync lock on {sub_oma}")
                                    if solver_w and cfg.paths.worker_oma(solver_w).is_dir():
                                        if not _sync_prereqs_to_submitters(
                                            cfg,
                                            solver_w,
                                            prob,
                                            target_sub_oma=sub_oma,
                                            holds_checkout_lock=True,
                                        ):
                                            retries = int(meta.get("_retries", 0)) + 1
                                            if retries <= _MAX_TRANSIENT_RETRIES:
                                                backoff_sec = _retry_backoff_sec(retries)
                                                meta["_retries"] = retries
                                                meta["_next_retry_epoch"] = round(time.time() + backoff_sec, 2)
                                                _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_pending / orig_name, meta)
                                                claimed_json = None
                                                log_event(
                                                    cfg,
                                                    "fleet",
                                                    "submit_infra_requeue",
                                                    touch_hb=False,
                                                    problem=prob,
                                                    retries=retries,
                                                    reason="PREREQ_SYNC_FAILED",
                                                )
                                                print(
                                                    f"[{utc_now_iso()}] [{safe_sub}] REQUEUED {prob} "
                                                    f"(PREREQ_SYNC_FAILED retry {retries}/{_MAX_TRANSIENT_RETRIES}, backoff={backoff_sec:.0f}s)",
                                                    flush=True,
                                                )
                                            else:
                                                meta["_retries"] = retries
                                                meta["_status"] = "quarantine_needs_attention"
                                                meta["_reason"] = "PREREQ_SYNC_FAILED"
                                                meta["_lease_preserved"] = True
                                                meta.pop("_next_retry_epoch", None)
                                                _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_failed / orig_name, meta)
                                                if stage_lean.is_file():
                                                    replace_with_retry(stage_lean, cfg.paths.handoff_failed / stage_lean.name)
                                                atomic_write_text(
                                                    cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log",
                                                    f"PREREQ_SYNC_FAILED: could not sync/index-track prerequisites for {prob} in {sub_oma} after {_MAX_TRANSIENT_RETRIES} retries; lease preserved.\n",
                                                )
                                                _append_result(
                                                    cfg,
                                                    {
                                                        "ts": utc_now_iso(),
                                                        "event": "submit_fail",
                                                        "submitter": safe_sub,
                                                        "problem": prob,
                                                        "worker": worker_tag,
                                                        "rc": 75,
                                                        "status": "quarantine_needs_attention",
                                                        "reason": "PREREQ_SYNC_FAILED",
                                                        "lease_preserved": True,
                                                    },
                                                )
                                                log_event(
                                                    cfg,
                                                    worker_tag,
                                                    "submit_fail",
                                                    touch_hb=False,
                                                    problem=prob,
                                                    rc=75,
                                                    status="quarantine_needs_attention",
                                                    reason="PREREQ_SYNC_FAILED",
                                                    lease_preserved=True,
                                                )
                                                claimed_json = None
                                            continue
                                    _git_bin_up = cfg.tool_bin("git_bin", ("git",)) or "git"
                                    missing_parents, has_up_ref = _find_unmerged_parent_reductions(
                                        sub_oma,
                                        prob,
                                        git_bin=_git_bin_up,
                                        git_env=_github_git_env(cfg),
                                    )
                                    if has_up_ref and missing_parents:
                                        if _parent_reductions_accepted_locally(cfg, missing_parents):
                                            retries = int(meta.get("_retries", 0)) + 1
                                            if retries <= _MAX_TRANSIENT_RETRIES:
                                                backoff_sec = min(600, 180 * retries)
                                                meta["_retries"] = retries
                                                meta["_next_retry_epoch"] = round(time.time() + backoff_sec, 2)
                                                _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_pending / orig_name, meta)
                                                claimed_json = None
                                                log_event(
                                                    cfg,
                                                    "fleet",
                                                    "submit_infra_requeue",
                                                    touch_hb=False,
                                                    problem=prob,
                                                    retries=retries,
                                                    reason="WAIT_PARENT_MERGE",
                                                    missing_parents=missing_parents,
                                                )
                                                print(
                                                    f"[{utc_now_iso()}] [{safe_sub}] DEFERRED {prob} "
                                                    f"(WAIT_PARENT_MERGE {missing_parents}, retry {retries}/{_MAX_TRANSIENT_RETRIES}, backoff={backoff_sec}s)",
                                                    flush=True,
                                                )
                                                continue
                                        reason_txt = f"UNMERGED_PARENT_REDUCTION: {missing_parents}"
                                        print(f"[{utc_now_iso()}] [{safe_sub}] BLOCKED {prob}: {reason_txt}", flush=True)
                                        _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                        replace_with_retry(claimed_json, cfg.paths.handoff_failed / orig_name)
                                        if stage_lean.is_file():
                                            replace_with_retry(stage_lean, cfg.paths.handoff_failed / stage_lean.name)
                                        atomic_write_text(
                                            cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log",
                                            f"{reason_txt}\n",
                                        )
                                        _append_result(
                                            cfg,
                                            {
                                                "ts": utc_now_iso(),
                                                "event": "submit_fail",
                                                "submitter": safe_sub,
                                                "problem": prob,
                                                "worker": worker_tag,
                                                "reason": "UNMERGED_PARENT_REDUCTION",
                                                "missing_parents": missing_parents,
                                            },
                                        )
                                        log_event(
                                            cfg,
                                            worker_tag,
                                            "submit_fail",
                                            touch_hb=False,
                                            problem=prob,
                                            reason="UNMERGED_PARENT_REDUCTION",
                                            missing_parents=missing_parents,
                                        )
                                        claimed_json = None
                                        continue
                                    prev_dst_bytes = dst_proof.read_bytes() if dst_proof.is_file() else None
                                    local_lease_file = sub_oma / ".oma" / "leases" / lease_target_id(prob)
                                    prev_lease_bytes = (
                                        local_lease_file.read_bytes()
                                        if lease_uuid and local_lease_file.is_file()
                                        else None
                                    )
                                    wrote_dst = False
                                    wrote_lease = False
                                    single_committed = False
                                    single_restored = False

                                    def _restore_single_stage() -> None:
                                        nonlocal single_restored
                                        if single_restored:
                                            return
                                        single_restored = True
                                        if wrote_dst:
                                            try:
                                                if prev_dst_bytes is None:
                                                    dst_proof.unlink(missing_ok=True)
                                                else:
                                                    atomic_write_bytes(dst_proof, prev_dst_bytes)
                                            except OSError:
                                                pass
                                        if lease_uuid and wrote_lease:
                                            try:
                                                if prev_lease_bytes is None:
                                                    local_lease_file.unlink(missing_ok=True)
                                                else:
                                                    atomic_write_bytes(local_lease_file, prev_lease_bytes)
                                            except OSError:
                                                pass

                                    try:
                                        stage_bytes = stage_lean.read_bytes()
                                        wrote_dst = True
                                        atomic_write_bytes(dst_proof, stage_bytes)
                                        if lease_uuid:
                                            ldir = sub_oma / ".oma" / "leases"
                                            ldir.mkdir(parents=True, exist_ok=True)
                                            wrote_lease = True
                                            atomic_write_text(local_lease_file, lease_uuid + "\n")

                                        pre_queue_keys = _read_queue_tsv_keys(q_tsv_path)
                                        pre_queue_rels = {k[0] for k in pre_queue_keys}

                                        _be_name_single = str(getattr(backend, "name", "local") or "local")
                                        use_offline_check_only = _backend_offline_check_only_verify(backend)
                                        single_cache_hit_entry: dict[str, Any] | None = None
                                        single_cache_hit_backend = ""
                                        single_prereq_hashes: dict[str, str] = {}
                                        single_scopes = (
                                            _verify_cache_scopes_for_backend(cfg, backend)
                                            if use_offline_check_only
                                            else []
                                        )
                                        single_git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
                                        if use_offline_check_only:
                                            single_prereq_hashes = _collect_item_prereq_hashes(
                                                sub_oma,
                                                prob,
                                                fc_dir=sub_fc,
                                                file_bytes=stage_bytes,
                                                git_bin=single_git_bin,
                                                cfg=cfg,
                                            )
                                            for sc_name, sc_digest in single_scopes:
                                                s_ck = _atomic_item_cache_key(
                                                    prob,
                                                    expected_rel,
                                                    stage_bytes,
                                                    single_prereq_hashes,
                                                    [],
                                                    backend_name=sc_name,
                                                    backend_scope=sc_digest,
                                                )
                                                single_cache_hit_entry = _load_verify_cache_entry(
                                                    cfg, s_ck, expected_bytes=stage_bytes
                                                )
                                                if single_cache_hit_entry is not None:
                                                    single_cache_hit_backend = sc_name
                                                    break
                                        if single_cache_hit_entry is not None:
                                            vres = VerifyResult(
                                                exit_code=0,
                                                elapsed_sec=0.0,
                                                wait_sec=0.0,
                                                output="[cache-hit] verified <8h exact SHA-256",
                                                backend_name=single_cache_hit_backend or _be_name_single,
                                                node_id=str(getattr(backend, "node_id", "local") or "local"),
                                                transfer_batch=None,
                                                via_backend=_be_name_single if _be_name_single == "hybrid" else "",
                                                fallback_from=(
                                                    _be_name_single
                                                    if single_cache_hit_backend == "local"
                                                    and _be_name_single not in ("", "local", "hybrid")
                                                    else ""
                                                ),
                                            )
                                        else:
                                            _track_single_ctx = (
                                                track_remote_compile(
                                                    cfg,
                                                    worker=safe_sub,
                                                    file_path=dst_proof,
                                                    backend_name=_be_name_single,
                                                    priority="verify",
                                                )
                                                if _be_name_single != "local"
                                                else ExitStack()
                                            )
                                            with _track_single_ctx:
                                                vres = _verify_with_inplace_retries(
                                                    backend,
                                                    VerifyRequest(
                                                        submitter_name=safe_sub,
                                                        problem_id=prob,
                                                        proof_path=dst_proof,
                                                        oma_dir=sub_oma,
                                                        fc_dir=sub_fc,
                                                        check_only=use_offline_check_only,
                                                    ),
                                                    batch_dir=batch_dir,
                                                    sub_oma=sub_oma,
                                                    cfg=cfg,
                                                    holds_checkout_lock=True,
                                                    on_retry=_log_single_retry,
                                                )
                                            if (
                                                use_offline_check_only
                                                and vres.exit_code == 0
                                                and not _is_remote_unavailable(vres.exit_code, vres.output)
                                                and not re.search(r"already has it waiting in #\d+", vres.output)
                                            ):
                                                save_scope = _verify_cache_save_scope(cfg, backend, vres)
                                                if save_scope is not None:
                                                    sv_name, sv_digest = save_scope
                                                    sv_sha = _git_blob_sha1(stage_bytes)
                                                    sv_lease = _sanitize_lease_token(lease_uuid) or "none"
                                                    sv_row = (
                                                        f"{int(time.time())}\t{expected_rel}\t{sv_sha}\t"
                                                        f"{lease_target_id(prob)}\t{sv_lease}"
                                                    )
                                                    sv_key = _atomic_item_cache_key(
                                                        prob,
                                                        expected_rel,
                                                        stage_bytes,
                                                        single_prereq_hashes,
                                                        [],
                                                        backend_name=sv_name,
                                                        backend_scope=sv_digest,
                                                    )
                                                    _save_verify_cache_entry(
                                                        cfg,
                                                        sv_key,
                                                        item_id=prob,
                                                        rel_path=expected_rel,
                                                        queue_row=sv_row,
                                                        blob_bytes=stage_bytes,
                                                        blob_sha=sv_sha,
                                                    )
                                        pr_waiting_match = bool(
                                            vres.exit_code == 0
                                            and re.search(r"already has it waiting in #\d+", vres.output)
                                        )
                                        if (
                                            use_offline_check_only
                                            and vres.exit_code == 0
                                            and not pr_waiting_match
                                            and not _is_remote_unavailable(vres.exit_code, vres.output)
                                            and getattr(vres, "transfer_batch", None) is None
                                        ):
                                            if not (sub_oma / ".git").exists():
                                                vres = VerifyResult(
                                                    exit_code=1,
                                                    elapsed_sec=vres.elapsed_sec,
                                                    wait_sec=vres.wait_sec,
                                                    output=(
                                                        f"TRANSFER_BATCH_INJECT_FAILED: sub_oma/.git missing at {sub_oma}; "
                                                        f"cannot materialize local batch row.\n{vres.output}"
                                                    ).strip(),
                                                    backend_name=vres.backend_name,
                                                    node_id=getattr(vres, "node_id", "local"),
                                                    transfer_batch=None,
                                                    via_backend=getattr(vres, "via_backend", ""),
                                                    fallback_from=getattr(vres, "fallback_from", ""),
                                                )
                                            else:
                                                blob_sha = _git_blob_sha1(stage_bytes)
                                                eff_lease = _sanitize_lease_token(lease_uuid) or "none"
                                                q_row = (
                                                    f"{int(time.time())}\t{expected_rel}\t{blob_sha}\t"
                                                    f"{lease_target_id(prob)}\t{eff_lease}"
                                                )
                                                local_tb = {
                                                    "queue_rows": [q_row],
                                                    "blobs": {blob_sha: base64.b64encode(stage_bytes).decode("ascii")},
                                                }
                                                vres = VerifyResult(
                                                    exit_code=vres.exit_code,
                                                    elapsed_sec=vres.elapsed_sec,
                                                    wait_sec=vres.wait_sec,
                                                    output=vres.output,
                                                    backend_name=vres.backend_name,
                                                    node_id=getattr(vres, "node_id", "local"),
                                                    transfer_batch=local_tb,
                                                    via_backend=getattr(vres, "via_backend", ""),
                                                    fallback_from=getattr(vres, "fallback_from", ""),
                                                )
                                        if (
                                            vres.exit_code == 0
                                            and not pr_waiting_match
                                            and not _is_remote_unavailable(vres.exit_code, vres.output)
                                        ):
                                            unexpected_rels: list[str] = []
                                            item_defer_stack.enter_context(_defer_shutdown_signal())
                                            item_committed = True
                                            inj_ok, inj_err = _maybe_inject_transfer_batch(
                                                cfg,
                                                sub_oma,
                                                vres,
                                                expected_problem_id=prob,
                                                allowed_rel_paths={expected_rel},
                                            )
                                            if inj_ok and _is_remote_verify_result(vres):
                                                post_queue_rels = _read_queue_tsv_rels(q_tsv_path)
                                                unexpected_rels = sorted(
                                                    r for r in (post_queue_rels - pre_queue_rels) if r != expected_rel
                                                )
                                                if unexpected_rels:
                                                    inj_ok = False
                                                    inj_err = (
                                                        f"unexpected queue.tsv row(s) {unexpected_rels} "
                                                        f"for single-proof verify of {expected_rel!r}"
                                                    )
                                            if not inj_ok:
                                                drop_keys = _transfer_batch_row_keys(vres) - pre_queue_keys
                                                _rollback_queue_rows(
                                                    batch_dir,
                                                    drop_rels=set(unexpected_rels),
                                                    drop_keys=drop_keys,
                                                )
                                                rem_q_keys = _read_queue_tsv_keys(q_tsv_path)
                                                leftover_keys = rem_q_keys - pre_queue_keys
                                                item_committed = bool(
                                                    (drop_keys & rem_q_keys)
                                                    or any(
                                                        k[0] in (set(unexpected_rels) | {expected_rel})
                                                        for k in leftover_keys
                                                    )
                                                )
                                                if not item_committed:
                                                    item_defer_stack.close()
                                                inject_res = (False, inj_err, unexpected_rels, drop_keys)
                                            else:
                                                if allow_shorter:
                                                    _record_allow_shorter_markers(
                                                        batch_dir,
                                                        [(expected_rel, _git_blob_sha1(stage_bytes))],
                                                    )
                                                inject_res = (True, "", [], set())
                                                single_committed = True
                                        elif pr_waiting_match:
                                            single_committed = True
                                    except BaseException:
                                        if not single_committed and not item_committed:
                                            _restore_single_stage()
                                        raise
                                    if not single_committed and not item_committed:
                                        _restore_single_stage()

                                # Remote outage: local dst_proof/lease already restored under checkout_sync_lock;
                                # apply exponential backoff + retry cap, and flush local queue.tsv!
                                if _is_remote_unavailable(vres.exit_code, vres.output):
                                    remote_retries = int(meta.get("_remote_retries", 0)) + 1
                                    meta["_remote_retries"] = remote_retries
                                    saw_remote_unavailable = True
                                    if remote_retries <= _MAX_REMOTE_UNAVAILABLE_RETRIES:
                                        backoff_sec = _retry_backoff_sec(
                                            remote_retries,
                                            base_sec=_REMOTE_UNAVAILABLE_BASE_BACKOFF_SEC,
                                            cap_sec=_REMOTE_UNAVAILABLE_CAP_BACKOFF_SEC,
                                        )
                                        meta["_next_retry_epoch"] = round(time.time() + backoff_sec, 2)
                                        _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_pending / orig_name, meta)
                                        now_ev_m = time.monotonic()
                                        if (now_ev_m - last_remote_unavail_event_mono) >= _REMOTE_UNAVAILABLE_EVENT_MIN_INTERVAL_SEC:
                                            last_remote_unavail_event_mono = now_ev_m
                                            log_event(
                                                cfg,
                                                "fleet",
                                                "submit_remote_unavailable_requeue",
                                                touch_hb=False,
                                                problem=prob,
                                                rc=vres.exit_code,
                                                retries=remote_retries,
                                                backoff_sec=backoff_sec,
                                            )
                                        print(
                                            f"[{utc_now_iso()}] [{safe_sub}] REMOTE_UNAVAILABLE on {prob} "
                                            f"(rc={vres.exit_code}, retry {remote_retries}/{_MAX_REMOTE_UNAVAILABLE_RETRIES}, backoff={backoff_sec:.0f}s); "
                                            f"requeued to pending/ (continuing local batch flush)",
                                            flush=True,
                                        )
                                    else:
                                        meta["_status"] = "quarantine_needs_attention"
                                        meta["_reason"] = "REMOTE_UNAVAILABLE"
                                        meta["_lease_preserved"] = True
                                        meta.pop("_next_retry_epoch", None)
                                        _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_failed / orig_name, meta)
                                        if stage_lean.is_file():
                                            replace_with_retry(stage_lean, cfg.paths.handoff_failed / stage_lean.name)
                                        atomic_write_text(
                                            cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log",
                                            (
                                                f"QUARANTINE_NEEDS_ATTENTION (REMOTE_UNAVAILABLE): "
                                                f"exhausted {_MAX_REMOTE_UNAVAILABLE_RETRIES} remote outage retries; verified proof and lease preserved.\n"
                                                f"{vres.output}\n"
                                            ),
                                        )
                                        _append_result(
                                            cfg,
                                            {
                                                "ts": utc_now_iso(),
                                                "event": "submit_fail",
                                                "submitter": safe_sub,
                                                "problem": prob,
                                                "worker": worker_tag,
                                                "rc": vres.exit_code,
                                                "status": "quarantine_needs_attention",
                                                "reason": "REMOTE_UNAVAILABLE",
                                                "lease_preserved": True,
                                                "elapsed_s": vres.elapsed_sec,
                                                "tail": vres.output[-600:],
                                            },
                                        )
                                        log_event(
                                            cfg,
                                            worker_tag,
                                            "submit_fail",
                                            touch_hb=False,
                                            problem=prob,
                                            rc=vres.exit_code,
                                            status="quarantine_needs_attention",
                                            reason="REMOTE_UNAVAILABLE",
                                            lease_preserved=True,
                                        )
                                        print(
                                            f"[{utc_now_iso()}] [{safe_sub}] QUARANTINED {prob} "
                                            f"(REMOTE_UNAVAILABLE exhausted {_MAX_REMOTE_UNAVAILABLE_RETRIES} retries; lease preserved)",
                                            flush=True,
                                        )
                                    claimed_json = None
                                # Infrastructure / batch-manifest errors must requeue cleanly, NOT dump valid proofs to failed/!
                                elif vres.exit_code != 0 and _INFRA_REQUEUE_RE.search(vres.output):
                                    remote_unavail_streak = 0
                                    remote_unavail_until_mono = 0.0
                                    retries = int(meta.get("_retries", 0)) + 1
                                    is_inject_err = "TRANSFER_BATCH_INJECT_FAILED" in (vres.output or "")
                                    if retries <= _MAX_TRANSIENT_RETRIES:
                                        backoff_sec = _retry_backoff_sec(retries)
                                        meta["_retries"] = retries
                                        meta["_next_retry_epoch"] = round(time.time() + backoff_sec, 2)
                                        _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_pending / orig_name, meta)
                                        claimed_json = None
                                        log_event(cfg, "fleet", "submit_infra_requeue", touch_hb=False, problem=prob, retries=retries)
                                        print(f"[{utc_now_iso()}] [{safe_sub}] REQUEUED {prob} (infra/lock retry {retries}/{_MAX_TRANSIENT_RETRIES}, backoff={backoff_sec:.0f}s)", flush=True)
                                        if not once:
                                            if _sleep_interruptible(5):
                                                raise _ShutdownSignal("Stop sentinel requested shutdown")
                                            continue
                                    else:
                                        if not is_inject_err:
                                            _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                            replace_with_retry(claimed_json, cfg.paths.handoff_failed / orig_name)
                                            log_body = vres.output
                                            res_entry = {"ts": utc_now_iso(), "event": "submit_fail", "submitter": safe_sub, "problem": prob, "worker": worker_tag, "rc": vres.exit_code, "elapsed_s": vres.elapsed_sec, "tail": vres.output[-600:]}
                                            ev_kwargs = {"touch_hb": False, "problem": prob, "rc": vres.exit_code}
                                        else:
                                            print(f"[{utc_now_iso()}] [{safe_sub}] QUARANTINED {prob} (TRANSFER_BATCH_INJECT_FAILED exhausted {_MAX_TRANSIENT_RETRIES} retries; lease preserved)", flush=True)
                                            meta["_retries"] = retries
                                            meta["_status"] = "quarantine_needs_attention"
                                            meta["_reason"] = "TRANSFER_BATCH_INJECT_FAILED"
                                            meta["_lease_preserved"] = True
                                            meta.pop("_next_retry_epoch", None)
                                            _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_failed / orig_name, meta)
                                            log_body = (
                                                f"QUARANTINE_NEEDS_ATTENTION (TRANSFER_BATCH_INJECT_FAILED): "
                                                f"exhausted {_MAX_TRANSIENT_RETRIES} requeue retries; verified proof and lease preserved.\n"
                                                f"{vres.output}"
                                            ).strip() + "\n"
                                            res_entry = {"ts": utc_now_iso(), "event": "submit_fail", "submitter": safe_sub, "problem": prob, "worker": worker_tag, "rc": vres.exit_code, "status": "quarantine_needs_attention", "reason": "TRANSFER_BATCH_INJECT_FAILED", "lease_preserved": True, "elapsed_s": vres.elapsed_sec, "tail": vres.output[-600:]}
                                            ev_kwargs = {"touch_hb": False, "problem": prob, "rc": vres.exit_code, "status": "quarantine_needs_attention", "reason": "TRANSFER_BATCH_INJECT_FAILED", "lease_preserved": True}
                                        if stage_lean.is_file():
                                            replace_with_retry(stage_lean, cfg.paths.handoff_failed / stage_lean.name)
                                        atomic_write_text(cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log", log_body)
                                        _append_result(cfg, res_entry)
                                        log_event(cfg, worker_tag, "submit_fail", **ev_kwargs)
                                        claimed_json = None
                                else:
                                    remote_unavail_streak = 0
                                    remote_unavail_until_mono = 0.0
                                    inject_requeued = False
                                    inject_left_in_processing = False
                                    if vres.exit_code == 0:
                                        if inject_res is not None:
                                            inj_ok, inj_err, _unexpected_rels, _drop_keys = inject_res
                                        else:
                                            inj_ok, inj_err = True, ""
                                        if not inj_ok:
                                            if item_committed:
                                                claimed_json = None
                                                inject_left_in_processing = True
                                                print(
                                                    f"[{utc_now_iso()}] [{safe_sub}] [warn] ROLLBACK INCOMPLETE for {prob} ({orig_name}): "
                                                    f"queue.tsv still holds committed row(s) after TRANSFER_BATCH_INJECT_FAILED ({inj_err}); "
                                                    f"leaving in processing/ for recovery and preserving staged proof/lease",
                                                    file=sys.stderr,
                                                    flush=True,
                                                )
                                                try:
                                                    log_event(
                                                        cfg,
                                                        "fleet",
                                                        "submit_rollback_incomplete",
                                                        touch_hb=False,
                                                        submitter=safe_sub,
                                                        problem=prob,
                                                        bundle=orig_name,
                                                        reason=inj_err[:200],
                                                    )
                                                except Exception:
                                                    pass
                                            else:
                                                inj_out = f"TRANSFER_BATCH_INJECT_FAILED: {inj_err}\n{vres.output}".strip()
                                                retries = int(meta.get("_retries", 0)) + 1
                                                if retries <= _MAX_TRANSIENT_RETRIES:
                                                    backoff_sec = _retry_backoff_sec(retries)
                                                    meta["_retries"] = retries
                                                    meta["_next_retry_epoch"] = round(time.time() + backoff_sec, 2)
                                                    _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_pending / orig_name, meta)
                                                    claimed_json = None
                                                    log_event(
                                                        cfg,
                                                        "fleet",
                                                        "submit_infra_requeue",
                                                        touch_hb=False,
                                                        problem=prob,
                                                        retries=retries,
                                                        reason="TRANSFER_BATCH_INJECT_FAILED",
                                                    )
                                                    print(
                                                        f"[{utc_now_iso()}] [{safe_sub}] REQUEUED {prob} "
                                                        f"(TRANSFER_BATCH_INJECT_FAILED retry {retries}/{_MAX_TRANSIENT_RETRIES}, backoff={backoff_sec:.0f}s)",
                                                        flush=True,
                                                    )
                                                    inject_requeued = True
                                                else:
                                                    meta["_retries"] = retries
                                                    vres = VerifyResult(
                                                        exit_code=1,
                                                        elapsed_sec=vres.elapsed_sec,
                                                        wait_sec=vres.wait_sec,
                                                        output=inj_out,
                                                        backend_name=vres.backend_name,
                                                        node_id=getattr(vres, "node_id", "local"),
                                                        transfer_batch=getattr(vres, "transfer_batch", None),
                                                        via_backend=getattr(vres, "via_backend", ""),
                                                        fallback_from=getattr(vres, "fallback_from", ""),
                                                    )

                                    if inject_left_in_processing:
                                        pass
                                    elif inject_requeued:
                                        if not once:
                                            if _sleep_interruptible(5):
                                                raise _ShutdownSignal("Stop sentinel requested shutdown")
                                            continue
                                    else:
                                        tail = vres.output[-600:] if len(vres.output) > 600 else vres.output
                                        proof_raced_re = re.compile(
                                            rf"(?:{re.escape(f'proofs/{prob}.lean')} is already on upstream main|"
                                            r"already solved on main|already proved:)",
                                            re.I,
                                        )
                                        if vres.exit_code == 0 and re.search(r"already has it waiting in #\d+", vres.output):
                                            add_raced_cache(cfg, prob, tail[-200:], permanent=False)
                                            _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                            replace_with_retry(claimed_json, cfg.paths.handoff_raced / orig_name)
                                            if stage_lean.is_file():
                                                replace_with_retry(stage_lean, cfg.paths.handoff_raced / stage_lean.name)
                                            _append_result(
                                                cfg,
                                                {"ts": utc_now_iso(), "event": "submit_raced_pr", "submitter": safe_sub, "problem": prob, "elapsed_s": vres.elapsed_sec, "tail": tail},
                                            )
                                            log_event(
                                                cfg,
                                                worker_tag,
                                                "submit_raced",
                                                touch_hb=False,
                                                problem=prob,
                                                phase="verify_pr_waiting",
                                                reason=tail[-200:],
                                            )
                                        elif (
                                            vres.exit_code == 0
                                            and _is_remote_verify_result(vres)
                                            and not _batch_contains_rel_path(sub_oma, f"proofs/{prob}.lean")
                                            and not _NO_TRANSFER_OK_RE.search(vres.output or "")
                                        ):
                                            item_committed = False
                                            item_defer_stack.close()
                                            already_q_msg = bool(re.search(r"already queued", vres.output or "", re.I))
                                            retries = int(meta.get("_retries", 0)) + 1
                                            if already_q_msg and retries <= _MAX_TRANSIENT_RETRIES:
                                                backoff_sec = _retry_backoff_sec(retries)
                                                next_retry_epoch = round(time.time() + backoff_sec, 2)
                                                meta["_retries"] = retries
                                                meta["_next_retry_epoch"] = next_retry_epoch
                                                _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_pending / orig_name, meta)
                                                print(
                                                    f"[{utc_now_iso()}] [{safe_sub}] REQUEUED {prob} "
                                                    f"(remote already queued without local batch row, retry {retries}/{_MAX_TRANSIENT_RETRIES}, backoff={backoff_sec:.0f}s)",
                                                    flush=True,
                                                )
                                                _append_result(
                                                    cfg,
                                                    {"ts": utc_now_iso(), "event": "submit_no_transfer_requeue", "submitter": safe_sub, "problem": prob, "worker": worker_tag, "rc": 0, "retries": retries, "backoff_sec": backoff_sec, "next_retry_epoch": next_retry_epoch, "elapsed_s": vres.elapsed_sec, "tail": tail},
                                                )
                                                log_event(cfg, worker_tag, "submit_no_transfer_requeue", touch_hb=False, problem=prob, rc=0, retries=retries, backoff_sec=backoff_sec, next_retry_epoch=next_retry_epoch)
                                            elif already_q_msg:
                                                print(f"[{utc_now_iso()}] [{safe_sub}] QUARANTINED {prob} (REMOTE_ALREADY_QUEUED_WITHOUT_TRANSFER exhausted {_MAX_TRANSIENT_RETRIES} retries; lease preserved)", flush=True)
                                                meta["_retries"] = retries
                                                meta["_status"] = "quarantine_needs_attention"
                                                meta["_reason"] = "REMOTE_ALREADY_QUEUED_WITHOUT_TRANSFER"
                                                meta["_lease_preserved"] = True
                                                meta.pop("_next_retry_epoch", None)
                                                _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_failed / orig_name, meta)
                                                if stage_lean.is_file():
                                                    replace_with_retry(stage_lean, cfg.paths.handoff_failed / stage_lean.name)
                                                q_note = (
                                                    f"QUARANTINE_NEEDS_ATTENTION (REMOTE_ALREADY_QUEUED_WITHOUT_TRANSFER): "
                                                    f"exhausted {_MAX_TRANSIENT_RETRIES} requeue retries; verified proof and lease preserved.\n"
                                                    f"{vres.output}"
                                                ).strip() + "\n"
                                                atomic_write_text(cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log", q_note)
                                                _append_result(
                                                    cfg,
                                                    {"ts": utc_now_iso(), "event": "submit_fail_no_transfer", "submitter": safe_sub, "problem": prob, "worker": worker_tag, "rc": 0, "status": "quarantine_needs_attention", "reason": "REMOTE_ALREADY_QUEUED_WITHOUT_TRANSFER", "lease_preserved": True, "elapsed_s": vres.elapsed_sec, "tail": tail},
                                                )
                                                log_event(cfg, worker_tag, "submit_fail_no_transfer", touch_hb=False, problem=prob, rc=0, status="quarantine_needs_attention", reason="REMOTE_ALREADY_QUEUED_WITHOUT_TRANSFER", lease_preserved=True)
                                            else:
                                                print(f"[{utc_now_iso()}] [{safe_sub}] FAILED (remote rc=0 without batch transfer!) {prob} ({vres.elapsed_sec:.1f}s)", flush=True)
                                                _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                                replace_with_retry(claimed_json, cfg.paths.handoff_failed / orig_name)
                                                if stage_lean.is_file():
                                                    replace_with_retry(stage_lean, cfg.paths.handoff_failed / stage_lean.name)
                                                atomic_write_text(cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log", vres.output)
                                                _append_result(
                                                    cfg,
                                                    {"ts": utc_now_iso(), "event": "submit_fail_no_transfer", "submitter": safe_sub, "problem": prob, "worker": worker_tag, "rc": 0, "elapsed_s": vres.elapsed_sec, "tail": tail},
                                                )
                                                log_event(cfg, worker_tag, "submit_fail_no_transfer", touch_hb=False, problem=prob, rc=0)
                                        elif vres.exit_code == 0:
                                            print(f"[{utc_now_iso()}] [{safe_sub}] ACCEPTED {prob} in {vres.elapsed_sec:.1f}s [{vres.backend_name}]", flush=True)
                                            # Commit durable done/ JSON BEFORE unlinking staged .lean copy!
                                            replace_with_retry(claimed_json, cfg.paths.handoff_done / orig_name)
                                            claimed_json = None
                                            _unlink_with_retry(stage_lean, fallback_empty=False)
                                            _record_done_index(cfg, prob)
                                            _record_bundle_completed_counter(cfg)
                                            _single_ok_attr = _extract_meta_attr(meta) or _worker_attribution_meta(cfg, solver_w)
                                            _append_result(
                                                cfg,
                                                {"ts": utc_now_iso(), "event": "submit_ok", "submitter": safe_sub, "problem": prob, "worker": worker_tag, "sha256": meta.get("sha256"), "elapsed_s": vres.elapsed_sec, **_single_ok_attr},
                                            )
                                            log_event(cfg, worker_tag, "submit_ok", touch_hb=False, problem=prob, elapsed_sec=vres.elapsed_sec, **_single_ok_attr)
                                            _try_resolve_rescue(cfg, prob, status="solved", worker=solver_w)
                                            last_queue_activity = time.monotonic()
                                            item_defer_stack.close()
                                        elif proof_raced_re.search(vres.output):
                                            add_raced_cache(cfg, prob, tail[-200:], permanent=True)
                                            _try_resolve_rescue(cfg, prob, status="abandoned", worker=solver_w)
                                            _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                            replace_with_retry(claimed_json, cfg.paths.handoff_raced / orig_name)
                                            if stage_lean.is_file():
                                                replace_with_retry(stage_lean, cfg.paths.handoff_raced / stage_lean.name)
                                            _append_result(
                                                cfg,
                                                {"ts": utc_now_iso(), "event": "submit_raced", "submitter": safe_sub, "problem": prob, "elapsed_s": vres.elapsed_sec, "tail": tail},
                                            )
                                            log_event(
                                                cfg,
                                                worker_tag,
                                                "submit_raced",
                                                touch_hb=False,
                                                problem=prob,
                                                phase="verify",
                                                rc=vres.exit_code,
                                                reason=tail[-200:],
                                            )
                                        else:
                                            is_inject_err = "TRANSFER_BATCH_INJECT_FAILED" in (vres.output or "")
                                            if not is_inject_err:
                                                print(f"[{utc_now_iso()}] [{safe_sub}] FAILED {prob} (rc={vres.exit_code}, {vres.elapsed_sec:.1f}s)", flush=True)
                                                _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                                replace_with_retry(claimed_json, cfg.paths.handoff_failed / orig_name)
                                                log_body = vres.output
                                                res_entry = {"ts": utc_now_iso(), "event": "submit_fail", "submitter": safe_sub, "problem": prob, "worker": worker_tag, "rc": vres.exit_code, "elapsed_s": vres.elapsed_sec, "tail": tail}
                                                ev_kwargs = {"touch_hb": False, "problem": prob, "rc": vres.exit_code}
                                            else:
                                                print(f"[{utc_now_iso()}] [{safe_sub}] QUARANTINED {prob} (TRANSFER_BATCH_INJECT_FAILED exhausted {_MAX_TRANSIENT_RETRIES} retries; lease preserved)", flush=True)
                                                meta["_status"] = "quarantine_needs_attention"
                                                meta["_reason"] = "TRANSFER_BATCH_INJECT_FAILED"
                                                meta["_lease_preserved"] = True
                                                meta.pop("_next_retry_epoch", None)
                                                _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_failed / orig_name, meta)
                                                log_body = (
                                                    f"QUARANTINE_NEEDS_ATTENTION (TRANSFER_BATCH_INJECT_FAILED): "
                                                    f"exhausted {_MAX_TRANSIENT_RETRIES} requeue retries; verified proof and lease preserved.\n"
                                                    f"{vres.output}"
                                                ).strip() + "\n"
                                                res_entry = {"ts": utc_now_iso(), "event": "submit_fail", "submitter": safe_sub, "problem": prob, "worker": worker_tag, "rc": vres.exit_code, "status": "quarantine_needs_attention", "reason": "TRANSFER_BATCH_INJECT_FAILED", "lease_preserved": True, "elapsed_s": vres.elapsed_sec, "tail": tail}
                                                ev_kwargs = {"touch_hb": False, "problem": prob, "rc": vres.exit_code, "status": "quarantine_needs_attention", "reason": "TRANSFER_BATCH_INJECT_FAILED", "lease_preserved": True}
                                            if stage_lean.is_file():
                                                replace_with_retry(stage_lean, cfg.paths.handoff_failed / stage_lean.name)
                                            atomic_write_text(cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log", log_body)
                                            _append_result(cfg, res_entry)
                                            log_event(cfg, worker_tag, "submit_fail", **ev_kwargs)
                                    claimed_json = None
                    except (TimeoutError, OSError) as exc:
                        # If the item was already committed to queue.tsv (or an atomic journal remains on disk),
                        # leave it in processing/ so startup/periodic recovery promotes or reconciles it cleanly.
                        if _current_item_committed():
                            print(
                                f"[{utc_now_iso()}] [{safe_sub}] [warn] Deferring post-commit cleanup for {orig_name} "
                                f"(leaving in processing/ for recovery): {exc}",
                                file=sys.stderr,
                                flush=True,
                            )
                            claimed_json = None
                        # Bounded backoff requeue (separate caps for lock timeouts vs persistent OSError);
                        # quarantine with _lease_preserved=True once exhausted so poison pills never spin forever.
                        elif claimed_json is not None and claimed_json.is_file():
                            err_meta = dict(meta) if isinstance(meta, dict) else {}
                            if not err_meta and not is_link_or_junction(claimed_json):
                                try:
                                    parsed_err = json.loads(claimed_json.read_text(encoding="utf-8", errors="replace"))
                                    if isinstance(parsed_err, dict):
                                        err_meta = parsed_err
                                except (OSError, ValueError, TypeError):
                                    err_meta = {}
                            is_timeout = isinstance(exc, TimeoutError)
                            cap = _MAX_LOCK_TIMEOUT_RETRIES if is_timeout else _MAX_PERSISTENT_OSERROR_RETRIES
                            retries = int(err_meta.get("_retries", 0)) + 1
                            err_meta["_retries"] = retries
                            reason_tag = "LOCK_TIMEOUT" if is_timeout else f"PERSISTENT_{type(exc).__name__.upper()}"
                            if retries <= cap:
                                backoff_sec = (
                                    min(120.0, 15.0 * retries)
                                    if is_timeout
                                    else _retry_backoff_sec(retries, base_sec=15.0, cap_sec=300.0)
                                )
                                err_meta["_next_retry_epoch"] = round(time.time() + backoff_sec, 2)
                                try:
                                    _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_pending / orig_name, err_meta)
                                except OSError:
                                    try:
                                        replace_with_retry(claimed_json, cfg.paths.handoff_pending / orig_name)
                                    except OSError:
                                        pass
                                print(
                                    f"[{utc_now_iso()}] [{safe_sub}] REQUEUED {orig_name} after {reason_tag} "
                                    f"(retry {retries}/{cap}, backoff={backoff_sec:.0f}s): {exc}",
                                    file=sys.stderr,
                                    flush=True,
                                )
                            else:
                                err_meta["_status"] = "quarantine_needs_attention"
                                err_meta["_reason"] = reason_tag
                                err_meta["_lease_preserved"] = True
                                err_meta.pop("_next_retry_epoch", None)
                                try:
                                    _commit_requeue_or_quarantine(claimed_json, cfg.paths.handoff_failed / orig_name, err_meta)
                                    all_st, _lt = _collect_meta_stages_and_leases(cfg, err_meta)
                                    for sp in all_st:
                                        if not is_link_or_junction(sp) and sp.is_file():
                                            try:
                                                replace_with_retry(sp, cfg.paths.handoff_failed / sp.name)
                                            except OSError:
                                                pass
                                    atomic_write_text(
                                        cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log",
                                        f"QUARANTINE_NEEDS_ATTENTION ({reason_tag}): exhausted {cap} retries; lease preserved.\n{exc}\n",
                                    )
                                except OSError:
                                    pass
                                _append_result(
                                    cfg,
                                    {
                                        "ts": utc_now_iso(),
                                        "event": "submit_fail",
                                        "submitter": safe_sub,
                                        "bundle": orig_name,
                                        "status": "quarantine_needs_attention",
                                        "reason": reason_tag,
                                        "lease_preserved": True,
                                        "error": str(exc)[:200],
                                    },
                                )
                                log_event(
                                    cfg,
                                    "fleet",
                                    "submit_fail",
                                    touch_hb=False,
                                    bundle=orig_name,
                                    status="quarantine_needs_attention",
                                    reason=reason_tag,
                                    lease_preserved=True,
                                    error=str(exc)[:200],
                                )
                                print(
                                    f"[{utc_now_iso()}] [{safe_sub}] QUARANTINED {orig_name} "
                                    f"({reason_tag} exhausted {cap} retries; lease preserved): {exc}",
                                    file=sys.stderr,
                                    flush=True,
                                )
                            claimed_json = None
                    except Exception as exc:
                        if _current_item_committed():
                            print(
                                f"[{utc_now_iso()}] [{safe_sub}] [warn] Unexpected post-commit error for {orig_name} "
                                f"(leaving in processing/ for recovery): {exc}",
                                file=sys.stderr,
                                flush=True,
                            )
                            claimed_json = None
                        else:
                            # Quarantine unexpected poison-pill bundle (including staged files & desk leases) to failed/
                            if claimed_json is not None and claimed_json.is_file():
                                _quarantine_bundle_on_error(
                                    cfg,
                                    sub_oma,
                                    sub_name=safe_sub,
                                    claimed_json=claimed_json,
                                    orig_name=orig_name,
                                    exc=exc,
                                    meta=meta,
                                )
                                claimed_json = None
                            print(f"[{utc_now_iso()}] [{safe_sub}] QUARANTINED {orig_name}: {exc}", file=sys.stderr, flush=True)
                    finally:
                        item_defer_stack.close()
                    _raise_if_pending_shutdown()

                if saw_remote_unavailable:
                    remote_unavail_streak += 1
                    remote_sleep_sec = _retry_backoff_sec(
                        remote_unavail_streak,
                        base_sec=_REMOTE_UNAVAILABLE_BASE_BACKOFF_SEC,
                        cap_sec=_REMOTE_UNAVAILABLE_CAP_BACKOFF_SEC,
                    )
                    remote_unavail_until_mono = time.monotonic() + remote_sleep_sec

                # 3. Batch flush decision (with site.later/held stagnation backoff & jittered failure backoff)
                if _stop_requested():
                    raise _ShutdownSignal("Stop sentinel requested shutdown")
                f_min, f_idle, watchdog_sec = _reload_submit_cfg()
                q_cnt = _count_tsv_rows(batch_dir / "queue.tsv")
                s_cnt = _count_tsv_rows(batch_dir / "sending.tsv")
                unsent = q_cnt + s_cnt
                now_ep_cnt = time.time()
                pending_cnt = 0
                for cand_p in cfg.paths.handoff_pending.glob("*.json"):
                    if is_link_or_junction(cand_p):
                        continue
                    try:
                        cm = json.loads(cand_p.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(cm, dict):
                            nr = float(cm.get("_next_retry_epoch") or 0.0)
                            if math.isfinite(nr) and nr > now_ep_cnt:
                                continue
                    except FileNotFoundError:
                        continue
                    except (OSError, ValueError, TypeError):
                        pass
                    pending_cnt += 1
                now_m = time.monotonic()
                cur_digest = _batch_state_digest(batch_dir) if unsent > 0 else ""
                _sync_flush_state(unsent, cur_digest)

                should_flush = unsent >= 1 and (
                    once
                    or force_flush_next
                    or (
                        (now_m - last_send_attempt) >= send_cooldown
                        and (
                            s_cnt >= 1
                            or unsent >= f_min
                            or draining_excess
                            or (saw_remote_unavailable and unsent >= 1)
                            or (pending_cnt == 0 and (now_m - last_queue_activity) >= f_idle)
                            or (pending_cnt > 0 and (now_m - last_queue_activity) >= max(f_idle * 2, 180))
                        )
                    )
                )
                flush_blocked_by_lock = False
                if should_flush:
                    _did_flush, flush_blocked_by_lock, send_failed = _try_flush_batch(
                        q_cnt, s_cnt, unsent, wait_lock_sec=0.0
                    )
                    had_send_failure = had_send_failure or send_failed

                if draining_excess:
                    rem_unsent = _count_tsv_rows(batch_dir / "queue.tsv") + _count_tsv_rows(batch_dir / "sending.tsv")
                    has_own_proc = False
                    proc_d = cfg.paths.handoff_processing
                    if proc_d.is_dir() and not is_link_or_junction(proc_d):
                        try:
                            has_own_proc = any(
                                not is_link_or_junction(pf)
                                for pf in proc_d.glob(f"{safe_sub}__*.json")
                            )
                        except OSError:
                            has_own_proc = True
                    if rem_unsent == 0 and not has_own_proc:
                        print(
                            f"[{utc_now_iso()}] Submitter '{safe_sub}' drained after scale-down; exiting cleanly.",
                            flush=True,
                        )
                        rec_p = cfg.paths.daemons_dir / f"{safe_sub}.json"
                        if (
                            rec_p.is_file()
                            and not is_link_or_junction(cfg.paths.daemons_dir)
                            and not is_link_or_junction(rec_p)
                        ):
                            try:
                                rmeta = json.loads(rec_p.read_text(encoding="utf-8", errors="replace"))
                                if isinstance(rmeta, dict) and rmeta.get("pid") == my_pid:
                                    rec_p.unlink(missing_ok=True)
                            except Exception:
                                pass
                        return 0
                    if rem_unsent > 0:
                        hb_state["state"] = "draining"
                        _write_hb()

                if once:
                    return 1 if had_send_failure else 0
                if saw_remote_unavailable:
                    rem_backoff = max(float(poll_sec), remote_unavail_until_mono - time.monotonic())
                    if flush_blocked_by_lock and unsent >= 1:
                        rem_backoff = min(rem_backoff, max(float(poll_sec), 5.0))
                    if _sleep_interruptible(rem_backoff):
                        raise _ShutdownSignal("Stop sentinel requested shutdown")
                elif claimed_json is None:
                    if _sleep_interruptible(poll_sec):
                        raise _ShutdownSignal("Stop sentinel requested shutdown")
            except (KeyboardInterrupt, _ShutdownSignal):
                if claimed_json is not None and claimed_json.is_file() and not _current_item_committed():
                    try:
                        replace_with_retry(claimed_json, cfg.paths.handoff_pending / orig_name)
                        claimed_json = None
                    except OSError:
                        pass
                raise
            except Exception as exc:
                if claimed_json is not None and claimed_json.is_file() and not _current_item_committed():
                    try:
                        replace_with_retry(claimed_json, cfg.paths.handoff_pending / orig_name)
                    except OSError:
                        pass
                print(f"[{utc_now_iso()}] [{safe_sub}] LOOP ERROR (recovering): {exc}", file=sys.stderr, flush=True)
                _raise_if_pending_shutdown()
                if once:
                    return 1
                if _sleep_interruptible(5):
                    raise _ShutdownSignal("Stop sentinel requested shutdown")
    except (KeyboardInterrupt, _ShutdownSignal):
        print(f"\n[{utc_now_iso()}] Submitter '{safe_sub}' stopped cleanly.", flush=True)
        return 0
    finally:
        hb_stop.set()
        global _PENDING_SHUTDOWN_SIGNAL
        with _DEFER_SHUTDOWN_LOCK:
            if _DEFER_SHUTDOWN_DEPTH == 0:
                _PENDING_SHUTDOWN_SIGNAL = None
        release_reapable_lock(
            daemon_lock_path,
            expected_token=daemon_token,
            owner_pid=os.getpid(),
        )
        if installed_sigterm and hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (OSError, ValueError):
                pass


run_submitter_loop = run_submitter_daemon


def _mask_lean_string_literals(text: str) -> str:
    """Replace contents of Lean double-quoted string literals with spaces (preserving newlines)."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                nxt = text[i + 1]
                out.append("  " if nxt != "\n" else " \n")
                i += 2
                continue
            if ch == '"':
                in_str = False
                out.append('"')
            elif ch == "\n":
                out.append("\n")
            else:
                out.append(" ")
        else:
            if ch == '"':
                in_str = True
            out.append(ch)
        i += 1
    return "".join(out)


_DECLARED_REDUCTION_HYP_RE = re.compile(
    r"(?m)^[ \t]*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable|local|scoped)\s+)*"
    r"(?:def|abbrev)\s+(H[1-9]\d*)(?![A-Za-z0-9_'])"
)
_HYP_DECL_BOUNDARY_RE = re.compile(
    r"(?m)^[ \t]*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable|local|scoped)\s+)*"
    r"(?:def|abbrev|theorem|lemma|structure|class|inductive|instance|axiom|example|end|namespace|section)\b"
)
_PREFIX_VAR_BOUND_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(≤|<=|<)\s*(\d+)\b|"
    r"\b(\d+)\s*(≥|>=|>)\s*([A-Za-z_]\w*)\b"
)
_FINSET_PREFIX_RE = re.compile(
    r"\bFinset\.(?:range\s+(\d+)|(?:Icc|Ico)\s+\d+\s+(\d+))\b"
)
_TAIL_VAR_BOUND_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(>|≥|>=)\s*(\d+)\b|"
    r"\b(\d+)\s*(<|≤|<=)\s*([A-Za-z_]\w*)\b"
)
_TRIVIAL_PROP_ATOM = r"(?:True|(?:\d+)\s*=\s*(?:\d+)|([A-Za-z_]\w*)\s*=\s*\1)"
_TRIVIAL_PROP_RE = re.compile(
    r"^\s*(?:forall\b[^,]*,|(?:∀)[^,]*,)?\s*"
    r"(?:\(\s*)?(?:True|(\d+)\s*=\s*\1|([A-Za-z_]\w*)\s*=\s*\2)"
    r"(?:\s*(?:∧|/\\)\s*(?:True|(\d+)\s*=\s*\3|([A-Za-z_]\w*)\s*=\s*\4))*"
    r"(?:\s*\))?\s*$"
)
_TRIVIAL_PROOF_BODY_RE = re.compile(
    r":=\s*(?:by\s+)?(?:trivial|rfl|by\s+trivial|by\s+rfl)\s*$",
    re.S,
)


def _extract_prefix_bounds(text: str) -> list[tuple[str, int]]:
    """Return `[(var_name, inclusive_upper_bound)]` for small/large prefix constraints."""
    bounds: list[tuple[str, int]] = []
    for m in _PREFIX_VAR_BOUND_RE.finditer(text):
        if m.group(1) is not None:
            var, op, num = m.group(1), m.group(2), int(m.group(3))
            bounds.append((var, num - 1 if op == "<" else num))
        else:
            num, op, var = int(m.group(4)), m.group(5), m.group(6)
            bounds.append((var, num - 1 if op == ">" else num))
    return bounds


def _extract_tail_bounds(text: str) -> list[tuple[str, int]]:
    """Return `[(var_name, inclusive_lower_bound)]` for complementary tail constraints."""
    bounds: list[tuple[str, int]] = []
    for m in _TAIL_VAR_BOUND_RE.finditer(text):
        if m.group(1) is not None:
            var, op, num = m.group(1), m.group(2), int(m.group(3))
            bounds.append((var, num + 1 if op == ">" else num))
        else:
            num, op, var = int(m.group(4)), m.group(5), m.group(6)
            bounds.append((var, num + 1 if op == "<" else num))
    return bounds


def _has_complementary_prefix_tail(prefix_text: str, tail_text: str) -> bool:
    """Return True iff `prefix_text` and `tail_text` partition the SAME variable at complementary bounds."""
    p_bounds = _extract_prefix_bounds(prefix_text)
    t_bounds = _extract_tail_bounds(tail_text)
    if p_bounds and t_bounds:
        for p_var, p_hi in p_bounds:
            for t_var, t_lo in t_bounds:
                if p_var == t_var and (p_hi + 1 == t_lo or p_hi == t_lo):
                    return True
    # Also catch `Finset.range K` / `Finset.Icc a K` when paired with matching complementary lower bound on a tail
    if _FINSET_PREFIX_RE.search(prefix_text) and t_bounds:
        for m in _FINSET_PREFIX_RE.finditer(prefix_text):
            k_val = int(m.group(1) or m.group(2))
            for _t_var, t_lo in t_bounds:
                if k_val in (t_lo, t_lo + 1, t_lo - 1):
                    # Require the Finset call to mention the same variable name near the bound
                    ctx_start = max(0, m.start() - 40)
                    ctx_end = min(len(prefix_text), m.end() + 40)
                    if re.search(rf"\b{re.escape(_t_var)}\b", prefix_text[ctx_start:ctx_end]):
                        return True
    return False


def _extract_reduction_hyp_chunks(cleaned_text: str) -> dict[str, tuple[str, str]]:
    """Extract `{H_k: (full_decl_including_binders, body_after_assign)}` for `def|abbrev Hk`."""
    chunks: dict[str, tuple[str, str]] = {}
    matches = list(_DECLARED_REDUCTION_HYP_RE.finditer(cleaned_text))
    boundaries = [m.start() for m in _HYP_DECL_BOUNDARY_RE.finditer(cleaned_text)]
    for m in matches:
        h = m.group(1)
        start = m.end()
        end = len(cleaned_text)
        for b in boundaries:
            if b > m.start():
                end = b
                break
        full_chunk = " ".join(cleaned_text[start:end].split())
        body_chunk = " ".join(full_chunk.split(":=", 1)[1].split()) if ":=" in full_chunk else full_chunk
        chunks[h] = (full_chunk, body_chunk)
    return chunks


def _extract_reduction_hyp_bodies(cleaned_text: str) -> dict[str, str]:
    """Extract `{H_k: body}` for top-level `def|abbrev Hk` declarations in comment-stripped Lean text."""
    return {h: body for h, (_full, body) in _extract_reduction_hyp_chunks(cleaned_text).items()}


def _find_degenerate_partial_reductions(
    items_with_text: list[tuple[str, str, str]],
) -> list[tuple[str, str]]:
    """Return `[(rid, reason)]` for partial reductions that are objectively degenerate.

    Fully closed reductions (all `H1..Hk` proved or recursively reduced in the bundle) are always allowed.
    Genuine structural partial reductions (`>= 2` non-trivial hypotheses, no trivial/prefix-peel leaf)
    are allowed so complex problems can be decomposed incrementally.
    """
    proof_ids = {pid for pid, kind, _ in items_with_text if kind == "proof"}
    reduction_ids = {pid for pid, kind, _ in items_with_text if kind == "reduction"}
    degenerate: list[tuple[str, str]] = []
    for pid, kind, raw_text in items_with_text:
        if kind != "reduction":
            continue
        cleaned = _mask_lean_string_literals(strip_lean_comments(raw_text or ""))
        declared = sorted(
            set(_DECLARED_REDUCTION_HYP_RE.findall(cleaned)),
            key=lambda h: int(h[1:]),
        )
        if not declared:
            continue
        missing: list[str] = []
        for h in declared:
            leaf_id = f"{pid}.{h}"
            if leaf_id in proof_ids:
                continue
            child_pat = re.compile(rf"^{re.escape(leaf_id)}\.R\d+$")
            if any(child_pat.match(crid) for crid in reduction_ids):
                continue
            missing.append(h)
        if not missing:
            continue
        if len(declared) < 2:
            degenerate.append((pid, "single-hypothesis wrapper (must decompose into >= 2 genuine sub-problems)"))
            continue

        chunks = _extract_reduction_hyp_chunks(cleaned)

        def _strip_outer_parens(s: str) -> str:
            cur = s.strip()
            while cur.startswith("(") and cur.endswith(")"):
                depth = 0
                ok = True
                for idx, ch in enumerate(cur):
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0 and idx < len(cur) - 1:
                            ok = False
                            break
                if ok and depth == 0:
                    cur = cur[1:-1].strip()
                else:
                    break
            return cur

        def _is_trivial_body(body: str) -> bool:
            norm = _strip_outer_parens(body)
            if _TRIVIAL_PROP_RE.match(norm):
                return True
            if re.match(r"^(?:∀|forall)\b[^,]*,\s*(.+)$", norm):
                inner = _strip_outer_parens(re.sub(r"^(?:∀|forall)\b[^,]*,\s*", "", norm, count=1))
                if _TRIVIAL_PROP_RE.match(inner):
                    return True
            return False

        # Flag trivial/tautological declared hypotheses even when `proved_here` is empty!
        taut_hyps = [h for h in declared if _is_trivial_body(chunks.get(h, ("", ""))[1])]
        if taut_hyps:
            degenerate.append(
                (
                    pid,
                    f"tautological reduction hypothesis [{', '.join(taut_hyps)}] "
                    f"(must decompose into genuine mathematical sub-lemmas; missing [{', '.join(missing)}])",
                )
            )
            continue

        proved_here = [h for h in declared if f"{pid}.{h}" in proof_ids]
        if proved_here:
            missing_texts = [chunks.get(m, ("", ""))[0] for m in missing]
            degen_proved = [
                h
                for h in proved_here
                if any(
                    _has_complementary_prefix_tail(chunks.get(h, ("", ""))[0], mt)
                    for mt in missing_texts
                )
            ]
            if degen_proved:
                degenerate.append(
                    (
                        pid,
                        f"degenerate prefix-peel/tautology split (proved [{', '.join(degen_proved)}] "
                        f"without genuine structural decomposition; missing [{', '.join(missing)}])",
                    )
                )
    return degenerate


_MAX_UNCLOSED_REDUCTION_DEPTH = 0


def _extract_reduction_declared_hyps(raw_text: str) -> list[str]:
    """Extract sorted declared hypothesis names (`H1`, `H2`, ...) from Lean reduction text."""
    cleaned = strip_lean_comments(raw_text or "")
    return sorted(
        set(_DECLARED_REDUCTION_HYP_RE.findall(cleaned)),
        key=lambda h: int(h[1:]),
    )


def _find_unclosed_reduction_hyps(
    items_with_text: list[tuple[str, str, str]],
) -> list[tuple[str, list[str]]]:
    """Return [(rid, missing_hyps)] for any reduction in the bundle leaving declared H1..Hk unclosed."""
    proof_ids = {pid for pid, kind, _ in items_with_text if kind == "proof"}
    reduction_ids = {pid for pid, kind, _ in items_with_text if kind == "reduction"}
    unclosed: list[tuple[str, list[str]]] = []
    for pid, kind, raw_text in items_with_text:
        if kind != "reduction":
            continue
        declared = _extract_reduction_declared_hyps(raw_text)
        if not declared:
            continue
        missing: list[str] = []
        for h in declared:
            leaf_id = f"{pid}.{h}"
            if leaf_id in proof_ids:
                continue
            child_pat = re.compile(rf"^{re.escape(leaf_id)}\.R\d+$")
            if any(child_pat.match(crid) for crid in reduction_ids):
                continue
            missing.append(h)
        if missing:
            unclosed.append((pid, missing))
    return unclosed


def _find_deep_unclosed_reductions(
    items_with_text: list[tuple[str, str, str]],
    *,
    max_unclosed_depth: int = _MAX_UNCLOSED_REDUCTION_DEPTH,
) -> list[tuple[str, list[str]]]:
    """Return `[(rid, missing_hyps)]` for unclosed reductions deeper than `max_unclosed_depth`."""
    unclosed = _find_unclosed_reduction_hyps(items_with_text)
    return [(rid, missing) for rid, missing in unclosed if reduction_depth(rid) > max_unclosed_depth]


def run_atomic_submit(
    cfg: FleetConfig,
    worker: str,
    items: list[str],
    *,
    verify_only: bool = False,
) -> int:
    """Verify (`--verify-only`, pure `oma.sh check`) or queue an atomic multi-file bundle to the submitter daemon.

    Behavior:
      - Enforces the foreign-claim guard (exit 3) and pre-verify upstream-conflict guard (exit 4).
      - `--verify-only` runs side-effect-free `oma.sh check` under the FIFO ticket queue with the shared
        8-hour exact-SHA256 verification cache (`claims/verify_cache/`, never mutating `queue.tsv`).
      - Live mode stages an atomic multi-file bundle into `handoff/pending/` so solvers stay non-blocking
        while the background submitter verifies with the 8h cache, auto-heartbeats locks, and enforces
        both pre-verify and pre-send upstream-conflict guards.
    """
    cfg.paths.ensure_runtime_dirs()
    w = normalize_worker_id(worker, allow_empty=False)
    w_dir = worker_dir_name(w)
    surface_unread_notices(cfg, w)
    w_oma = cfg.paths.worker_oma(w)
    w_fc = cfg.paths.worker_fc(w)

    # Reject empty bundles upfront before checking claims or filesystem paths
    if not items:
        print("ERROR: atomic-submit requires at least one item.", file=sys.stderr)
        return 2

    # Validate every problem_id strictly before checking claims or filesystem paths
    validated_raw_items = [validate_problem_id(raw) for raw in items]

    # 0. Foreign-Claim Guard: abort cleanly (exit 3) if ANY target item or its ancestor is locked by another worker
    foreign = _find_foreign_claim_conflicts(cfg, w, validated_raw_items)
    if foreign:
        details = "; ".join(f"{it_id} (lock on {anc} held by worker '{owner}')" for it_id, anc, owner in foreign)
        print(f"FOREIGN_CLAIM_ABORT: refusing atomic-submit for worker '{w}' — {details}.", file=sys.stderr)
        return 3

    # 1. Resolve files, enforce symlink & max_proof_bytes guards, and run 0.3s lint.py on every item
    resolved: list[tuple[str, str, Path]] = []
    lint_base_cached: str | None = None
    for pid in validated_raw_items:
        p_red = w_oma / "reductions" / f"{pid}.lean"
        p_proof = w_oma / "proofs" / f"{pid}.lean"
        p_stmt = w_oma / "statements" / f"{pid}.lean"
        if p_red.is_file() or is_link_or_junction(p_red):
            kind, fpath = "reduction", p_red
        elif p_proof.is_file() or is_link_or_junction(p_proof):
            kind, fpath = "proof", p_proof
        elif p_stmt.is_file() or is_link_or_junction(p_stmt):
            kind, fpath = "statement", p_stmt
        else:
            print(f"ERROR: Item not found in reductions/, proofs/, or statements/: {pid}", file=sys.stderr)
            return 2
        if is_link_or_junction(fpath):
            print(f"ERROR: symlink/junction refused for item file: {fpath}", file=sys.stderr)
            return 2
        ok_sz, sz_msg = check_max_proof_bytes(cfg, w_oma, fpath)
        if not ok_sz:
            print(f"ERROR: {fpath.name}: {sz_msg}", file=sys.stderr)
            return 2
        if lint_base_cached is None:
            lint_base_cached = _resolve_lint_base(cfg, w_oma)
        lrc, lout = _call_run_upstream_lint(cfg, w_oma, fpath, lint_base=lint_base_cached)
        if lrc != 0:
            print(f"LINT FAILED on {fpath.name}:\n{lout}", file=sys.stderr)
            return lrc
        resolved.append((pid, kind, fpath))

    item_ids = [pid for pid, _, _ in resolved]
    if not verify_only:
        for pid, kind, _fpath in resolved:
            if kind == "statement":
                continue
            sib_hit = find_sibling_batch_hit(cfg, pid, active_only=True, exact_or_proof_only=True)
            if sib_hit:
                print(f"ATOMIC_HANDOFF_REFUSED: {pid} is ALREADY in {sib_hit}.", file=sys.stderr)
                return 3
    items_with_text = [(pid, kind, fpath.read_text(encoding="utf-8", errors="replace")) for pid, kind, fpath in resolved]
    degen_reds = _find_degenerate_partial_reductions(items_with_text)
    if degen_reds:
        detail = "; ".join(f"{rid}: {why}" for rid, why in degen_reds)
        print(
            f"DEGENERATE_REDUCTION_REFUSED: {detail}. Incremental reductions must decompose into "
            ">= 2 genuine simpler mathematical sub-lemmas (not 1-hyp re-wraps, tautologies, or small prefix peel-offs).",
            file=sys.stderr,
        )
        return 2
    deep_unclosed = _find_deep_unclosed_reductions(items_with_text)
    if deep_unclosed:
        detail = "; ".join(
            f"{rid} (depth {reduction_depth(rid)}) leaves [{', '.join(missing)}] unclosed"
            for rid, missing in deep_unclosed
        )
        print(
            f"UNCLOSED_REDUCTION_REFUSED: {detail}. Every reduction submitted to LeftToSolve "
            "must close all declared H1..Hk (or inline into proofs/<root>.lean). "
            "Checkpoint unfinished verified helpers locally with '--rescue' instead.",
            file=sys.stderr,
        )
        return 2
    has_reds_meta = any(kind == "reduction" for _, kind, _ in items_with_text)
    declared_by_rid = {
        pid: hyps
        for pid, kind, txt in items_with_text
        if kind == "reduction" and (hyps := _extract_reduction_declared_hyps(txt))
    }
    unclosed_reds = _find_unclosed_reduction_hyps(items_with_text) if has_reds_meta else []
    _heartbeat_atomic_batch_locks(cfg, w, item_ids)

    # 2. Pre-verify upstream-conflict guard (fetch upstream on --verify-only git checkouts to stay accurate)
    conflict_paths = _atomic_conflict_rel_paths([(pid, kind) for pid, kind, _ in resolved])
    do_fetch = bool(verify_only and (w_oma / ".git").exists())
    conflicts = _check_upstream_conflicts(cfg, w_oma, conflict_paths, fetch=do_fetch)
    if conflicts:
        detail = f"UPSTREAM_CONFLICT_ABORT (pre-verify): already merged on upstream/main: {', '.join(conflicts)}"
        print(detail, file=sys.stderr)
        for cp in conflicts:
            c_stem = Path(cp).stem
            if c_stem:
                add_raced_cache(cfg, c_stem, detail, permanent=True)
                _try_resolve_rescue(cfg, c_stem, status="abandoned", worker=w)
        return 4

    # 2b. Auto-ensure top-level reduction parent claim locks so in-flight atomic verification is visible to siblings
    ok_pl, auto_created_parents, pl_err = _ensure_atomic_parent_locks(cfg, w, item_ids)
    if not ok_pl:
        print(pl_err, file=sys.stderr)
        return 3

    # 3. If `--verify-only`, run check_only=True in a self-contained submitter checkout (preserves OMA_SANDBOX parity)
    if verify_only:
        ticket_path: Path | None = None
        checkout_stack = ExitStack()
        pre_worktree_bytes: dict[Path, bytes | None] = {}
        try:
            backend = load_backend(cfg)
            _vo_be_name = str(getattr(backend, "name", "local") or "local").strip().lower()
            has_local_verify = _backend_has_local_verify_capability(backend)
            sub_candidates: list[tuple[str, Path, Path]] = [
                (sname, cfg.paths.submitter_oma(sname), cfg.paths.submitter_fc(sname))
                for sname in cfg.submitter_names
                if cfg.paths.submitter_oma(sname).is_dir()
                and cfg.paths.submitter_fc(sname).is_dir()
                and not is_link_or_junction(cfg.paths.submitter_oma(sname))
                and not is_link_or_junction(cfg.paths.submitter_fc(sname))
            ]
            # Pure remote backends (no local verify node or fallback_local) run directly in the worker
            # checkout without consuming a submitter checkout lock or local FIFO slot.
            use_worker_checkout = bool((not has_local_verify) and w_oma.is_dir() and w_fc.is_dir())
            if not use_worker_checkout and not sub_candidates:
                print(
                    "ERROR: No provisioned submitter checkout found for --verify-only. Run `lts-fleet init` first.",
                    file=sys.stderr,
                )
                return 2

            if has_local_verify:
                _vo_slots = (
                    max(1, min(len(cfg.submitter_names), MAX_SUBMITTERS)) if _vo_be_name != "local" else 1
                )
                ticket_path = _acquire_atomic_fifo_ticket(
                    cfg,
                    f"verify-only:{w}",
                    heartbeat_fn=lambda: _heartbeat_atomic_batch_locks(cfg, w, item_ids),
                    max_concurrency=_vo_slots,
                    conflict_key=_bundle_conflict_key(cfg, item_ids),
                )
            if use_worker_checkout:
                if not checkout_stack.enter_context(file_lock(checkout_sync_lock_path(cfg, w_oma), timeout_sec=30.0)):
                    print(
                        f"ERROR: Timed out waiting for worker checkout lock on {w_oma}",
                        file=sys.stderr,
                    )
                    return 75
                verify_sub_name, verify_sub_oma, verify_sub_fc = w_dir, w_oma, w_fc
            else:
                verify_sub_name = ""
                verify_sub_oma = sub_candidates[0][1]
                verify_sub_fc = sub_candidates[0][2]
                for sname, s_oma, s_fc in sub_candidates:
                    tmp_stack = ExitStack()
                    if tmp_stack.enter_context(file_lock(checkout_sync_lock_path(cfg, s_oma), nonblocking=True)):
                        checkout_stack = tmp_stack
                        verify_sub_name, verify_sub_oma, verify_sub_fc = sname, s_oma, s_fc
                        break
                    tmp_stack.close()
                if not verify_sub_name:
                    sname, s_oma, s_fc = sub_candidates[0]
                    if not checkout_stack.enter_context(file_lock(checkout_sync_lock_path(cfg, s_oma), timeout_sec=30.0)):
                        print(
                            f"ERROR: Timed out waiting for submitter checkout lock on {s_oma}",
                            file=sys.stderr,
                        )
                        return 75
                    verify_sub_name, verify_sub_oma, verify_sub_fc = sname, s_oma, s_fc

                bundle_reduction_ids = {pid for pid, kind, _ in resolved if kind == "reduction"}
                synced_chains: set[tuple[str, tuple[str, ...]]] = set()
                for pid, _kind, _fpath in resolved:
                    p_root, p_reds = prerequisite_chain(pid)
                    chain_key = (p_root, tuple(r for r in p_reds if r not in bundle_reduction_ids))
                    if chain_key not in synced_chains:
                        synced_chains.add(chain_key)
                        if not _sync_prereqs_to_submitters(
                            cfg,
                            w,
                            pid,
                            exclude_reductions=bundle_reduction_ids,
                            target_sub_oma=verify_sub_oma,
                            holds_checkout_lock=True,
                        ):
                            print(
                                f"ERROR: Could not sync/index-track prerequisites for {pid} into {verify_sub_oma}",
                                file=sys.stderr,
                            )
                            return 75

            earlier_items: list[tuple[str, str, str, str, tuple[tuple[str, str], ...]]] = []
            candidate_scopes = _verify_cache_scopes_for_backend(cfg, backend)
            git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
            verify_prereq_cache_ctx: dict[str, Any] = {}
            for pid, kind, fpath in resolved:
                rel_path = _item_rel_path(pid, kind)
                file_bytes = fpath.read_bytes()
                if use_worker_checkout:
                    verify_dst = fpath
                else:
                    verify_dst = ensure_contained_path(verify_sub_oma / rel_path, verify_sub_oma, allow_missing=True)
                    if verify_dst not in pre_worktree_bytes:
                        pre_worktree_bytes[verify_dst] = verify_dst.read_bytes() if verify_dst.is_file() else None
                    atomic_write_bytes(verify_dst, file_bytes)

                prereq_hashes = _collect_item_prereq_hashes(
                    verify_sub_oma,
                    pid,
                    fc_dir=verify_sub_fc,
                    file_bytes=file_bytes,
                    git_bin=git_bin,
                    cache_ctx=verify_prereq_cache_ctx,
                    cfg=cfg,
                )
                earlier_hashes = _relevant_earlier_hashes(pid, file_bytes, earlier_items)
                cached: dict[str, Any] | None = None
                for sc_name, sc_digest in candidate_scopes:
                    ck = _atomic_item_cache_key(
                        pid,
                        rel_path,
                        file_bytes,
                        prereq_hashes,
                        earlier_hashes,
                        backend_name=sc_name,
                        backend_scope=sc_digest,
                    )
                    cached = _load_verify_cache_entry(cfg, ck, expected_bytes=file_bytes)
                    if cached is not None:
                        break
                if cached is not None:
                    print(f"[cached] {pid} already verified (<8h ago, exact SHA-256 unchanged)")
                    earlier_items.append((pid, kind, rel_path, hashlib.sha256(file_bytes).hexdigest(), tuple(earlier_hashes)))
                    _heartbeat_atomic_batch_locks(cfg, w, item_ids)
                    continue

                print(f"[atomic-check] {pid} ({len(file_bytes) / 1024:.1f} KiB)...")
                _track_vo_ctx = (
                    track_remote_compile(
                        cfg,
                        worker=w,
                        file_path=verify_dst,
                        backend_name=_vo_be_name,
                        priority="verify",
                    )
                    if _vo_be_name != "local"
                    else ExitStack()
                )
                with _track_vo_ctx:
                    vres = _verify_with_inplace_retries(
                        backend,
                        VerifyRequest(
                            submitter_name=verify_sub_name,
                            problem_id=pid,
                            proof_path=verify_dst,
                            oma_dir=verify_sub_oma,
                            fc_dir=verify_sub_fc,
                            check_only=True,
                        ),
                    )
                if vres.exit_code != 0:
                    print(f"ATOMIC_VERIFY_FAILED on {pid} (rc={vres.exit_code}, {vres.elapsed_sec:.1f}s):", file=sys.stderr)
                    print(vres.output[-1500:], file=sys.stderr)
                    return vres.exit_code

                blob_sha = _git_blob_sha1(file_bytes)
                q_row = f"{int(time.time())}\t{rel_path}\t{blob_sha}\t{lease_target_id(pid)}\tnone"
                save_scope = _verify_cache_save_scope(cfg, backend, vres)
                if save_scope is not None:
                    sv_name, sv_digest = save_scope
                    sv_key = _atomic_item_cache_key(
                        pid,
                        rel_path,
                        file_bytes,
                        prereq_hashes,
                        earlier_hashes,
                        backend_name=sv_name,
                        backend_scope=sv_digest,
                    )
                    _save_verify_cache_entry(
                        cfg,
                        sv_key,
                        item_id=pid,
                        rel_path=rel_path,
                        queue_row=q_row,
                        blob_bytes=file_bytes,
                        blob_sha=blob_sha,
                    )
                earlier_items.append((pid, kind, rel_path, hashlib.sha256(file_bytes).hexdigest(), tuple(earlier_hashes)))
                _heartbeat_atomic_batch_locks(cfg, w, item_ids)
                print(f"[ok] {pid} checked in {vres.elapsed_sec:.1f}s")
        finally:
            for wf, prev_b in pre_worktree_bytes.items():
                if prev_b is None:
                    wf.unlink(missing_ok=True)
                else:
                    try:
                        atomic_write_bytes(wf, prev_b)
                    except OSError:
                        pass
            checkout_stack.close()
            _release_atomic_fifo_ticket(ticket_path)
            for tp in auto_created_parents:
                release_problem(cfg, w, tp)

        print(f"ATOMIC_VERIFY_ONLY_PASS: all {len(resolved)} item(s) clean (queue.tsv untouched).")
        return 0

    # 4. Live mode: queue one atomic multi-file bundle into handoff/pending/ for the background submitter daemon!
    staged_live_paths: list[Path] = []
    bundle_committed = False
    try:
        epoch = int(time.time())
        nonce = uuid.uuid4().hex[:6]
        bundle_root = ancestor_ids(resolved[0][0])[-1] if resolved else "atomic"
        bundle_tag = f"{epoch}_{os.getpid()}_{nonce}_{w_dir}_{bundle_root}__atomic"

        bundle_items: list[dict[str, Any]] = []
        leases_to_unlink: list[Path] = []
        bundle_reduction_ids = {pid for pid, kind, _ in resolved if kind == "reduction"}
        synced_chains_live: set[tuple[str, tuple[str, ...]]] = set()
        for idx, (pid, kind, fpath) in enumerate(resolved):
            p_root, p_reds = prerequisite_chain(pid)
            chain_key = (p_root, tuple(r for r in p_reds if r not in bundle_reduction_ids))
            if chain_key not in synced_chains_live:
                synced_chains_live.add(chain_key)
                if not _sync_prereqs_to_submitters(
                    cfg,
                    w,
                    pid,
                    exclude_reductions=bundle_reduction_ids,
                    defer_busy=True,
                ):
                    print(
                        f"ERROR: Could not sync/index-track prerequisites for {pid} to submitter checkout(s)",
                        file=sys.stderr,
                    )
                    return 75
            stage_name = f"{bundle_tag}_{idx:02d}_{pid}.lean"
            dst_stage = cfg.paths.handoff_pending / stage_name
            atomic_write_bytes(dst_stage, fpath.read_bytes())
            staged_live_paths.append(dst_stage)
            sha = _sha256_file(dst_stage)

            lf = w_oma / ".oma" / "leases" / lease_target_id(pid)
            lease_u = ""
            if lf.is_file():
                lease_u = _sanitize_lease_token(lf.read_text(encoding="utf-8", errors="replace"))
                leases_to_unlink.append(lf)

            bundle_items.append(
                {
                    "problem": pid,
                    "kind": kind,
                    "stage_file": stage_name,
                    "sha256": sha,
                    "bytes": dst_stage.stat().st_size,
                    "lease": lease_u,
                }
            )

        attr_meta = _worker_attribution_meta(cfg, w)
        meta: dict[str, Any] = {
            "bundle_type": "atomic_multi",
            "problem": resolved[0][0],
            "root": bundle_root,
            "worker": w_dir,
            "solver": w,
            "handoff_utc": utc_now_iso(),
            "items": bundle_items,
            **attr_meta,
        }
        if declared_by_rid:
            meta["declared_hyps"] = declared_by_rid
            meta["is_unclosed_partial"] = bool(unclosed_reds)
        if unclosed_reds:
            meta["unclosed_hyps"] = {rid: missing for rid, missing in unclosed_reds}
        final_json = cfg.paths.handoff_pending / f"{bundle_tag}.json"
        atomic_write_text(final_json, json.dumps(meta, indent=2) + "\n")
        bundle_committed = True
    finally:
        if not bundle_committed:
            for sp in staged_live_paths:
                try:
                    sp.unlink(missing_ok=True)
                except OSError:
                    pass
            for tp in auto_created_parents:
                try:
                    release_problem(cfg, w, tp)
                except Exception:
                    pass

    for lf in leases_to_unlink:
        lf.unlink(missing_ok=True)

    # Release item locks, reduction parent locks, AND any shared ancestor/root lock owned by worker `w`
    to_release: list[str] = []
    for _, chain in _item_and_ancestor_lock_ids(item_ids):
        for cid in chain:
            if cid not in to_release:
                to_release.append(cid)
    for pid in to_release:
        lp = cfg.paths.claims_dir / f"{pid}.lock"
        if lp.is_file():
            release_problem(cfg, w, pid)

    _ho_red_meta: dict[str, Any] = {}
    if has_reds_meta:
        _ho_red_meta["is_unclosed_partial"] = bool(unclosed_reds)
        if unclosed_reds:
            _ho_red_meta["unclosed_reductions"] = {rid: missing for rid, missing in unclosed_reds}
    log_event(cfg, w, "atomic_handoff", count=len(resolved), items=item_ids, **_ho_red_meta, **attr_meta)
    print(f"ATOMIC_HANDED_OFF: {len(resolved)} ordered item(s) -> submitter daemon ({final_json.name})")
    print("Move immediately to your next target!")
    return 0
