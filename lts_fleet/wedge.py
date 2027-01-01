"""Wedge Mode: bounded 3-step deep-dive dossiers for gridlocked pools and stuck problems.

Protocol (strictly 1 recon round per cycle, hard exit ramp, zero live chat rooms):
  Step A (trigger): Open a wedge dossier and dispatch disjoint read-only recon lenses
                    (`empirical`, `structural`, `reformulation`) via Maildir inbox.
  Step B (recon):   Each assigned worker submits a single structured 4-field recon entry.
  Step C (synthesis / outcome):
                    Overseer selects 1-2 concrete seams (`rescue_helper` or `r1_reduction`);
                    each assigned seam worker reports `compiled_helper`, `accepted_reduction`,
                    or `new_barrier` (writing back to `claims/attempt_notes.jsonl`), and the
                    cycle closes once all assigned seams report or an explicit close is requested.
"""
from __future__ import annotations

import inspect
import json
import math
import os
import re
import secrets
import stat
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import (
    RESERVED_WORKER_IDS,
    FleetConfig,
    file_lock,
    is_link_or_junction,
    normalize_worker_id,
    redact_text_secrets,
    reject_json_constant,
    sanitize_error_for_client,
    validate_problem_id,
)

WEDGE_LENSES: tuple[str, ...] = ("empirical", "structural", "reformulation")
GRIDLOCK_MIN_WORKERS = 3
RECON_BUDGET_SEC = 600
RECON_MIN_WORKERS = 2
RECON_MAX_WORKERS = 4
SYNTHESIS_MAX_SEAMS = 2
WEDGE_COOLDOWN_SEC = 3600.0
WEDGE_STALE_OPEN_GRACE_SEC = 300.0
VALID_PHASES: tuple[str, ...] = ("trigger", "recon", "synthesis", "outcome")
VALID_TRIGGERS: tuple[str, ...] = ("gridlock", "overseer_nomination")
VALID_ACTIONS: tuple[str, ...] = ("rescue_helper", "r1_reduction")
VALID_OUTCOMES: tuple[str, ...] = ("compiled_helper", "accepted_reduction", "new_barrier")

_BUS_LOOKBACK_SEC = 7200.0
_BUS_EVENT_TYPES: frozenset[str] = frozenset({"POOL_DRY", "QUEUE_EXHAUSTED"})
_BUS_RESUME_TYPES: frozenset[str] = frozenset({"POOL_RESUMED"})
_LOCK_TIMEOUT_SEC = 10.0
_MAX_TEXT_BYTES = 2048
_MAX_DOSSIER_CACHE_ENTRIES = 256
_FUTURE_SKEW_SEC = 300.0
_IDLE_STATES: frozenset[str] = frozenset(
    {"idle", "stale", "zero_compile", "cycling", "idle_no_supply"}
)
_STOPPED_STATES: frozenset[str] = frozenset({"stopped", "exited", "dead", "inactive"})
_NON_POOL_STATUS_KEYS: frozenset[str] = frozenset(
    {
        "paused",
        "global_paused",
        "cooling_down",
        "cooldown",
        "ts",
        "ts_epoch",
        "utc",
        "updated_at",
        "ok",
        "summary",
    }
)
_GENERIC_BUS_HARNESSES: frozenset[str] = frozenset(
    {"", "fleet", "all", "overseer", "daemon", "unknown"}
)
_CTRL_STRIP_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_STRIP_REDUCTION_SUFFIX_RE = re.compile(r"\.R\d+.*$", re.I)
_BREAKS_AT_CLAUSE_RE = re.compile(r"(?i)\bbreaks_at\s*:\s*([^;\n|]+)")

_DOSSIER_CACHE_LOCK = threading.Lock()
_DOSSIER_CACHE: dict[str, tuple[int, int, list[dict[str, Any]]]] = {}


def _safe_finite_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool) or not isinstance(val, (int, float, str)):
        return None
    try:
        fv = float(val)
    except (OverflowError, ValueError, TypeError):
        return None
    return fv if math.isfinite(fv) else None


def _is_real_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _root_problem_id(pid: str) -> str:
    clean = str(pid or "").strip().removesuffix(".lean")
    return _STRIP_REDUCTION_SUFFIX_RE.sub("", clean) or clean


def _now_epoch(now_epoch: float | None = None) -> float:
    if now_epoch is None:
        return time.time()
    fv = _safe_finite_float(now_epoch)
    if fv is None:
        raise ValueError(f"Invalid now_epoch {now_epoch!r}: must be a finite number.")
    return fv


def _epoch_to_iso(ts_epoch: float) -> str:
    return datetime.fromtimestamp(ts_epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _sanitize_wedge_text(
    val: Any,
    field_name: str,
    *,
    required: bool = False,
    max_bytes: int = _MAX_TEXT_BYTES,
) -> str:
    if val is None:
        if required:
            raise ValueError(f"{field_name} must be a non-empty string.")
        return ""
    if not isinstance(val, str):
        raise ValueError(f"{field_name} must be a string.")
    cleaned = _CTRL_STRIP_RE.sub("", val).strip()
    if not cleaned:
        if required:
            raise ValueError(f"{field_name} must be a non-empty string.")
        return ""
    redacted = redact_text_secrets(cleaned)
    raw = redacted.encode("utf-8", errors="ignore")
    if len(raw) > max_bytes:
        raise ValueError(f"{field_name} exceeds {max_bytes} UTF-8 bytes ({len(raw)} bytes).")
    return redacted


def _clean_optional_problem_id(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    try:
        return validate_problem_id(raw)
    except ValueError:
        return ""


def _validate_actor_worker(
    cfg: FleetConfig,
    raw_worker: Any,
    *,
    allow_overseer: bool = False,
    field_name: str = "worker",
) -> str:
    if not isinstance(raw_worker, str):
        raise ValueError(f"{field_name} must be a non-empty worker ID string.")
    norm = normalize_worker_id(raw_worker, allow_empty=False)
    if allow_overseer and norm == "overseer":
        return "overseer"
    if norm in RESERVED_WORKER_IDS:
        raise ValueError(f"Reserved worker ID {norm!r} is not allowed for {field_name}.")
    configured = {str(w).strip().lower() for w in cfg.worker_names if str(w).strip()}
    if configured and norm not in configured:
        raise ValueError(f"Unconfigured worker ID {norm!r} is not allowed for {field_name}.")
    return norm


def _read_text_with_retry(path: Path) -> str | None:
    """Read a regular non-symlink UTF-8 text file with Windows sharing-violation retries.

    Returns `None` if the file does not exist.
    """
    if is_link_or_junction(path.parent) or is_link_or_junction(path):
        raise ValueError(f"Refusing symlink/junction path: {path}")
    delays = (0.01, 0.02, 0.04, 0.07, 0.1, 0.14, 0.18)
    for attempt in range(len(delays) + 1):
        if attempt > 0 and (is_link_or_junction(path.parent) or is_link_or_junction(path)):
            raise ValueError(f"Refusing symlink/junction path: {path}")
        fd = -1
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular file: {path}")
            flags = (
                os.O_RDONLY
                | getattr(os, "O_BINARY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            fd = os.open(path, flags)
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise ValueError(f"Refusing non-regular file: {path}")
            fh = os.fdopen(fd, "rb")
            fd = -1
            with fh:
                return fh.read().decode("utf-8", errors="replace")
        except FileNotFoundError:
            return None
        except OSError as exc:
            winerr = getattr(exc, "winerror", None)
            retryable = isinstance(exc, PermissionError) or winerr in (5, 32, 33)
            if not retryable or attempt >= len(delays):
                raise
            time.sleep(delays[attempt])
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
    return None


def _dossier_lock_path(dossier_path: Path) -> Path:
    lock_path = dossier_path.with_name(dossier_path.name + ".lock")
    if is_link_or_junction(lock_path):
        raise ValueError(f"Refusing to lock symlink/junction: {lock_path}")
    return lock_path


def _ensure_safe_wedges_dir(cfg: FleetConfig) -> Path:
    if cfg.paths.claims_dir.exists() and is_link_or_junction(cfg.paths.claims_dir):
        raise ValueError(f"Refusing symlink/junction claims directory: {cfg.paths.claims_dir}")
    wedges_dir = cfg.paths.wedges_dir
    if is_link_or_junction(wedges_dir):
        raise ValueError(f"Refusing symlink/junction wedges directory: {wedges_dir}")
    wedges_dir.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(wedges_dir):
        raise ValueError(f"Refusing symlink/junction wedges directory: {wedges_dir}")
    return wedges_dir


def wedge_dossier_path(cfg: FleetConfig, problem_id: str) -> Path:
    """Validate `problem_id`, lowercase for cross-OS consistency, reject links, and return JSONL path."""
    clean_pid = validate_problem_id(problem_id)
    if cfg.paths.claims_dir.exists() and is_link_or_junction(cfg.paths.claims_dir):
        raise ValueError(f"Refusing symlink/junction claims directory: {cfg.paths.claims_dir}")
    wedges_dir = cfg.paths.wedges_dir
    if is_link_or_junction(wedges_dir):
        raise ValueError(f"Refusing symlink/junction wedges directory: {wedges_dir}")
    target = wedges_dir / f"{clean_pid.lower()}.jsonl"
    if is_link_or_junction(target):
        raise ValueError(f"Refusing symlink/junction wedge dossier: {target}")
    return target


def _parse_dossier_entries(path: Path, *, use_cache: bool = True) -> tuple[bool, list[dict[str, Any]]]:
    """Parse JSONL dossier entries with stat-keyed caching. Returns `(exists, entries)`."""
    if is_link_or_junction(path.parent) or is_link_or_junction(path):
        raise ValueError(f"Refusing symlink/junction wedge dossier: {path}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        cache_key = os.path.normcase(str(path))
        with _DOSSIER_CACHE_LOCK:
            _DOSSIER_CACHE.pop(cache_key, None)
        return False, []
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular wedge dossier: {path}")

    cache_key = os.path.normcase(str(path))
    if use_cache:
        with _DOSSIER_CACHE_LOCK:
            cached = _DOSSIER_CACHE.get(cache_key)
            if cached is not None and cached[0] == st.st_size and cached[1] == st.st_mtime_ns:
                return True, [dict(item) for item in cached[2]]

    raw_text = _read_text_with_retry(path)
    if raw_text is None:
        return False, []

    entries: list[dict[str, Any]] = []
    for line in raw_text.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line, parse_constant=reject_json_constant)
        except (ValueError, TypeError, RecursionError):
            continue
        if isinstance(obj, dict):
            entries.append(obj)

    if use_cache:
        with _DOSSIER_CACHE_LOCK:
            if len(_DOSSIER_CACHE) >= _MAX_DOSSIER_CACHE_ENTRIES and cache_key not in _DOSSIER_CACHE:
                _DOSSIER_CACHE.pop(next(iter(_DOSSIER_CACHE)))
            _DOSSIER_CACHE[cache_key] = (st.st_size, st.st_mtime_ns, [dict(item) for item in entries])
    return True, entries


def _synthesis_seam_workers(synthesis: dict[str, Any] | None) -> list[str]:
    if not isinstance(synthesis, dict):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for seam in synthesis.get("seams") or ():
        if not isinstance(seam, dict):
            continue
        w = str(seam.get("worker") or "").strip().lower()
        if w and w not in seen:
            seen.add(w)
            out.append(w)
    return out


def _trigger_assignment_map(trigger_entry: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not isinstance(trigger_entry, dict):
        return out
    for item in trigger_entry.get("assignments") or ():
        if not isinstance(item, dict):
            continue
        w = str(item.get("worker") or "").strip().lower()
        lens = str(item.get("lens") or "").strip().lower()
        if w and lens in WEDGE_LENSES and w not in out:
            out[w] = lens
    return out


def _cycle_is_closed(
    cycle_entries: list[dict[str, Any]],
) -> tuple[bool, float, list[dict[str, Any]], dict[str, Any] | None, dict[str, Any] | None]:
    """Return `(closed, closed_epoch, outcomes, synthesis, trigger)` for a single triggered cycle."""
    trigger_entry: dict[str, Any] | None = None
    synthesis: dict[str, Any] | None = None
    outcomes: list[dict[str, Any]] = []
    for entry in cycle_entries:
        phase = str(entry.get("phase") or "")
        if phase == "trigger" and trigger_entry is None:
            trigger_entry = entry
        elif phase == "synthesis" and synthesis is None:
            synthesis = entry
        elif phase == "outcome":
            outcomes.append(entry)

    if not outcomes:
        return False, 0.0, outcomes, synthesis, trigger_entry

    seam_workers = _synthesis_seam_workers(synthesis)
    reported_workers = {
        str(o.get("worker") or "").strip().lower()
        for o in outcomes
        if str(o.get("worker") or "").strip()
    }
    force_closed = any(bool(o.get("force_close")) for o in outcomes)
    if synthesis is not None and seam_workers:
        closed = force_closed or set(seam_workers).issubset(reported_workers)
    else:
        closed = True
    closed_ep = 0.0
    if closed:
        for o in outcomes:
            ep = _safe_finite_float(o.get("ts_epoch")) or 0.0
            if ep > closed_ep:
                closed_ep = ep
    return closed, closed_ep, outcomes, synthesis, trigger_entry


def _redact_entry_for_read(entry: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in entry.items():
        if isinstance(v, str):
            out[k] = redact_text_secrets(v)
        elif isinstance(v, list):
            out[k] = [_redact_entry_for_read(it) if isinstance(it, dict) else (redact_text_secrets(it) if isinstance(it, str) else it) for it in v]
        elif isinstance(v, dict):
            out[k] = _redact_entry_for_read(v)
        else:
            out[k] = v
    return out


def _summarize_dossier(
    clean_pid: str,
    path: Path,
    exists: bool,
    entries: list[dict[str, Any]],
    *,
    now_epoch: float | None = None,
) -> dict[str, Any]:
    now_cap = (_now_epoch(now_epoch) if now_epoch is not None else time.time()) + _FUTURE_SKEW_SEC
    cycles: dict[str, list[dict[str, Any]]] = {}
    first_trigger_ts: dict[str, float] = {}
    first_trigger_idx: dict[str, int] = {}
    triggered_cycles: set[str] = set()

    for idx, entry in enumerate(entries):
        phase = str(entry.get("phase") or "")
        ep = _safe_finite_float(entry.get("ts_epoch")) or 0.0
        cid = str(entry.get("cycle_id") or "").strip()
        if not cid:
            continue
        cycles.setdefault(cid, []).append(entry)
        if phase == "trigger" and cid not in triggered_cycles:
            triggered_cycles.add(cid)
            first_trigger_ts[cid] = ep if (0.0 < ep <= now_cap) else 0.0
            first_trigger_idx[cid] = idx

    # Compute last_closed_epoch strictly from closed cycles that carry a real trigger and non-future ts.
    last_closed_epoch = 0.0
    latest_valid_ts = 0.0
    for cid in triggered_cycles:
        centries = cycles[cid]
        for entry in centries:
            ep = _safe_finite_float(entry.get("ts_epoch")) or 0.0
            if 0.0 < ep <= now_cap and ep > latest_valid_ts:
                latest_valid_ts = ep
        closed, closed_ep, _, _, _ = _cycle_is_closed(centries)
        if closed and 0.0 < closed_ep <= now_cap and closed_ep > last_closed_epoch:
            last_closed_epoch = closed_ep

    latest_cycle_id = ""
    current_phase = ""
    cycle_closed = False
    recon_entries: list[dict[str, Any]] = []
    synthesis: dict[str, Any] | None = None
    outcomes: list[dict[str, Any]] = []
    trigger_entry: dict[str, Any] | None = None
    seam_workers: list[str] = []
    reported_seam_workers: list[str] = []
    pending_seam_workers: list[str] = []

    if triggered_cycles:
        latest_cycle_id = max(
            triggered_cycles,
            key=lambda c: (first_trigger_ts.get(c, 0.0), first_trigger_idx.get(c, -1)),
        )
        cycle_entries = cycles[latest_cycle_id]
        for entry in cycle_entries:
            if str(entry.get("phase") or "") == "recon":
                recon_entries.append(entry)
        cycle_closed, _, outcomes, synthesis, trigger_entry = _cycle_is_closed(cycle_entries)
        seam_workers = _synthesis_seam_workers(synthesis)
        rep_set = {
            str(o.get("worker") or "").strip().lower()
            for o in outcomes
            if str(o.get("worker") or "").strip()
        }
        reported_seam_workers = sorted(rep_set)
        pending_seam_workers = [w for w in seam_workers if w not in rep_set]
        if cycle_closed:
            current_phase = "outcome"
        elif synthesis is not None:
            current_phase = "synthesis"
        elif recon_entries:
            current_phase = "recon"
        elif trigger_entry is not None:
            current_phase = "trigger"

    return {
        "problem_id": clean_pid,
        "exists": exists,
        "path": str(path),
        "entries": entries,
        "latest_cycle_id": latest_cycle_id,
        "current_phase": current_phase,
        "cycle_closed": cycle_closed,
        "last_closed_epoch": last_closed_epoch,
        "latest_ts_epoch": latest_valid_ts,
        "assignments": list(trigger_entry.get("assignments") or []) if isinstance(trigger_entry, dict) else [],
        "recon_entries": recon_entries,
        "synthesis": synthesis,
        "outcomes": outcomes,
        "outcome": outcomes[-1] if outcomes else None,
        "reported_seam_workers": reported_seam_workers,
        "pending_seam_workers": pending_seam_workers,
    }


def load_wedge_dossier(cfg: FleetConfig, problem_id: str) -> dict[str, Any]:
    """Load and summarize an append-only wedge dossier for `problem_id` (latest cycle wins)."""
    path = wedge_dossier_path(cfg, problem_id)
    clean_pid = validate_problem_id(problem_id)
    exists, entries = _parse_dossier_entries(path, use_cache=True)
    redacted_entries = [_redact_entry_for_read(e) for e in entries]
    return _summarize_dossier(clean_pid, path, exists, redacted_entries)


def _append_dossier_record_locked(path: Path, record: dict[str, Any]) -> None:
    """Append one JSON line under caller's lock via safe binary append (`O_NOFOLLOW | O_NONBLOCK` + `fsync`)."""
    if is_link_or_junction(path.parent) or is_link_or_junction(path):
        raise ValueError(f"Refusing symlink/junction wedge dossier: {path}")
    line = (json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(path, flags, 0o600)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Refusing non-regular wedge dossier: {path}")
        fh = os.fdopen(fd, "r+b")
        fd = -1
        with fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            prefix = b""
            if size > 0:
                fh.seek(size - 1, os.SEEK_SET)
                if fh.read(1) != b"\n":
                    prefix = b"\n"
                fh.seek(0, os.SEEK_END)
            fh.write(prefix + line)
            fh.flush()
            os.fsync(fh.fileno())
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    cache_key = os.path.normcase(str(path))
    with _DOSSIER_CACHE_LOCK:
        _DOSSIER_CACHE.pop(cache_key, None)


def _normalize_worker_list(
    cfg: FleetConfig,
    workers: list[str],
    *,
    min_count: int,
    max_count: int,
) -> list[str]:
    if not isinstance(workers, (list, tuple)):
        raise ValueError("workers must be a list of worker IDs.")
    dedup: list[str] = []
    seen: set[str] = set()
    for raw in workers:
        norm = _validate_actor_worker(cfg, raw, allow_overseer=False, field_name="workers")
        if norm not in seen:
            seen.add(norm)
            dedup.append(norm)
    if len(dedup) < min_count or len(dedup) > max_count:
        raise ValueError(
            f"Expected between {min_count} and {max_count} unique workers; got {len(dedup)}."
        )
    return dedup


def _require_open_cycle(state: dict[str, Any], clean_pid: str, requested_cycle_id: str = "") -> str:
    if not state["exists"] or not state["latest_cycle_id"]:
        raise ValueError(f"No wedge dossier cycle exists for {clean_pid!r}.")
    active_cycle_id = str(state["latest_cycle_id"])
    req_cid = str(requested_cycle_id or "").strip()
    if req_cid and req_cid != active_cycle_id:
        raise ValueError(
            f"Cycle mismatch for {clean_pid!r}: requested {req_cid!r}, latest is {active_cycle_id!r}."
        )
    if state["cycle_closed"]:
        raise ValueError(
            f"Wedge cycle {active_cycle_id!r} for {clean_pid!r} is already closed."
        )
    return active_cycle_id


def _cycle_trigger_epoch(state: dict[str, Any], cycle_id: str) -> float | None:
    for entry in state["entries"]:
        if str(entry.get("cycle_id") or "") == cycle_id and str(entry.get("phase") or "") == "trigger":
            ep = _safe_finite_float(entry.get("ts_epoch"))
            if ep is not None and ep > 0.0:
                return ep
    return None


def _preflight_maildir_safe(cfg: FleetConfig, worker: str) -> tuple[bool, str]:
    base = cfg.paths.inbox_dir / worker
    for cand in (
        cfg.paths.claims_dir,
        cfg.paths.inbox_dir,
        base,
        base / "new",
        base / "acked",
        base / "quarantine",
        base / "tmp",
    ):
        if is_link_or_junction(cand):
            return False, f"Maildir path is a symlink/junction: {cand.name}"
    return True, ""


def _deliver_inbox_brief(cfg: FleetConfig, *, worker: str, message: str, sender: str) -> None:
    from .events import post_inbox_message

    post_inbox_message(cfg, worker, message, sender=sender, severity="info")


def _deliver_briefs_resilient(
    cfg: FleetConfig,
    items: list[tuple[str, str]],
    *,
    sender: str,
    preflight_errors: dict[str, str],
) -> tuple[list[str], list[str], dict[str, str]]:
    delivered: list[str] = []
    failed_workers: list[str] = []
    delivery_errors: dict[str, str] = {}
    for w, msg in items:
        if w in preflight_errors:
            failed_workers.append(w)
            delivery_errors[w] = preflight_errors[w]
            continue
        try:
            _deliver_inbox_brief(cfg, worker=w, message=msg, sender=sender)
            delivered.append(w)
        except (OSError, ValueError, RuntimeError) as exc:
            failed_workers.append(w)
            delivery_errors[w] = sanitize_error_for_client(exc, max_len=160)
    return delivered, failed_workers, delivery_errors


def _try_normalize_worker(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    try:
        return normalize_worker_id(raw, allow_empty=True)
    except ValueError:
        return ""


def _latest_nonempty_queue_refresh_epoch(cfg: FleetConfig) -> float:
    latest = 0.0
    for qpath in (cfg.paths.tree_queue, cfg.paths.root_queue):
        try:
            raw = _read_text_with_retry(qpath)
            if not raw:
                continue
            data = json.loads(raw, parse_constant=reject_json_constant)
            if isinstance(data, dict) and isinstance(data.get("items"), list) and data["items"]:
                ep = _safe_finite_float(data.get("refreshed_epoch"))
                if ep is not None and ep > latest:
                    latest = ep
        except (OSError, ValueError, TypeError, RecursionError):
            continue
    return latest


def _read_recent_dry_bus_events(cfg: FleetConfig, now: float) -> list[dict[str, Any]]:
    if (
        (cfg.paths.claims_dir.exists() and is_link_or_junction(cfg.paths.claims_dir))
        or is_link_or_junction(cfg.paths.armada_bus_file)
        or not cfg.paths.armada_bus_file.is_file()
    ):
        return []
    from .events import read_bus_events

    cutoff = now - _BUS_LOOKBACK_SEC
    events = read_bus_events(
        cfg,
        since_epoch=cutoff - 0.001,
        event_types=set(_BUS_EVENT_TYPES | _BUS_RESUME_TYPES),
        limit=150,
    )
    refreshed_ep = _latest_nonempty_queue_refresh_epoch(cfg)
    latest_resume_by_pool: dict[str, float] = {}
    latest_resume_by_harness: dict[str, float] = {}
    latest_resume_global = 0.0
    dry_candidates: list[dict[str, Any]] = []

    for ev in events:
        if not isinstance(ev, dict):
            continue
        et = str(ev.get("event_type") or "").upper()
        ep = _safe_finite_float(ev.get("ts_epoch"))
        if ep is None or (now - ep) > _BUS_LOOKBACK_SEC:
            continue
        payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
        ev_pool = str(payload.get("pool") or payload.get("pool_name") or "").strip().lower()
        ev_harness = str(payload.get("harness") or ev.get("source_harness") or "").strip().lower()
        if et in _BUS_RESUME_TYPES:
            if ev_pool:
                latest_resume_by_pool[ev_pool] = max(latest_resume_by_pool.get(ev_pool, 0.0), ep)
            elif ev_harness and ev_harness not in _GENERIC_BUS_HARNESSES:
                latest_resume_by_harness[ev_harness] = max(latest_resume_by_harness.get(ev_harness, 0.0), ep)
            else:
                latest_resume_global = max(latest_resume_global, ep)
        elif et in _BUS_EVENT_TYPES:
            dry_candidates.append(ev)

    fresh: list[dict[str, Any]] = []
    for ev in dry_candidates:
        ep = _safe_finite_float(ev.get("ts_epoch")) or 0.0
        if refreshed_ep > ep:
            continue
        if latest_resume_global >= ep:
            continue
        payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
        ev_pool = str(payload.get("pool") or payload.get("pool_name") or "").strip().lower()
        ev_harness = str(payload.get("harness") or ev.get("source_harness") or "").strip().lower()
        if ev_pool and latest_resume_by_pool.get(ev_pool, 0.0) >= ep:
            continue
        if ev_harness and latest_resume_by_harness.get(ev_harness, 0.0) >= ep:
            continue
        fresh.append(ev)
    return fresh


def _bus_event_matches_pool(ev: dict[str, Any], pool_name: str, harness: str) -> bool:
    """Match a bus event strictly by explicit pool or explicit non-generic harness."""
    payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
    ev_pool = str(payload.get("pool") or payload.get("pool_name") or "").strip().lower()
    if ev_pool:
        return ev_pool == pool_name.lower()
    ev_harness = str(payload.get("harness") or ev.get("source_harness") or "").strip().lower()
    if ev_harness in _GENERIC_BUS_HARNESSES:
        return False
    return bool(harness and ev_harness == harness.lower())


def _is_pool_paused_or_cooling(
    pool_name: str,
    pool_info: dict[str, Any],
    *,
    global_paused: bool,
    cooling_pools: set[str],
) -> bool:
    if global_paused or pool_name.lower() in cooling_pools:
        return True
    if bool(pool_info.get("paused")) or bool(pool_info.get("cooling_down")) or bool(pool_info.get("cooldown")):
        return True
    state = str(pool_info.get("state") or pool_info.get("status") or "").strip().lower()
    return state in ("paused", "cooling", "cooling_down", "cooldown")


def _extract_worker_id_from_entry(entry: Any) -> str:
    if isinstance(entry, str):
        return _try_normalize_worker(entry)
    if isinstance(entry, dict):
        for key in ("worker", "name", "id", "solver"):
            wid = _try_normalize_worker(entry.get(key))
            if wid:
                return wid
    return ""


def _worker_entry_is_idle(
    entry: dict[str, Any],
    wid: str,
    *,
    active_lock_workers: set[str],
    has_bus_dry: bool,
) -> tuple[bool, str]:
    status = str(entry.get("status") or entry.get("state") or "").strip().lower()
    exit_reason = str(entry.get("exit_reason") or entry.get("reason") or entry.get("stop_reason") or "").strip().lower()
    if "idle_no_supply" in status or "idle_no_supply" in exit_reason:
        return True, "idle_no_supply"
    if status in _IDLE_STATES:
        return True, status
    if bool(entry.get("idle_no_supply")):
        return True, "idle_no_supply"
    is_running = entry.get("running") is True
    is_stale = bool(entry.get("stale"))
    if is_stale:
        return True, "stale"
    if bool(entry.get("zero_compile")) or (
        _is_real_int(entry.get("compiles"))
        and entry.get("compiles") == 0
        and (not is_running or is_stale)
    ):
        return True, "zero_compile"
    if bool(entry.get("cycling")):
        return True, "cycling"
    if bool(entry.get("idle")):
        return True, "idle"
    has_lock = wid in active_lock_workers or bool(entry.get("has_active_lock"))
    if status in _STOPPED_STATES and not has_lock:
        return True, "stopped_no_lock"
    if has_bus_dry and not has_lock and (not is_running or is_stale):
        return True, "bus_dry_no_lock"
    return False, ""


def _iter_pool_status_entries(pool_status: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    raw_pools = pool_status.get("pools")
    out: list[tuple[str, dict[str, Any]]] = []
    if isinstance(raw_pools, dict):
        for pname, pinfo in raw_pools.items():
            if isinstance(pinfo, dict):
                out.append((str(pname).strip().lower(), pinfo))
        return out
    if isinstance(raw_pools, list):
        for idx, pinfo in enumerate(raw_pools):
            if isinstance(pinfo, dict):
                pname = str(pinfo.get("name") or pinfo.get("pool") or f"pool_{idx}").strip().lower()
                out.append((pname, pinfo))
        return out
    if isinstance(pool_status.get("workers"), list):
        pname = str(pool_status.get("name") or pool_status.get("pool") or "default").strip().lower()
        return [(pname, pool_status)]
    for k, v in pool_status.items():
        if str(k).lower() in _NON_POOL_STATUS_KEYS or not isinstance(v, dict):
            continue
        out.append((str(k).strip().lower(), v))
    return out


def _read_heartbeat_dict(cfg: FleetConfig, worker: str) -> tuple[dict[str, Any] | None, float]:
    hb_dir = cfg.paths.heartbeats_dir
    if not hb_dir.is_dir() or is_link_or_junction(hb_dir):
        return None, 0.0
    hb_path = hb_dir / f"{worker}.json"
    try:
        raw = _read_text_with_retry(hb_path)
        if raw is None:
            return None, 0.0
        mtime = hb_path.stat().st_mtime
        obj = json.loads(raw, parse_constant=reject_json_constant)
        if not isinstance(obj, dict):
            return None, mtime
        ep = _safe_finite_float(obj.get("ts_epoch"))
        return obj, ep if ep is not None else mtime
    except (OSError, ValueError, TypeError, RecursionError):
        return None, 0.0


def _detect_gridlock_pools(
    cfg: FleetConfig,
    *,
    pool_status: dict[str, Any] | None,
    now: float,
) -> list[dict[str, Any]]:
    from . import claims

    global_paused = bool(claims.is_paused(cfg))
    if isinstance(pool_status, dict) and (pool_status.get("global_paused") or pool_status.get("paused")):
        global_paused = True
    if global_paused:
        return []

    cooldowns = claims.get_active_cooldowns(cfg)
    cooling_pools = {str(p).strip().lower() for p in (cooldowns.get("pools") or {}).keys()}
    cooling_workers = {str(w).strip().lower() for w in (cooldowns.get("cooling_worker_ids") or [])}

    active_lock_workers: set[str] = set()
    for lk in claims.list_active_locks(cfg):
        if isinstance(lk, dict):
            wid = _try_normalize_worker(lk.get("solver"))
            if wid:
                active_lock_workers.add(wid)

    dry_events = _read_recent_dry_bus_events(cfg, now)
    configured_harnesses = {
        str(p.get("name") or "").strip().lower(): str(p.get("harness") or "").strip().lower()
        for p in cfg.pools
        if isinstance(p, dict)
    }

    gridlocked: list[dict[str, Any]] = []

    if pool_status is not None:
        if not isinstance(pool_status, dict):
            raise ValueError("pool_status must be a dict or None.")
        for pname, pinfo in _iter_pool_status_entries(pool_status):
            if _is_pool_paused_or_cooling(
                pname, pinfo, global_paused=global_paused, cooling_pools=cooling_pools
            ):
                continue
            harness = str(pinfo.get("harness") or configured_harnesses.get(pname) or "").strip().lower()
            matching_bus = sorted(
                {
                    str(ev.get("event_type") or "").upper()
                    for ev in dry_events
                    if _bus_event_matches_pool(ev, pname, harness)
                }
            )
            has_bus_dry = bool(matching_bus)

            idle_workers: list[str] = []
            seen_workers: set[str] = set()
            reasons: list[str] = []
            seen_reasons: set[str] = set()

            def _add_idle(wid: str, why: str) -> None:
                if not wid or wid in cooling_workers:
                    return
                if wid not in seen_workers:
                    seen_workers.add(wid)
                    idle_workers.append(wid)
                if why and why not in seen_reasons:
                    seen_reasons.add(why)
                    reasons.append(why)

            for bucket_key, reason_tag in (
                ("idle_workers", "idle"),
                ("stale_workers", "stale"),
                ("stopped_workers", "stopped_no_lock"),
                ("zero_compile_workers", "zero_compile"),
            ):
                raw_bucket = pinfo.get(bucket_key)
                if not isinstance(raw_bucket, list):
                    continue
                for entry in raw_bucket:
                    wid = _extract_worker_id_from_entry(entry)
                    if not wid:
                        continue
                    if bucket_key == "stopped_workers" and wid in active_lock_workers:
                        continue
                    _add_idle(wid, reason_tag)

            raw_workers = pinfo.get("workers")
            if isinstance(raw_workers, list):
                for entry in raw_workers:
                    if isinstance(entry, dict):
                        wid = _extract_worker_id_from_entry(entry)
                        if not wid:
                            continue
                        is_idle, why = _worker_entry_is_idle(
                            entry,
                            wid,
                            active_lock_workers=active_lock_workers,
                            has_bus_dry=has_bus_dry,
                        )
                        if is_idle:
                            _add_idle(wid, why)
                    elif isinstance(entry, str) and has_bus_dry:
                        wid = _try_normalize_worker(entry)
                        if wid and wid not in active_lock_workers:
                            _add_idle(wid, "bus_dry_no_lock")

            if has_bus_dry:
                for et in matching_bus:
                    if et not in seen_reasons:
                        seen_reasons.add(et)
                        reasons.append(et)

            if len(idle_workers) >= GRIDLOCK_MIN_WORKERS:
                gridlocked.append(
                    {
                        "pool": pname,
                        "harness": harness,
                        "idle_workers": sorted(idle_workers),
                        "idle_count": len(idle_workers),
                        "bus_events": matching_bus,
                        "reasons": reasons,
                    }
                )
        return gridlocked

    ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    idle_warn_min = _safe_finite_float(ov_cfg.get("idle_warn_minutes"))
    idle_warn_sec = max(60.0, (idle_warn_min if idle_warn_min is not None and idle_warn_min > 0 else 10.0) * 60.0)

    for pool in cfg.pools:
        if not isinstance(pool, dict):
            continue
        pname = str(pool.get("name") or "default").strip().lower()
        if _is_pool_paused_or_cooling(
            pname, pool, global_paused=global_paused, cooling_pools=cooling_pools
        ):
            continue
        harness = str(pool.get("harness") or "").strip().lower()
        matching_bus = sorted(
            {
                str(ev.get("event_type") or "").upper()
                for ev in dry_events
                if _bus_event_matches_pool(ev, pname, harness)
            }
        )
        has_bus_dry = bool(matching_bus)

        idle_workers = []
        reasons = []
        seen_reasons = set()

        for raw_w in pool.get("worker_names") or []:
            wid = _try_normalize_worker(str(raw_w))
            if not wid or wid in cooling_workers:
                continue
            has_lock = wid in active_lock_workers
            hb_obj, hb_ep = _read_heartbeat_dict(cfg, wid)
            why = ""
            if hb_obj is not None:
                is_idle, hb_why = _worker_entry_is_idle(
                    hb_obj,
                    wid,
                    active_lock_workers=active_lock_workers,
                    has_bus_dry=has_bus_dry,
                )
                if is_idle:
                    why = hb_why
                elif not has_lock and hb_ep > 0.0 and (now - hb_ep) >= idle_warn_sec:
                    why = "stale"
            elif has_bus_dry and not has_lock:
                why = "bus_dry_no_lock"
            if why:
                idle_workers.append(wid)
                if why not in seen_reasons:
                    seen_reasons.add(why)
                    reasons.append(why)

        if has_bus_dry:
            for et in matching_bus:
                if et not in seen_reasons:
                    seen_reasons.add(et)
                    reasons.append(et)

        if len(idle_workers) >= GRIDLOCK_MIN_WORKERS:
            gridlocked.append(
                {
                    "pool": pname,
                    "harness": harness,
                    "idle_workers": sorted(set(idle_workers)),
                    "idle_count": len(set(idle_workers)),
                    "bus_events": matching_bus,
                    "reasons": reasons,
                }
            )
    return gridlocked


def _load_tree_items(cfg: FleetConfig, tree_items: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    if tree_items is not None:
        return [it for it in tree_items if isinstance(it, dict)]
    try:
        raw = _read_text_with_retry(cfg.paths.tree_queue)
        if raw is None:
            return []
        data = json.loads(raw, parse_constant=reject_json_constant)
    except (OSError, ValueError, TypeError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    items = data.get("items")
    if not isinstance(items, list):
        return []
    return [it for it in items if isinstance(it, dict)]


def _note_has_breaks_at(note: dict[str, Any]) -> bool:
    raw_b = note.get("breaks_at")
    if isinstance(raw_b, str) and raw_b.strip():
        return True
    raw_note = note.get("note")
    if isinstance(raw_note, str):
        m = _BREAKS_AT_CLAUSE_RE.search(raw_note)
        if m and m.group(1).strip():
            return True
    return False


def _is_open_cycle_stale(state: dict[str, Any], *, now: float) -> bool:
    if not state.get("latest_cycle_id") or state.get("cycle_closed"):
        return False
    last_ep = _safe_finite_float(state.get("latest_ts_epoch")) or 0.0
    if last_ep <= 0.0:
        return False
    return (now - last_ep) >= (RECON_BUDGET_SEC + WEDGE_STALE_OPEN_GRACE_SEC)


def detect_wedge_triggers(
    cfg: FleetConfig,
    *,
    pool_status: dict[str, Any] | None = None,
    attempt_index: dict[str, Any] | None = None,
    tree_items: list[dict[str, Any]] | None = None,
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Detect automatic pool gridlock and Overseer-nominated wedge targets."""
    from . import claims

    now = _now_epoch(now_epoch)
    gridlock_pools = _detect_gridlock_pools(cfg, pool_status=pool_status, now=now)

    candidates: dict[str, dict[str, Any]] = {}

    def _touch(pid: str) -> dict[str, Any]:
        key = pid.lower()
        ent = candidates.get(key)
        if ent is None:
            ent = {
                "problem_id": pid,
                "reasons": [],
                "open_leaves": None,
                "breaks_at_count": 0,
                "priority_score": 0,
            }
            candidates[key] = ent
        return ent

    for item in _load_tree_items(cfg, tree_items):
        if str(item.get("tier") or "") != "P0_own_partial":
            continue
        open_leaves = item.get("open_leaves")
        if not _is_real_int(open_leaves):
            raw_open_hs = item.get("open_hs")
            if isinstance(raw_open_hs, list):
                open_leaves = len(raw_open_hs)
        if not _is_real_int(open_leaves) or not (1 <= open_leaves <= 2):
            continue
        raw_pid = item.get("rid") or item.get("problem_id") or item.get("problem") or item.get("target") or ""
        clean_pid = _clean_optional_problem_id(raw_pid)
        if not clean_pid:
            continue
        ent = _touch(clean_pid)
        if "p0_own_partial_near_close" not in ent["reasons"]:
            ent["reasons"].append("p0_own_partial_near_close")
        prev_open = ent["open_leaves"]
        if prev_open is None or open_leaves < prev_open:
            ent["open_leaves"] = open_leaves

    idx = attempt_index if attempt_index is not None else claims.load_attempt_notes_index(cfg, now=now)
    exact_breaks: dict[str, tuple[str, int]] = {}
    root_breaks: dict[str, tuple[str, int]] = {}
    if isinstance(idx, dict):
        for raw_pid, raw_ent in idx.items():
            if not isinstance(raw_ent, dict):
                continue
            clean_pid = _clean_optional_problem_id(raw_pid)
            if not clean_pid:
                continue
            notes = raw_ent.get("notes")
            if not isinstance(notes, list):
                continue
            b_count = sum(1 for n in notes if isinstance(n, dict) and _note_has_breaks_at(n))
            if b_count <= 0:
                continue
            ek = clean_pid.lower()
            prev_e = exact_breaks.get(ek)
            exact_breaks[ek] = (prev_e[0] if prev_e else clean_pid, (prev_e[1] if prev_e else 0) + b_count)
            root_pid = _root_problem_id(clean_pid)
            rk = root_pid.lower()
            prev_r = root_breaks.get(rk)
            root_breaks[rk] = (prev_r[0] if prev_r else root_pid, (prev_r[1] if prev_r else 0) + b_count)

    for display_pid, b_count in exact_breaks.values():
        if b_count < 2:
            continue
        ent = _touch(display_pid)
        if "repeated_breaks_at" not in ent["reasons"]:
            ent["reasons"].append("repeated_breaks_at")
        ent["breaks_at_count"] = max(ent["breaks_at_count"], b_count)

    for root_pid, b_count in root_breaks.values():
        if b_count < 2:
            continue
        ent = _touch(root_pid)
        if "repeated_breaks_at" not in ent["reasons"]:
            ent["reasons"].append("repeated_breaks_at")
        ent["breaks_at_count"] = max(ent["breaks_at_count"], b_count)

    nominated: list[dict[str, Any]] = []
    for ent in candidates.values():
        clean_pid = str(ent["problem_id"])
        try:
            dossier = load_wedge_dossier(cfg, clean_pid)
        except ValueError:
            continue
        if (
            dossier["exists"]
            and dossier["latest_cycle_id"]
            and not dossier["cycle_closed"]
            and not _is_open_cycle_stale(dossier, now=now)
        ):
            continue
        last_closed = float(dossier["last_closed_epoch"] or 0.0)
        if last_closed > 0.0 and (now - last_closed) < WEDGE_COOLDOWN_SEC:
            continue
        reasons = sorted(ent["reasons"])
        score = 0
        if "p0_own_partial_near_close" in reasons:
            score += 2
        if "repeated_breaks_at" in reasons:
            score += 1
        ent["reasons"] = reasons
        ent["priority_score"] = score
        nominated.append(ent)

    nominated.sort(
        key=lambda e: (
            -int(e["priority_score"]),
            -int(e["breaks_at_count"]),
            e["open_leaves"] if e["open_leaves"] is not None else 999,
            str(e["problem_id"]).lower(),
        )
    )

    return {
        "gridlock_triggered": bool(gridlock_pools),
        "gridlock_pools": gridlock_pools,
        "nominated_targets": nominated,
    }


def open_wedge_dossier(
    cfg: FleetConfig,
    problem_id: str,
    *,
    trigger_kind: str,
    triggered_by: str,
    workers: list[str],
    reason: str = "",
    allow_paused: bool = False,
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Open a new wedge cycle, assign disjoint recon lenses, and send Step A Maildir briefs."""
    from . import claims

    if not allow_paused:
        halt = claims.halt_state(cfg)
        if halt.get("paused") or halt.get("blocked_external"):
            raise ValueError("Cannot open wedge dossier while fleet is paused or externally blocked.")

    path = wedge_dossier_path(cfg, problem_id)
    clean_pid = validate_problem_id(problem_id)
    norm_trigger = str(trigger_kind or "").strip().lower()
    if norm_trigger not in VALID_TRIGGERS:
        raise ValueError(f"Invalid trigger_kind {trigger_kind!r}; expected one of {VALID_TRIGGERS}.")
    actor = _validate_actor_worker(cfg, triggered_by, allow_overseer=True, field_name="triggered_by")
    dedup_workers = _normalize_worker_list(
        cfg,
        workers,
        min_count=RECON_MIN_WORKERS,
        max_count=RECON_MAX_WORKERS,
    )
    clean_reason = _sanitize_wedge_text(reason, "reason", required=False)
    now = _now_epoch(now_epoch)

    preflight_errors: dict[str, str] = {}
    for w in dedup_workers:
        ok, err = _preflight_maildir_safe(cfg, w)
        if not ok:
            preflight_errors[w] = err
    if len(preflight_errors) == len(dedup_workers):
        first_err = next(iter(preflight_errors.values()))
        raise ValueError(f"Maildir preflight failed for all target workers: {first_err}")

    assignments: list[dict[str, Any]] = []
    for idx, w in enumerate(dedup_workers):
        if idx < len(WEDGE_LENSES):
            assignments.append(
                {"worker": w, "lens": WEDGE_LENSES[idx], "secondary_focus": False}
            )
        else:
            assignments.append(
                {"worker": w, "lens": WEDGE_LENSES[0], "secondary_focus": True}
            )

    _ensure_safe_wedges_dir(cfg)
    lock_path = _dossier_lock_path(path)
    cycle_id = f"wedge_{int(now)}_{secrets.token_hex(4)}"

    with file_lock(lock_path, timeout_sec=_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            raise RuntimeError(f"Timed out acquiring lock for wedge dossier {clean_pid!r}.")
        exists, entries = _parse_dossier_entries(path, use_cache=False)
        state = _summarize_dossier(clean_pid, path, exists, entries, now_epoch=now)
        if (
            state["exists"]
            and state["latest_cycle_id"]
            and not state["cycle_closed"]
            and not _is_open_cycle_stale(state, now=now)
        ):
            raise ValueError(
                f"Wedge dossier for {clean_pid!r} already has open cycle {state['latest_cycle_id']!r}."
            )
        last_closed = float(state["last_closed_epoch"] or 0.0)
        if last_closed > 0.0 and (now - last_closed) < WEDGE_COOLDOWN_SEC:
            remaining = round(WEDGE_COOLDOWN_SEC - (now - last_closed), 1)
            raise ValueError(
                f"Wedge dossier for {clean_pid!r} is in cooldown ({remaining}s remaining)."
            )
        record = {
            "phase": "trigger",
            "problem_id": clean_pid,
            "cycle_id": cycle_id,
            "trigger_kind": norm_trigger,
            "triggered_by": actor,
            "reason": clean_reason,
            "budget_sec": RECON_BUDGET_SEC,
            "assignments": assignments,
            "ts_epoch": round(now, 3),
            "utc": _epoch_to_iso(now),
        }
        _append_dossier_record_locked(path, record)

    reason_line = f"Reason: {clean_reason}\n" if clean_reason else ""
    briefs: list[tuple[str, str]] = []
    for item in assignments:
        w = item["worker"]
        lens = item["lens"]
        sec_note = " (secondary focus)" if item["secondary_focus"] else ""
        msg = (
            f"[WEDGE Step A — Read-Only Recon] problem={clean_pid} cycle={cycle_id}\n"
            f"Assigned lens: {lens}{sec_note}\n"
            f"Budget: ~{RECON_BUDGET_SEC // 60}m ({RECON_BUDGET_SEC}s), strictly read-only (no edits, no submissions).\n"
            f"No live chat room — submit your single 4-field recon report via `lts-fleet wedge recon`:\n"
            f"  lts-fleet wedge recon --problem {clean_pid} --worker {w} --lens {lens} "
            f"--cycle-id {cycle_id} --entry-point \"...\" --why-prior-attempts-broke \"...\" "
            f"--proposed-wedge \"...\" --evidence \"...\"\n"
            f"{reason_line}".rstrip()
        )
        briefs.append((w, msg))
    delivered, failed_workers, delivery_errors = _deliver_briefs_resilient(
        cfg, briefs, sender=actor, preflight_errors=preflight_errors
    )

    result: dict[str, Any] = {
        "ok": True,
        "problem_id": clean_pid,
        "cycle_id": cycle_id,
        "assignments": assignments,
        "dossier_path": str(path),
        "delivered": delivered,
        "failed_workers": failed_workers,
    }
    if delivery_errors:
        result["delivery_errors"] = delivery_errors
    return result


def record_wedge_recon(
    cfg: FleetConfig,
    problem_id: str,
    *,
    worker: str,
    lens: str,
    entry_point: str,
    why_prior_attempts_broke: str,
    proposed_wedge: str,
    evidence: str,
    cycle_id: str = "",
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Append one read-only Step B recon report from an assigned worker within the recon budget."""
    path = wedge_dossier_path(cfg, problem_id)
    clean_pid = validate_problem_id(problem_id)
    norm_worker = _validate_actor_worker(cfg, worker, allow_overseer=False, field_name="worker")
    norm_lens = str(lens or "").strip().lower()
    if norm_lens not in WEDGE_LENSES:
        raise ValueError(f"Invalid lens {lens!r}; expected one of {WEDGE_LENSES}.")
    clean_entry_point = _sanitize_wedge_text(entry_point, "entry_point", required=True)
    clean_why = _sanitize_wedge_text(why_prior_attempts_broke, "why_prior_attempts_broke", required=True)
    clean_wedge = _sanitize_wedge_text(proposed_wedge, "proposed_wedge", required=True)
    clean_evidence = _sanitize_wedge_text(evidence, "evidence", required=True)
    now = _now_epoch(now_epoch)

    _ensure_safe_wedges_dir(cfg)
    lock_path = _dossier_lock_path(path)
    with file_lock(lock_path, timeout_sec=_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            raise RuntimeError(f"Timed out acquiring lock for wedge dossier {clean_pid!r}.")
        exists, entries = _parse_dossier_entries(path, use_cache=False)
        state = _summarize_dossier(clean_pid, path, exists, entries, now_epoch=now)
        active_cycle_id = _require_open_cycle(state, clean_pid, cycle_id)
        if state["synthesis"] is not None:
            raise ValueError(
                f"Wedge cycle {active_cycle_id!r} for {clean_pid!r} already reached synthesis; "
                "only 1 recon round is allowed per cycle."
            )
        trigger_ep = _cycle_trigger_epoch(state, active_cycle_id)
        if trigger_ep is not None and now > (trigger_ep + RECON_BUDGET_SEC):
            raise ValueError(
                f"Recon budget ({RECON_BUDGET_SEC}s) has elapsed for wedge cycle {active_cycle_id!r}."
            )
        assign_map = _trigger_assignment_map({"assignments": state["assignments"]})
        if norm_worker not in assign_map:
            raise ValueError(
                f"Worker {norm_worker!r} is not assigned to wedge cycle {active_cycle_id!r}."
            )
        if assign_map[norm_worker] != norm_lens:
            raise ValueError(
                f"Worker {norm_worker!r} is assigned lens {assign_map[norm_worker]!r}, not {norm_lens!r}."
            )
        if any(
            str(r.get("worker") or "").strip().lower() == norm_worker
            for r in state["recon_entries"]
        ):
            raise ValueError(
                f"Worker {norm_worker!r} already submitted a recon entry for wedge cycle {active_cycle_id!r}."
            )

        record = {
            "phase": "recon",
            "problem_id": clean_pid,
            "cycle_id": active_cycle_id,
            "worker": norm_worker,
            "lens": norm_lens,
            "entry_point": clean_entry_point,
            "why_prior_attempts_broke": clean_why,
            "proposed_wedge": clean_wedge,
            "evidence": clean_evidence,
            "ts_epoch": round(now, 3),
            "utc": _epoch_to_iso(now),
        }
        _append_dossier_record_locked(path, record)
        entry_count = len(state["recon_entries"]) + 1

    return {
        "ok": True,
        "problem_id": clean_pid,
        "cycle_id": active_cycle_id,
        "worker": norm_worker,
        "lens": norm_lens,
        "entry_count": entry_count,
    }


def record_wedge_synthesis(
    cfg: FleetConfig,
    problem_id: str,
    *,
    overseer: str,
    seams: list[dict[str, Any]],
    rationale: str = "",
    cycle_id: str = "",
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Record 1-2 Step C seams and deliver hard-exit-ramp assignments via Maildir inbox."""
    path = wedge_dossier_path(cfg, problem_id)
    clean_pid = validate_problem_id(problem_id)
    norm_overseer = _validate_actor_worker(cfg, overseer, allow_overseer=True, field_name="overseer")
    if not isinstance(seams, list) or not (1 <= len(seams) <= SYNTHESIS_MAX_SEAMS):
        raise ValueError(f"Expected 1 to {SYNTHESIS_MAX_SEAMS} seams.")
    normalized_seams: list[dict[str, str]] = []
    seen_seam_workers: set[str] = set()
    for idx, seam in enumerate(seams):
        if not isinstance(seam, dict):
            raise ValueError(f"seams[{idx}] must be a dict.")
        target = validate_problem_id(seam.get("target"))
        seam_worker = _validate_actor_worker(
            cfg, seam.get("worker"), allow_overseer=False, field_name=f"seams[{idx}].worker"
        )
        if seam_worker in seen_seam_workers:
            raise ValueError(f"Duplicate seam worker {seam_worker!r} in seams.")
        seen_seam_workers.add(seam_worker)
        seam_summary = _sanitize_wedge_text(seam.get("seam_summary"), f"seams[{idx}].seam_summary", required=True)
        action = str(seam.get("action") or "").strip().lower()
        if action not in VALID_ACTIONS:
            raise ValueError(
                f"Invalid action {seam.get('action')!r} in seams[{idx}]; expected one of {VALID_ACTIONS}."
            )
        normalized_seams.append(
            {
                "target": target,
                "worker": seam_worker,
                "action": action,
                "seam_summary": seam_summary,
            }
        )
    clean_rationale = _sanitize_wedge_text(rationale, "rationale", required=False)
    now = _now_epoch(now_epoch)

    preflight_errors: dict[str, str] = {}
    for seam in normalized_seams:
        sw = seam["worker"]
        ok, err = _preflight_maildir_safe(cfg, sw)
        if not ok:
            preflight_errors[sw] = err
    if len(preflight_errors) == len(normalized_seams):
        first_err = next(iter(preflight_errors.values()))
        raise ValueError(f"Maildir preflight failed for all seam workers: {first_err}")

    _ensure_safe_wedges_dir(cfg)
    lock_path = _dossier_lock_path(path)
    with file_lock(lock_path, timeout_sec=_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            raise RuntimeError(f"Timed out acquiring lock for wedge dossier {clean_pid!r}.")
        exists, entries = _parse_dossier_entries(path, use_cache=False)
        state = _summarize_dossier(clean_pid, path, exists, entries, now_epoch=now)
        active_cycle_id = _require_open_cycle(state, clean_pid, cycle_id)
        if state["synthesis"] is not None:
            raise ValueError(
                f"Wedge cycle {active_cycle_id!r} for {clean_pid!r} already has a synthesis record."
            )
        trigger_ep = _cycle_trigger_epoch(state, active_cycle_id)
        budget_elapsed = trigger_ep is not None and (now - trigger_ep) >= RECON_BUDGET_SEC
        assign_map = _trigger_assignment_map({"assignments": state["assignments"]})
        valid_recon_workers = {
            str(r.get("worker") or "").strip().lower()
            for r in state["recon_entries"]
            if str(r.get("worker") or "").strip().lower() in assign_map
            and str(r.get("lens") or "").strip().lower() == assign_map[str(r.get("worker") or "").strip().lower()]
        }
        if assign_map:
            all_reported = set(assign_map.keys()).issubset(valid_recon_workers)
            if not all_reported and not budget_elapsed:
                missing = sorted(set(assign_map.keys()) - valid_recon_workers)
                raise ValueError(
                    f"Wedge cycle {active_cycle_id!r} for {clean_pid!r} is awaiting recon from {missing} "
                    f"(or {RECON_BUDGET_SEC}s elapsed since trigger) before synthesis."
                )
        elif len(valid_recon_workers) < 1 and not budget_elapsed:
            raise ValueError(
                f"Wedge cycle {active_cycle_id!r} for {clean_pid!r} requires recon or {RECON_BUDGET_SEC}s elapsed."
            )
        record = {
            "phase": "synthesis",
            "problem_id": clean_pid,
            "cycle_id": active_cycle_id,
            "overseer": norm_overseer,
            "seams": normalized_seams,
            "rationale": clean_rationale,
            "ts_epoch": round(now, 3),
            "utc": _epoch_to_iso(now),
        }
        _append_dossier_record_locked(path, record)

    rat_line = f"Rationale: {clean_rationale}\n" if clean_rationale else ""
    briefs: list[tuple[str, str]] = []
    for seam in normalized_seams:
        w = seam["worker"]
        msg = (
            f"[WEDGE Step C — Hard Exit Ramp] problem={clean_pid} cycle={active_cycle_id}\n"
            f"Action: {seam['action']} | Target: {seam['target']}\n"
            f"Seam: {seam['seam_summary']}\n"
            f"{rat_line}"
            f"No second recon round and no live chat room. Execute this seam and close with:\n"
            f"  lts-fleet wedge outcome --problem {clean_pid} --worker {w} --cycle-id {active_cycle_id} "
            f"--status <compiled_helper|accepted_reduction|new_barrier> --summary \"...\""
        )
        briefs.append((w, msg))
    delivered, failed_workers, delivery_errors = _deliver_briefs_resilient(
        cfg, briefs, sender=norm_overseer, preflight_errors=preflight_errors
    )

    result: dict[str, Any] = {
        "ok": True,
        "problem_id": clean_pid,
        "cycle_id": active_cycle_id,
        "seams": normalized_seams,
        "delivered": delivered,
        "failed_workers": failed_workers,
    }
    if delivery_errors:
        result["delivery_errors"] = delivery_errors
    return result


def record_wedge_outcome(
    cfg: FleetConfig,
    problem_id: str,
    *,
    worker: str,
    status: str,
    summary: str,
    artifact: str = "",
    breaks_at: str = "",
    salvage: str = "",
    cycle_id: str = "",
    close_cycle: bool = False,
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Record one assigned seam outcome and close the cycle once all seams report (or `close_cycle=True`)."""
    path = wedge_dossier_path(cfg, problem_id)
    clean_pid = validate_problem_id(problem_id)
    norm_worker = _validate_actor_worker(cfg, worker, allow_overseer=bool(close_cycle), field_name="worker")
    norm_status = str(status or "").strip().lower()
    if norm_status not in VALID_OUTCOMES:
        raise ValueError(f"Invalid status {status!r}; expected one of {VALID_OUTCOMES}.")
    clean_summary = _sanitize_wedge_text(summary, "summary", required=True)
    clean_artifact = _sanitize_wedge_text(artifact, "artifact", required=False, max_bytes=512)
    clean_breaks_at = _sanitize_wedge_text(breaks_at, "breaks_at", required=(norm_status == "new_barrier"), max_bytes=512)
    clean_salvage = _sanitize_wedge_text(salvage, "salvage", required=False, max_bytes=1024)
    now = _now_epoch(now_epoch)

    _ensure_safe_wedges_dir(cfg)
    lock_path = _dossier_lock_path(path)
    with file_lock(lock_path, timeout_sec=_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            raise RuntimeError(f"Timed out acquiring lock for wedge dossier {clean_pid!r}.")
        exists, entries = _parse_dossier_entries(path, use_cache=False)
        state = _summarize_dossier(clean_pid, path, exists, entries, now_epoch=now)
        active_cycle_id = _require_open_cycle(state, clean_pid, cycle_id)
        if state["synthesis"] is None:
            raise ValueError(
                f"Wedge cycle {active_cycle_id!r} for {clean_pid!r} requires synthesis before recording outcome."
            )
        seam_workers = _synthesis_seam_workers(state["synthesis"])
        reported_workers = set(state["reported_seam_workers"])
        if not close_cycle:
            if seam_workers and norm_worker not in seam_workers:
                raise ValueError(
                    f"Worker {norm_worker!r} is not assigned to any seam in wedge cycle {active_cycle_id!r} ({seam_workers})."
                )
            if norm_worker in reported_workers:
                raise ValueError(
                    f"Worker {norm_worker!r} already recorded an outcome for wedge cycle {active_cycle_id!r}."
                )

        needs_note = bool(norm_status == "new_barrier" or clean_breaks_at or clean_salvage or clean_artifact)
        attempt_note_written = False
        if needs_note:
            from . import claims

            parts = [f"[wedge:{active_cycle_id}:{norm_status}] {clean_summary}"]
            if clean_breaks_at:
                parts.append(f"breaks_at: {clean_breaks_at}")
            if clean_salvage:
                parts.append(f"salvage: {clean_salvage}")
            if clean_artifact:
                parts.append(f"artifact: {clean_artifact}")
            note_text = _sanitize_wedge_text(" | ".join(parts), "note", required=True, max_bytes=4096)

            call_kwargs: dict[str, Any] = {}
            try:
                params = inspect.signature(claims.add_attempt_note).parameters
            except (TypeError, ValueError):
                params = {}
            has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            if "now" in params or has_var_kw:
                call_kwargs["now"] = now
            if clean_breaks_at and ("breaks_at" in params or has_var_kw):
                call_kwargs["breaks_at"] = clean_breaks_at
            if clean_salvage and ("salvage" in params or has_var_kw):
                call_kwargs["salvage"] = clean_salvage

            try:
                res = claims.add_attempt_note(cfg, clean_pid, norm_worker, note_text, **call_kwargs)
                attempt_note_written = bool(isinstance(res, dict) and res.get("ok"))
            except Exception as exc:
                return {
                    "ok": False,
                    "problem_id": clean_pid,
                    "cycle_id": active_cycle_id,
                    "status": norm_status,
                    "cycle_closed": False,
                    "attempt_note_written": False,
                    "error": f"attempt_note_failed: {sanitize_error_for_client(exc, max_len=160)}",
                }
            if not attempt_note_written:
                return {
                    "ok": False,
                    "problem_id": clean_pid,
                    "cycle_id": active_cycle_id,
                    "status": norm_status,
                    "cycle_closed": False,
                    "attempt_note_written": False,
                    "error": "attempt_note_write_returned_not_ok",
                }

        reported_after = reported_workers | {norm_worker}
        will_close = bool(close_cycle) or (not seam_workers) or set(seam_workers).issubset(reported_after)
        pending_after = [] if will_close else [w for w in seam_workers if w not in reported_after]
        record: dict[str, Any] = {
            "phase": "outcome",
            "problem_id": clean_pid,
            "cycle_id": active_cycle_id,
            "worker": norm_worker,
            "status": norm_status,
            "summary": clean_summary,
            "artifact": clean_artifact,
            "breaks_at": clean_breaks_at,
            "salvage": clean_salvage,
            "force_close": bool(close_cycle),
            "ts_epoch": round(now, 3),
            "utc": _epoch_to_iso(now),
        }
        _append_dossier_record_locked(path, record)

    return {
        "ok": True,
        "problem_id": clean_pid,
        "cycle_id": active_cycle_id,
        "status": norm_status,
        "cycle_closed": will_close,
        "pending_seam_workers": pending_after,
        "attempt_note_written": attempt_note_written,
    }


def list_active_wedges(
    cfg: FleetConfig,
    *,
    include_closed: bool = True,
    max_closed: int | None = None,
) -> list[dict[str, Any]]:
    """List compact summaries for valid non-symlink `.jsonl` dossiers, sorted newest first."""
    if cfg.paths.claims_dir.exists() and is_link_or_junction(cfg.paths.claims_dir):
        return []
    wedges_dir = cfg.paths.wedges_dir
    if not wedges_dir.is_dir() or is_link_or_junction(wedges_dir):
        return []
    by_key: dict[str, dict[str, Any]] = {}
    for fp in sorted(wedges_dir.glob("*.jsonl")):
        if is_link_or_junction(fp) or not fp.is_file():
            continue
        clean_pid = _clean_optional_problem_id(fp.stem)
        if not clean_pid or clean_pid.lower() != fp.stem.lower():
            continue
        try:
            exists, entries = _parse_dossier_entries(fp, use_cache=True)
            if not exists:
                continue
            dossier = _summarize_dossier(clean_pid, fp, exists, entries)
        except ValueError:
            continue
        display_pid = clean_pid
        for e in entries:
            if str(e.get("phase") or "") == "trigger" and isinstance(e.get("problem_id"), str) and e["problem_id"].strip():
                display_pid = e["problem_id"].strip()
        summary = {
            "problem_id": display_pid,
            "path": dossier["path"],
            "latest_cycle_id": dossier["latest_cycle_id"],
            "current_phase": dossier["current_phase"],
            "cycle_closed": dossier["cycle_closed"],
            "recon_count": len(dossier["recon_entries"]),
            "has_synthesis": dossier["synthesis"] is not None,
            "outcome_status": str((dossier["outcome"] or {}).get("status") or ""),
            "pending_seam_workers": list(dossier["pending_seam_workers"]),
            "last_closed_epoch": dossier["last_closed_epoch"],
            "latest_ts_epoch": dossier["latest_ts_epoch"],
            "entry_count": len(dossier["entries"]),
        }
        key = clean_pid.lower()
        prev = by_key.get(key)
        if prev is None or (summary["latest_ts_epoch"], summary["last_closed_epoch"]) > (
            prev["latest_ts_epoch"],
            prev["last_closed_epoch"],
        ):
            by_key[key] = summary

    summaries = sorted(
        by_key.values(),
        key=lambda s: (
            float(s["latest_ts_epoch"]),
            float(s["last_closed_epoch"]),
            str(s["problem_id"]).lower(),
        ),
        reverse=True,
    )
    if not include_closed:
        return [s for s in summaries if not s["cycle_closed"]]
    if max_closed is not None and max_closed >= 0:
        open_items = [s for s in summaries if not s["cycle_closed"]]
        closed_items = [s for s in summaries if s["cycle_closed"]][:max_closed]
        return open_items + closed_items
    return summaries


def prune_closed_wedges(
    cfg: FleetConfig,
    *,
    max_age_hours: float = 168.0,
    keep_recent: int = 20,
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Prune aged closed wedge dossiers while preserving all open cycles and recent closed history."""
    if cfg.paths.claims_dir.exists() and is_link_or_junction(cfg.paths.claims_dir):
        return {"pruned": 0, "kept": 0}
    wedges_dir = cfg.paths.wedges_dir
    if not wedges_dir.is_dir() or is_link_or_junction(wedges_dir):
        return {"pruned": 0, "kept": 0}

    now = _now_epoch(now_epoch)
    min_age_sec = max(WEDGE_COOLDOWN_SEC, float(max_age_hours) * 3600.0)
    keep_n = max(0, int(keep_recent))
    closed_candidates: list[tuple[float, Path]] = []
    kept = 0

    for fp in sorted(wedges_dir.glob("*.jsonl")):
        if is_link_or_junction(fp) or not fp.is_file():
            continue
        clean_pid = _clean_optional_problem_id(fp.stem)
        if not clean_pid:
            continue
        try:
            exists, entries = _parse_dossier_entries(fp, use_cache=True)
            if not exists:
                continue
            dossier = _summarize_dossier(clean_pid, fp, exists, entries, now_epoch=now)
        except ValueError:
            kept += 1
            continue
        if not dossier["cycle_closed"]:
            kept += 1
            continue
        closed_ep = float(dossier["last_closed_epoch"] or dossier["latest_ts_epoch"] or 0.0)
        if closed_ep <= 0.0:
            try:
                closed_ep = fp.stat().st_mtime
            except OSError:
                kept += 1
                continue
        closed_candidates.append((closed_ep, fp))

    closed_candidates.sort(key=lambda pair: pair[0], reverse=True)
    pruned = 0
    for idx, (closed_ep, fp) in enumerate(closed_candidates):
        if idx < keep_n or (now - closed_ep) < min_age_sec:
            kept += 1
            continue
        lock_path = _dossier_lock_path(fp)
        try:
            with file_lock(lock_path, timeout_sec=1.0, nonblocking=True) as have_lock:
                if not have_lock or is_link_or_junction(fp):
                    kept += 1
                    continue
                fp.unlink(missing_ok=True)
                pruned += 1
                with _DOSSIER_CACHE_LOCK:
                    _DOSSIER_CACHE.pop(os.path.normcase(str(fp)), None)
        except (OSError, ValueError):
            kept += 1
    return {"pruned": pruned, "kept": kept}
