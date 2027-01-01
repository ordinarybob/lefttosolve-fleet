"""4-rung systematization ladder and Rule-of-Two mechanical ledger tracking."""
from __future__ import annotations

import copy
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

from .config import (
    CONFIG_FIELD_BOUNDS,
    FleetConfig,
    file_lock,
    is_link_or_junction,
    normalize_worker_id,
    redact_text_secrets,
    replace_with_retry,
)
from .events import log_event, utc_now_iso

VALID_RUNGS: dict[int, str] = {
    1: "one-off nudge",
    2: "SOP/prompt rule",
    3: "mechanical detection/lint/gate",
    4: "prevention by construction",
}
FIX_RUNGS: tuple[int, ...] = (2, 3, 4)
POISON_SENSITIVE_FIX_KINDS: frozenset[str] = frozenset({"cache_fix", "skip_fix", "filter_fix"})
VALID_FIX_KINDS: frozenset[str] = frozenset({"guardrail", *POISON_SENSITIVE_FIX_KINDS})
_RECENT_HARVESTS_LIMIT = 20
_LEDGER_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB active file + .1 backup
_MAX_SUMMARY_CHARS = 2048
_MAX_SMOKE_TEST_CHARS = 2048
_MAX_PATTERN_CHARS = 512
_MAX_IMPACT_CHARS = 128
_MAX_FILE_ENTRY_CHARS = 512
_MAX_FILES_COUNT = 64

_SUMMARY_CACHE_LOCK = threading.Lock()
_SUMMARY_CACHE_MAX = 16
_SUMMARY_CACHE: dict[str, tuple[tuple[Any, ...], dict[str, Any]]] = {}


def normalize_category(category: str) -> str:
    """Normalize a failure/nudge category key to a non-empty lowercase token."""
    raw = str(category or "").strip().lower()
    norm = re.sub(r"[^a-z0-9._-]+", "_", raw).strip("_")
    if not norm:
        raise ValueError("Systematization category cannot be empty.")
    return norm


def _validate_fix_rung(rung: Any) -> int:
    if isinstance(rung, bool) or not isinstance(rung, int) or rung not in FIX_RUNGS:
        raise ValueError(f"Invalid systematization rung {rung!r}: expected one of {FIX_RUNGS}.")
    return rung


def _normalize_fix_kind(kind: Any) -> str:
    raw = str(kind if kind is not None else "guardrail").strip().lower()
    if not raw:
        return "guardrail"
    norm = re.sub(r"[-\s]+", "_", raw)
    if norm not in VALID_FIX_KINDS:
        valid = ", ".join(sorted(VALID_FIX_KINDS))
        raise ValueError(f"Invalid systematization fix kind {kind!r}: expected one of {valid}.")
    return norm


def _sanitize_text(val: Any, max_chars: int) -> str:
    cleaned = str(val or "").strip()
    if not cleaned:
        return ""
    redacted = redact_text_secrets(cleaned)
    if len(redacted) > max_chars:
        return redacted[:max_chars]
    return redacted


def _normalize_files(files: list[str] | tuple[str, ...] | None) -> list[str]:
    if files is None:
        return []
    if isinstance(files, (str, bytes)) or not isinstance(files, (list, tuple)):
        raise ValueError("Systematization files must be a list or tuple of path strings.")
    out: list[str] = []
    for item in files:
        cleaned = _sanitize_text(item, _MAX_FILE_ENTRY_CHARS)
        if cleaned:
            out.append(cleaned)
    if len(out) > _MAX_FILES_COUNT:
        raise ValueError(
            f"Too many systematization file entries ({len(out)} > {_MAX_FILES_COUNT})."
        )
    return out


def _ledger_lock_path(cfg: FleetConfig) -> Path:
    ledger = cfg.paths.systematization_ledger_file
    return ledger.with_name(f".{ledger.name}.lock")


def _ledger_backup_path(ledger: Path) -> Path:
    return ledger.with_name(f"{ledger.name}.1")


def _file_stat_key(path: Path) -> tuple[int, int, int] | None:
    if is_link_or_junction(path):
        return (-1, -1, -1)
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        return None


def _ensure_safe_ledger_path(cfg: FleetConfig) -> None:
    if is_link_or_junction(cfg.paths.claims_dir):
        raise ValueError(f"Refusing to use symlink/junction claims directory: {cfg.paths.claims_dir}")
    ledger = cfg.paths.systematization_ledger_file
    if is_link_or_junction(ledger):
        raise ValueError(f"Refusing to write through symlink/junction ledger file: {ledger}")
    backup = _ledger_backup_path(ledger)
    if is_link_or_junction(backup):
        raise ValueError(f"Refusing to use symlink/junction ledger backup file: {backup}")


def _rotate_ledger_if_needed(ledger: Path, max_bytes: int = _LEDGER_MAX_BYTES) -> None:
    """Rotate `systematization_ledger.jsonl` to `.1` when size reaches `max_bytes` (caller holds lock)."""
    if is_link_or_junction(ledger) or not ledger.is_file():
        return
    try:
        size = ledger.stat().st_size
    except OSError:
        return
    if size < max_bytes:
        return
    backup = _ledger_backup_path(ledger)
    if is_link_or_junction(backup):
        raise ValueError(f"Refusing to rotate through symlink/junction ledger backup file: {backup}")
    try:
        replace_with_retry(ledger, backup)
    except OSError:
        # Windows readers or scanners can briefly block rename; skip rotation rather than dropping the entry.
        pass


def _append_ledger_entry(cfg: FleetConfig, rec: dict[str, Any]) -> None:
    _ensure_safe_ledger_path(cfg)
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    ledger = cfg.paths.systematization_ledger_file
    lock_path = _ledger_lock_path(cfg)
    payload = (json.dumps(rec, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    with file_lock(lock_path, timeout_sec=10.0, poll_sec=0.02) as have_lock:
        if not have_lock:
            raise TimeoutError(f"Timed out acquiring systematization ledger lock {lock_path}")
        _ensure_safe_ledger_path(cfg)
        _rotate_ledger_if_needed(ledger)
        with ledger.open("a+b") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            prefix = b""
            if size > 0:
                f.seek(size - 1, os.SEEK_SET)
                if f.read(1) != b"\n":
                    prefix = b"\n"
                f.seek(0, os.SEEK_END)
            f.write(prefix + payload)
            f.flush()
    cache_key = os.path.normcase(str(ledger))
    with _SUMMARY_CACHE_LOCK:
        _SUMMARY_CACHE.pop(cache_key, None)


def _read_jsonl_dicts(path: Path) -> list[dict[str, Any]]:
    if is_link_or_junction(path) or not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for raw in lines:
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def log_sys_nudge(
    cfg: FleetConfig,
    category: str,
    worker: str,
    summary: str,
) -> dict[str, Any]:
    """Record a Rung 1 one-off nudge against a category in the systematization ledger."""
    norm_cat = normalize_category(category)
    norm_w = normalize_worker_id(worker, allow_empty=True)
    clean_summary = _sanitize_text(summary, _MAX_SUMMARY_CHARS)

    rec: dict[str, Any] = {
        "ts": utc_now_iso(),
        "ts_epoch": round(time.time(), 2),
        "type": "nudge",
        "rung": 1,
        "category": norm_cat,
        "worker": norm_w,
        "summary": clean_summary,
    }

    _append_ledger_entry(cfg, rec)
    log_event(
        cfg,
        "overseer",
        "sys_nudge",
        touch_hb=False,
        category=norm_cat,
        target_worker=norm_w,
    )
    return rec


def log_sys_fix(
    cfg: FleetConfig,
    category: str,
    rung: int,
    files: list[str],
    smoke_test: str,
    *,
    kind: str = "guardrail",
    purged_poisoned_state: bool = False,
    propagated: bool = False,
    summary: str = "",
) -> dict[str, Any]:
    """Record a Rung 2/3/4 systematization fix, enforcing E2E smoke_test evidence for Rung 3/4."""
    norm_cat = normalize_category(category)
    valid_rung = _validate_fix_rung(rung)
    clean_smoke = _sanitize_text(smoke_test, _MAX_SMOKE_TEST_CHARS)

    if valid_rung >= 3 and not clean_smoke:
        raise ValueError(
            "Rung 3/4 systematization fixes require a non-empty smoke_test verification command/result."
        )

    clean_files = _normalize_files(files)
    if not clean_files:
        raise ValueError(
            "Systematization fixes require at least one non-empty path in files."
        )

    clean_kind = _normalize_fix_kind(kind)
    clean_summary = _sanitize_text(summary, _MAX_SUMMARY_CHARS)

    rec: dict[str, Any] = {
        "ts": utc_now_iso(),
        "ts_epoch": round(time.time(), 2),
        "type": "fix",
        "rung": valid_rung,
        "category": norm_cat,
        "kind": clean_kind,
        "files": clean_files,
        "smoke_test": clean_smoke,
        "purged_poisoned_state": bool(purged_poisoned_state),
        "propagated": bool(propagated),
        "summary": clean_summary,
    }

    _append_ledger_entry(cfg, rec)
    log_event(
        cfg,
        "overseer",
        "sys_fix",
        touch_hb=False,
        category=norm_cat,
        rung=valid_rung,
    )
    return rec


_REDUCTION_REF_RE = re.compile(r"\b([A-Za-z0-9_.-]+\.R\d+)\b")


def _find_unclosed_reduction_refs(cfg: FleetConfig, texts: list[str]) -> list[str]:
    """Return any fleet-authored unclosed reduction IDs referenced by harvest text/files."""
    cand_rids: list[str] = []
    seen: set[str] = set()
    for txt in texts:
        if not txt:
            continue
        for raw_rid in _REDUCTION_REF_RE.findall(str(txt)):
            rid = raw_rid.strip()
            if rid and rid not in seen:
                seen.add(rid)
                cand_rids.append(rid)
    if not cand_rids:
        return []

    from . import overseer, profile_sync

    own_declared = profile_sync._collect_own_reduction_declared_hs(cfg)
    if not own_declared:
        return []
    matched = [rid for rid in cand_rids if rid in own_declared]
    if not matched:
        return []

    verified_solves = overseer._collect_verified_solves(cfg, [])
    proved_ids: set[str] = set()
    our_hs_by_rid: dict[str, set[str]] = {}
    for s in verified_solves:
        if not isinstance(s, dict):
            continue
        pid = overseer.clean_problem_id(str(s.get("id") or ""))
        if not pid or pid.startswith(("receipt:", "event:", "atomic:")):
            continue
        proved_ids.add(pid)
        m = profile_sync._STEP_LEAF_ID_RE.match(pid)
        if m:
            our_hs_by_rid.setdefault(m.group(1), set()).add(m.group(2))

    proofs_dir = cfg.paths.oma_root / "proofs"
    has_proofs_dir = proofs_dir.is_dir() and not is_link_or_junction(proofs_dir)
    children_by_leaf = profile_sync._build_reduction_children_index(own_declared)
    closed_memo: dict[str, bool | None] = {}
    bad: list[str] = []
    for rid in matched:
        closed_state = profile_sync._is_own_reduction_closed(
            rid,
            own_declared,
            proved_ids,
            proofs_dir,
            has_proofs_dir,
            closed_memo,
            set(),
            children_by_leaf,
        )
        if closed_state is False or (closed_state is None and len(our_hs_by_rid.get(rid, set())) < 2):
            bad.append(rid)
    return bad


def log_sys_harvest(
    cfg: FleetConfig,
    source_worker: str,
    pattern: str,
    rung: int,
    files: list[str],
    smoke_test: str = "",
    *,
    propagated: bool = False,
    impact_solves_per_hr: str = "",
    summary: str = "",
) -> dict[str, Any]:
    """Record a harvested top-worker pattern systematized at Rung 2/3/4."""
    norm_w = normalize_worker_id(source_worker, allow_empty=True)
    clean_pattern = _sanitize_text(pattern, _MAX_PATTERN_CHARS)
    if not clean_pattern:
        raise ValueError("Systematization harvest pattern cannot be empty.")
    valid_rung = _validate_fix_rung(rung)
    clean_smoke = _sanitize_text(smoke_test, _MAX_SMOKE_TEST_CHARS)

    if valid_rung >= 3 and not clean_smoke:
        raise ValueError(
            "Rung 3/4 systematization harvests require a non-empty smoke_test verification command/result."
        )

    clean_files = _normalize_files(files)
    if not clean_files:
        raise ValueError(
            "Systematization harvests require at least one non-empty path in files."
        )

    bad_rids = _find_unclosed_reduction_refs(cfg, [clean_pattern, clean_smoke, summary, *clean_files])
    if bad_rids:
        raise ValueError(
            f"Refusing to harvest pattern from unclosed partial reduction(s) [{', '.join(bad_rids)}]: "
            "only closed proofs or verified reusable tactics may be harvested into LOCAL_PATTERNS.md."
        )

    rec: dict[str, Any] = {
        "ts": utc_now_iso(),
        "ts_epoch": round(time.time(), 2),
        "type": "harvest",
        "rung": valid_rung,
        "source_worker": norm_w,
        "pattern": clean_pattern,
        "files": clean_files,
        "smoke_test": clean_smoke,
        "propagated": bool(propagated),
        "impact_solves_per_hr": _sanitize_text(impact_solves_per_hr, _MAX_IMPACT_CHARS),
        "summary": _sanitize_text(summary, _MAX_SUMMARY_CHARS),
    }

    _append_ledger_entry(cfg, rec)
    log_event(
        cfg,
        "overseer",
        "sys_harvest",
        touch_hb=False,
        source_worker=norm_w,
        pattern=clean_pattern,
        rung=valid_rung,
    )
    return rec


def _read_ledger_unlocked(ledger: Path, backup: Path) -> list[dict[str, Any]]:
    return _read_jsonl_dicts(backup) + _read_jsonl_dicts(ledger)


def read_ledger(cfg: FleetConfig) -> list[dict[str, Any]]:
    """Safely parse `systematization_ledger.jsonl` (and rotated `.1` backup), skipping blank or corrupt lines."""
    if is_link_or_junction(cfg.paths.claims_dir) or not cfg.paths.claims_dir.is_dir():
        return []
    ledger = cfg.paths.systematization_ledger_file
    backup = _ledger_backup_path(ledger)
    if is_link_or_junction(ledger) or is_link_or_junction(backup):
        return []
    if not ledger.is_file() and not backup.is_file():
        return []
    lock_path = _ledger_lock_path(cfg)
    if is_link_or_junction(lock_path):
        return _read_ledger_unlocked(ledger, backup)
    try:
        with file_lock(lock_path, timeout_sec=5.0, poll_sec=0.02) as have_lock:
            if not have_lock:
                raise TimeoutError(f"Timed out acquiring systematization ledger lock {lock_path}")
            return _read_ledger_unlocked(ledger, backup)
    except TimeoutError:
        raise
    except OSError:
        return _read_ledger_unlocked(ledger, backup)


def _entry_has_files(entry: dict[str, Any]) -> bool:
    raw_files = entry.get("files")
    return isinstance(raw_files, list) and any(str(item or "").strip() for item in raw_files)


def _clone_flat_record(rec: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in rec.items():
        if isinstance(v, list):
            if all(not isinstance(it, (dict, list, set)) for it in v):
                out[k] = list(v)
            else:
                out[k] = copy.deepcopy(v)
        elif isinstance(v, (dict, set)):
            out[k] = copy.deepcopy(v)
        else:
            out[k] = v
    return out


def _clone_summary(summary: dict[str, Any]) -> dict[str, Any]:
    return {
        "entries_count": summary["entries_count"],
        "total_nudges": summary["total_nudges"],
        "total_fixes": summary["total_fixes"],
        "total_harvests": summary["total_harvests"],
        "fixes_by_rung": dict(summary["fixes_by_rung"]),
        "fixed_categories": list(summary["fixed_categories"]),
        "unsystematized_repeats": [dict(r) for r in summary["unsystematized_repeats"]],
        "incomplete_fixes": [_clone_flat_record(it) for it in summary["incomplete_fixes"]],
        "recent_harvests": [_clone_flat_record(it) for it in summary["recent_harvests"]],
    }


def summarize_ledger(cfg: FleetConfig) -> dict[str, Any]:
    """Summarize ledger entries, Rule-of-Two repeat offenders, incomplete Rung 3/4 fixes, and harvests."""
    min_threshold = int(CONFIG_FIELD_BOUNDS["overseer"]["repeat_nudge_threshold"]["min"])
    default_threshold = int(CONFIG_FIELD_BOUNDS["overseer"]["repeat_nudge_threshold"]["default"])
    ov = cfg.data.get("overseer", {}) if isinstance(cfg.data.get("overseer"), dict) else {}
    try:
        raw_threshold = int(ov.get("repeat_nudge_threshold", default_threshold))
    except (TypeError, ValueError):
        raw_threshold = default_threshold
    threshold = max(min_threshold, raw_threshold)

    claims_is_link = is_link_or_junction(cfg.paths.claims_dir)
    ledger = cfg.paths.systematization_ledger_file
    backup = _ledger_backup_path(ledger)
    cache_key = os.path.normcase(str(ledger))
    stat_sig = (claims_is_link, _file_stat_key(ledger), _file_stat_key(backup), threshold)
    with _SUMMARY_CACHE_LOCK:
        cached = _SUMMARY_CACHE.get(cache_key)
        if cached is not None and cached[0] == stat_sig:
            return _clone_summary(cached[1])

    entries = read_ledger(cfg)
    total_nudges = 0
    total_fixes = 0
    total_harvests = 0
    fixes_by_rung: dict[str, int] = {"2": 0, "3": 0, "4": 0}
    categories: dict[str, dict[str, Any]] = {}
    incomplete_items: dict[str | int, dict[str, Any]] = {}
    unkeyed_seq = 0
    harvests: list[dict[str, Any]] = []

    def _cat_state(cat: str) -> dict[str, Any]:
        st = categories.get(cat)
        if st is None:
            st = {
                "category": cat,
                "nudge_count_since_fix": 0,
                "total_nudges": 0,
                "highest_rung_fix": 0,
                "last_nudge_ts": "",
                "last_fix_ts": "",
            }
            categories[cat] = st
        return st

    for entry in entries:
        etype = str(entry.get("type") or "").strip().lower()
        raw_cat = str(entry.get("category") or "").strip().lower()
        cat = re.sub(r"[^a-z0-9._-]+", "_", raw_cat).strip("_") if raw_cat else ""

        if etype == "nudge":
            total_nudges += 1
            if cat:
                st = _cat_state(cat)
                st["total_nudges"] += 1
                st["nudge_count_since_fix"] += 1
                st["last_nudge_ts"] = str(entry.get("ts") or "")

        elif etype == "fix":
            total_fixes += 1
            raw_rung = entry.get("rung")
            rung = raw_rung if (isinstance(raw_rung, int) and not isinstance(raw_rung, bool)) else 0
            if rung in FIX_RUNGS:
                fixes_by_rung[str(rung)] += 1

            reasons: list[str] = []
            if rung >= 3:
                smoke = str(entry.get("smoke_test") or "").strip()
                raw_kind = str(entry.get("kind") or "guardrail").strip().lower()
                kind = re.sub(r"[-\s]+", "_", raw_kind) or "guardrail"
                purged = bool(entry.get("purged_poisoned_state", False))
                if not smoke:
                    reasons.append("missing_smoke_test")
                if not _entry_has_files(entry):
                    reasons.append("missing_files")
                if kind in POISON_SENSITIVE_FIX_KINDS and not purged:
                    reasons.append("missing_purged_poisoned_state")

            fix_key = f"fix:{cat}" if cat else ""
            if cat:
                st = _cat_state(cat)
                st["last_fix_ts"] = str(entry.get("ts") or "")
                if rung in FIX_RUNGS and not reasons and rung > st["highest_rung_fix"]:
                    st["highest_rung_fix"] = rung
                if rung >= 3 and not reasons:
                    st["nudge_count_since_fix"] = 0

            if rung >= 3:
                if reasons:
                    flagged = dict(entry)
                    flagged["incomplete_reasons"] = reasons
                    if fix_key:
                        incomplete_items.pop(fix_key, None)
                        incomplete_items[fix_key] = flagged
                    else:
                        unkeyed_seq += 1
                        incomplete_items[unkeyed_seq] = flagged
                elif fix_key:
                    incomplete_items.pop(fix_key, None)

        elif etype == "harvest":
            total_harvests += 1
            raw_rung = entry.get("rung")
            rung = raw_rung if (isinstance(raw_rung, int) and not isinstance(raw_rung, bool)) else 0
            raw_pattern = str(entry.get("pattern") or "").strip().lower()
            pat_key = re.sub(r"[^a-z0-9._-]+", "_", raw_pattern).strip("_") if raw_pattern else ""
            harvest_key = f"harvest:{pat_key}" if pat_key else ""

            reasons = []
            if rung >= 3:
                smoke = str(entry.get("smoke_test") or "").strip()
                if not smoke:
                    reasons.append("missing_smoke_test")
                if not _entry_has_files(entry):
                    reasons.append("missing_files")
                if reasons:
                    flagged = dict(entry)
                    flagged["incomplete_reasons"] = reasons
                    if harvest_key:
                        incomplete_items.pop(harvest_key, None)
                        incomplete_items[harvest_key] = flagged
                    else:
                        unkeyed_seq += 1
                        incomplete_items[unkeyed_seq] = flagged
                elif harvest_key:
                    incomplete_items.pop(harvest_key, None)

            if not reasons:
                harvests.append(entry)

    incomplete_fixes = list(incomplete_items.values())
    fixed_categories = sorted(cat for cat, st in categories.items() if int(st["highest_rung_fix"]) >= 3)
    unsystematized_repeats: list[dict[str, Any]] = []
    for st in categories.values():
        open_nudges = int(st["nudge_count_since_fix"])
        if open_nudges >= threshold:
            unsystematized_repeats.append(
                {
                    "category": st["category"],
                    "open_nudges": open_nudges,
                    "total_nudges": int(st["total_nudges"]),
                    "highest_rung_fix": int(st["highest_rung_fix"]),
                    "last_nudge_ts": str(st["last_nudge_ts"]),
                }
            )

    unsystematized_repeats.sort(
        key=lambda item: (-item["open_nudges"], -item["total_nudges"], item["category"])
    )

    recent_harvests = list(reversed(harvests[-_RECENT_HARVESTS_LIMIT:]))

    result: dict[str, Any] = {
        "entries_count": len(entries),
        "total_nudges": total_nudges,
        "total_fixes": total_fixes,
        "total_harvests": total_harvests,
        "fixes_by_rung": fixes_by_rung,
        "fixed_categories": fixed_categories,
        "unsystematized_repeats": unsystematized_repeats,
        "incomplete_fixes": incomplete_fixes,
        "recent_harvests": recent_harvests,
    }
    post_stat_sig = (is_link_or_junction(cfg.paths.claims_dir), _file_stat_key(ledger), _file_stat_key(backup), threshold)
    if post_stat_sig == stat_sig:
        with _SUMMARY_CACHE_LOCK:
            if len(_SUMMARY_CACHE) >= _SUMMARY_CACHE_MAX and cache_key not in _SUMMARY_CACHE:
                _SUMMARY_CACHE.pop(next(iter(_SUMMARY_CACHE)))
            _SUMMARY_CACHE[cache_key] = (post_stat_sig, _clone_summary(result))
    return result
