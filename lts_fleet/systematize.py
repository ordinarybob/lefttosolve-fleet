"""4-rung systematization ladder and Rule-of-Two mechanical ledger tracking."""
from __future__ import annotations

import json
import re
import time
from typing import Any

from .config import FleetConfig, is_link_or_junction, normalize_worker_id
from .events import append_jsonl, log_event, utc_now_iso

VALID_RUNGS: dict[int, str] = {
    1: "one-off nudge",
    2: "SOP/prompt rule",
    3: "mechanical detection/lint/gate",
    4: "prevention by construction",
}
FIX_RUNGS: tuple[int, ...] = (2, 3, 4)
POISON_SENSITIVE_FIX_KINDS: frozenset[str] = frozenset({"cache_fix", "skip_fix", "filter_fix"})
_RECENT_HARVESTS_LIMIT = 20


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


def _normalize_files(files: list[str] | tuple[str, ...] | None) -> list[str]:
    if files is None:
        return []
    out: list[str] = []
    for item in files:
        cleaned = str(item or "").strip()
        if cleaned:
            out.append(cleaned)
    return out


def _ensure_safe_ledger_path(cfg: FleetConfig) -> None:
    if cfg.paths.claims_dir.exists() and is_link_or_junction(cfg.paths.claims_dir):
        raise ValueError(f"Refusing to use symlink/junction claims directory: {cfg.paths.claims_dir}")
    ledger = cfg.paths.systematization_ledger_file
    if ledger.exists() and is_link_or_junction(ledger):
        raise ValueError(f"Refusing to write through symlink/junction ledger file: {ledger}")


def log_sys_nudge(
    cfg: FleetConfig,
    category: str,
    worker: str,
    summary: str,
) -> dict[str, Any]:
    """Record a Rung 1 one-off nudge against a category in the systematization ledger."""
    norm_cat = normalize_category(category)
    norm_w = normalize_worker_id(worker, allow_empty=True)
    clean_summary = str(summary or "").strip()

    rec: dict[str, Any] = {
        "ts": utc_now_iso(),
        "ts_epoch": round(time.time(), 2),
        "type": "nudge",
        "rung": 1,
        "category": norm_cat,
        "worker": norm_w,
        "summary": clean_summary,
    }

    _ensure_safe_ledger_path(cfg)
    cfg.paths.ensure_runtime_dirs()
    append_jsonl(cfg.paths.systematization_ledger_file, rec)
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
    """Record a Rung 2/3/4 systematization fix, enforcing E2E smoke-test evidence for Rung 3/4."""
    norm_cat = normalize_category(category)
    valid_rung = _validate_fix_rung(rung)
    clean_smoke = str(smoke_test or "").strip()

    if valid_rung >= 3 and not clean_smoke:
        raise ValueError(
            "Rung 3/4 systematization fixes require a non-empty --smoke-test verification command/result."
        )

    clean_files = _normalize_files(files)
    clean_kind = str(kind or "guardrail").strip().lower() or "guardrail"
    clean_summary = str(summary or "").strip()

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

    _ensure_safe_ledger_path(cfg)
    cfg.paths.ensure_runtime_dirs()
    append_jsonl(cfg.paths.systematization_ledger_file, rec)
    log_event(
        cfg,
        "overseer",
        "sys_fix",
        touch_hb=False,
        category=norm_cat,
        rung=valid_rung,
    )
    return rec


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
    clean_pattern = str(pattern or "").strip()
    if not clean_pattern:
        raise ValueError("Systematization harvest pattern cannot be empty.")
    valid_rung = _validate_fix_rung(rung)
    clean_smoke = str(smoke_test or "").strip()

    if valid_rung >= 3 and not clean_smoke:
        raise ValueError(
            "Rung 3/4 systematization harvests require a non-empty --smoke-test verification command/result."
        )

    clean_files = _normalize_files(files)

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
        "impact_solves_per_hr": str(impact_solves_per_hr or "").strip(),
        "summary": str(summary or "").strip(),
    }

    _ensure_safe_ledger_path(cfg)
    cfg.paths.ensure_runtime_dirs()
    append_jsonl(cfg.paths.systematization_ledger_file, rec)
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


def read_ledger(cfg: FleetConfig) -> list[dict[str, Any]]:
    """Safely parse `systematization_ledger.jsonl`, skipping blank or corrupt lines."""
    path = cfg.paths.systematization_ledger_file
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


def summarize_ledger(cfg: FleetConfig) -> dict[str, Any]:
    """Summarize ledger entries, Rule-of-Two repeat offenders, incomplete Rung 3/4 fixes, and harvests."""
    ov = cfg.data.get("overseer", {}) if isinstance(cfg.data.get("overseer"), dict) else {}
    try:
        raw_threshold = int(ov.get("repeat_nudge_threshold", 2))
    except (TypeError, ValueError):
        raw_threshold = 2
    threshold = max(2, raw_threshold)

    entries = read_ledger(cfg)
    total_nudges = 0
    total_fixes = 0
    total_harvests = 0
    fixes_by_rung: dict[str, int] = {"2": 0, "3": 0, "4": 0}
    categories: dict[str, dict[str, Any]] = {}
    incomplete_fixes: list[dict[str, Any]] = []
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

            if cat:
                st = _cat_state(cat)
                if rung > st["highest_rung_fix"]:
                    st["highest_rung_fix"] = rung
                st["last_fix_ts"] = str(entry.get("ts") or "")
                if rung >= 3:
                    st["nudge_count_since_fix"] = 0

            if rung >= 3:
                smoke = str(entry.get("smoke_test") or "").strip()
                kind = str(entry.get("kind") or "guardrail").strip().lower()
                purged = bool(entry.get("purged_poisoned_state", False))
                reasons: list[str] = []
                if not smoke:
                    reasons.append("missing_smoke_test")
                if kind in POISON_SENSITIVE_FIX_KINDS and not purged:
                    reasons.append("missing_purged_poisoned_state")
                if reasons:
                    flagged = dict(entry)
                    flagged["incomplete_reasons"] = reasons
                    incomplete_fixes.append(flagged)

        elif etype == "harvest":
            total_harvests += 1
            harvests.append(entry)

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

    return {
        "entries_count": len(entries),
        "total_nudges": total_nudges,
        "total_fixes": total_fixes,
        "total_harvests": total_harvests,
        "fixes_by_rung": fixes_by_rung,
        "unsystematized_repeats": unsystematized_repeats,
        "incomplete_fixes": incomplete_fixes,
        "recent_harvests": recent_harvests,
    }
