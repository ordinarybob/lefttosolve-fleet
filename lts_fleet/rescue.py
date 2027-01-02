"""Structured partial-work rescue storage, Lean progress analysis, and lifecycle management."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import (
    DEFAULT_MAX_PROOF_BYTES,
    FleetConfig,
    SAFE_PROBLEM_ID_RE,
    WIN_RESERVED_DEVICE_NAMES,
    atomic_write_bytes,
    atomic_write_text,
    ensure_contained_path,
    file_lock,
    is_link_or_junction,
    is_unc_or_network_path,
    normalize_worker_id,
    validate_problem_id,
)
from .events import log_event, utc_now_iso
from .lean_syntax import mask_lean_string_literals, strip_lean_comments

_DEFAULT_MAX_PROOF_BYTES = DEFAULT_MAX_PROOF_BYTES
_DEFAULT_CLAIM_STALE_MINUTES = 60.0
_MAX_DIAGNOSTIC_LINES = 40
_MAX_DIAGNOSTIC_BYTES = 8192
_MAX_ATTEMPTED_NOTES_BYTES = 4096
_MAX_OPEN_RESCUES = 150
_DEFAULT_RESCUE_PRUNE_HOURS = 36.0
_ROOT_FROM_RESCUE_RE = re.compile(r"\.R\d+.*$")
_CATALOG_KIND_CACHE_LOCK = threading.Lock()
_CATALOG_KIND_CACHE: dict[str, tuple[tuple[int, int], dict[str, str]]] = {}


def _lookup_root_catalog_kind(cfg: FleetConfig, problem_id: str) -> str:
    """Return lowercase `catalog.json` kind for `problem_id`'s root (fail-open empty string)."""
    root_id = _ROOT_FROM_RESCUE_RE.sub("", str(problem_id or "").strip())
    if not root_id:
        return ""
    cat_path = cfg.paths.oma_root / "data" / "catalog.json"
    if not cat_path.is_file() or is_link_or_junction(cat_path):
        return ""
    try:
        st = cat_path.stat()
    except OSError:
        return ""
    ckey = os.path.normcase(str(cat_path))
    sig = (int(st.st_mtime_ns), int(st.st_size))
    with _CATALOG_KIND_CACHE_LOCK:
        cached = _CATALOG_KIND_CACHE.get(ckey)
        if cached is not None and cached[0] == sig:
            kind_map = cached[1]
        else:
            kind_map = {}
            try:
                raw = json.loads(cat_path.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                raw = {}
            probs = raw.get("problems") if isinstance(raw, dict) else None
            if isinstance(probs, list):
                for entry in probs:
                    if not isinstance(entry, dict):
                        continue
                    eid = str(entry.get("id") or entry.get("problem_id") or "").strip()
                    ekind = str(entry.get("kind") or "").strip().lower()
                    if eid and ekind:
                        kind_map[eid] = ekind
                        kind_map[eid.lower()] = ekind
            _CATALOG_KIND_CACHE[ckey] = (sig, kind_map)
    return kind_map.get(root_id) or kind_map.get(root_id.lower()) or ""


def _root_has_closed_rescue(rescue_dir: Path, root_id: str) -> bool:
    """Return True if any solved rescue bundle exists under `root_id` in `closed/`."""
    closed_dir = _closed_rescue_dir(rescue_dir, create=False)
    if closed_dir is None or not root_id:
        return False
    prefix = f"{root_id}.R"
    try:
        with os.scandir(closed_dir) as it:
            for entry in it:
                if not entry.name.endswith(".json"):
                    continue
                stem = entry.name[:-5]
                if stem != root_id and not stem.startswith(prefix):
                    continue
                obj = _read_json_dict(Path(entry.path), skip_path_checks=True)
                if obj and str(obj.get("status") or "").strip().lower() == "solved":
                    return True
    except OSError:
        return False
    return False


def _live_open_rescues_unlocked(
    rescue_dir: Path,
    closed_resolved_map: dict[str, float],
) -> list[tuple[str, Path, dict[str, Any]]]:
    """Return `(safe_id, json_path, meta)` for live open/claimed rescue bundles."""
    live: list[tuple[str, Path, dict[str, Any]]] = []
    try:
        with os.scandir(rescue_dir) as it:
            for entry in it:
                if not entry.name.endswith(".json"):
                    continue
                jp = Path(entry.path)
                if is_link_or_junction(jp):
                    continue
                try:
                    sid = _validate_problem_id(jp.stem)
                except ValueError:
                    continue
                meta = _read_json_dict(jp, skip_path_checks=True)
                if meta is None:
                    continue
                if str(meta.get("status") or "open").strip().lower() not in _OPEN_STATUSES:
                    continue
                if _is_superseded_by_closed(meta, closed_resolved_map.get(sid)):
                    continue
                live.append((sid, jp, meta))
    except OSError:
        return []
    return live


def _bundle_proven_helper_count(meta: dict[str, Any] | None) -> int:
    """Return non-negative `analysis.proven_helper_count` from rescue metadata."""
    if not isinstance(meta, dict):
        return 0
    analysis = meta.get("analysis")
    if not isinstance(analysis, dict):
        return 0
    return _safe_nonneg_int(analysis.get("proven_helper_count"))


def _count_live_rescue_jsons_unlocked(rescue_dir: Path) -> int:
    """Count `.json` files across `rescue/` and `rescue/closed/` matching `step_back_critic._count_totals`."""
    total = 0
    scan_dirs: list[Path] = [rescue_dir]
    try:
        closed_dir = _closed_rescue_dir(rescue_dir, create=False)
    except ValueError:
        closed_dir = None
    if closed_dir is not None:
        scan_dirs.append(closed_dir)
    for rdir in scan_dirs:
        if rdir.is_dir() and not is_link_or_junction(rdir):
            try:
                with os.scandir(rdir) as it:
                    total += sum(1 for e in it if e.name.endswith(".json"))
            except OSError:
                pass
    return total


def _record_critic_rescue_counter(
    cfg: FleetConfig,
    *,
    rescues_delta: int = 0,
    min_rescues_total: int | None = None,
) -> None:
    """Best-effort monotonic update of Blind Critic rescue counters in `overseer_state.json`."""
    try:
        from . import overseer as _overseer_mod

        _overseer_mod.increment_critic_counters(
            cfg,
            rescues_delta=rescues_delta,
            min_rescues_total=min_rescues_total,
        )
    except Exception:
        pass


def _write_rescue_salvage_note(
    cfg: FleetConfig,
    problem_id: str,
    meta: dict[str, Any],
    *,
    action: str,
    reason: str,
) -> None:
    """Write a compact zero-cooldown (`count_attempt=False`) salvage note when removing a helper-bearing rescue."""
    helpers = _bundle_proven_helper_count(meta)
    if helpers < 1:
        return
    try:
        from . import claims as _claims_mod

        analysis = meta.get("analysis") if isinstance(meta.get("analysis"), dict) else {}
        sorries = _safe_nonneg_int(analysis.get("sorry_count"))
        src_worker = str(meta.get("source_worker") or "").strip()
        orig_notes = str(meta.get("attempted_notes") or "").strip()
        note_text = (
            f"[rescue-{action}] Removed rescue ({reason}) had {helpers} proven helper(s), "
            f"{sorries} sorry(s) from worker {src_worker or 'unknown'}."
        )
        salvage_parts = [f"{helpers} proven helper(s) previously saved by {src_worker or 'unknown'}"]
        if orig_notes:
            salvage_parts.append(orig_notes[:300])
        salvage_text = "; ".join(salvage_parts)
        _claims_mod.add_attempt_note(
            cfg,
            problem_id,
            src_worker or "fleet",
            note_text,
            cooldown_sec=0.0,
            salvage=salvage_text,
            count_attempt=False,
        )
    except Exception:
        pass


def _objectively_skipped_or_solved_ids(cfg: FleetConfig, safe_ids: list[str]) -> set[str]:
    """Return subset of `safe_ids` whose target/ancestor/twin is in `skip_targets.jsonl` or merged upstream."""
    if not safe_ids:
        return set()
    from . import claims as _claims_mod

    out: set[str] = set()
    try:
        twins_map = _claims_mod.load_twins_map(cfg.paths.oma_root)
    except Exception:
        twins_map = {}
    try:
        skip_idx = _claims_mod.load_skip_index(cfg)
    except Exception:
        skip_idx = ({}, {})
    for sid in safe_ids:
        try:
            if _claims_mod.is_problem_skipped(cfg, sid, skip_index=skip_idx, twins_map=twins_map) is not None:
                out.add(sid)
        except Exception:
            continue
    remaining = [sid for sid in safe_ids if sid not in out]
    if remaining:
        try:
            merged = _claims_mod.check_local_upstream_merged_many(cfg, remaining, twins_map=twins_map)
            if isinstance(merged, dict):
                rem_set = set(remaining)
                out.update(k for k in merged if k in rem_set)
        except Exception:
            pass
    return out


def _is_rescue_actively_claimed_or_locked(
    cfg: FleetConfig,
    safe_id: str,
    meta: dict[str, Any] | None,
    *,
    stale_sec: float,
    now_ts: float,
) -> bool:
    """Return True if `safe_id` has a live claim lock or a fresh non-expired rescue claim."""
    if _has_active_claim_lock(cfg, safe_id, stale_sec=stale_sec, now_ts=now_ts):
        return True
    if isinstance(meta, dict) and str(meta.get("status") or "open").strip().lower() == "claimed":
        claimed_ts = _parse_claimed_epoch(meta)
        if claimed_ts is not None and (now_ts - claimed_ts) < stale_sec:
            return True
    return False


def _rank_eviction_candidates(
    cfg: FleetConfig,
    live_open: list[tuple[str, Path, dict[str, Any]]],
    *,
    stale_sec: float,
    now_ts: float,
    exclude_id: str = "",
) -> list[tuple[tuple[int, int, int, int, float, str], str, Path, dict[str, Any]]]:
    """Shared cap-eviction ordering helper for `create_rescue_bundle` and `enforce_rescue_cap`.

    Orders unlocked eviction candidates strictly by:
      1. objectively skipped/solved first (`0` vs `1`)
      2. 0-helper bundles before any helper-bearing bundle (`0` vs `1`), regardless of depth
      3. deeper reduction depth first (`-reduction_depth`)
      4. fewer proven helpers first (`proven_helper_count`)
      5. oldest `updated_epoch` first
      6. `safe_id`
    """
    from . import claims as _claims_mod

    unlocked: list[tuple[str, Path, dict[str, Any]]] = []
    for sid, jp, meta in live_open:
        if exclude_id and sid == exclude_id:
            continue
        if _is_rescue_actively_claimed_or_locked(cfg, sid, meta, stale_sec=stale_sec, now_ts=now_ts):
            continue
        unlocked.append((sid, jp, meta))

    if not unlocked:
        return []

    obj_defect_ids = _objectively_skipped_or_solved_ids(cfg, [sid for sid, _jp, _m in unlocked])
    ranked: list[tuple[tuple[int, int, int, int, float, str], str, Path, dict[str, Any]]] = []
    for sid, jp, meta in unlocked:
        is_obj_bad = sid in obj_defect_ids
        helpers = _bundle_proven_helper_count(meta)
        depth = _claims_mod.reduction_depth(sid)
        sort_key = (
            0 if is_obj_bad else 1,
            0 if helpers == 0 else 1,
            -depth,
            helpers,
            _bundle_updated_epoch(meta),
            sid,
        )
        ranked.append((sort_key, sid, jp, meta))
    ranked.sort(key=lambda item: item[0])
    return ranked


def _unlink_rescue_pair_unlocked(
    rescue_dir: Path,
    rescue_dir_resolved: Path,
    safe_id: str,
    json_path: Path,
    meta: dict[str, Any] | None,
) -> None:
    lean_candidates: list[Path] = [rescue_dir / f"{safe_id}.lean"]
    if meta is not None:
        resolved_lean = _resolve_bundle_lean_path(
            rescue_dir, meta, json_path.stem, rescue_dir_resolved=rescue_dir_resolved
        )
        if resolved_lean is not None and resolved_lean not in lean_candidates:
            lean_candidates.append(resolved_lean)
    for lean_fp in lean_candidates:
        if (
            not is_unc_or_network_path(lean_fp)
            and not is_link_or_junction(lean_fp)
            and _contained_in_dir(lean_fp, rescue_dir, parent_resolved=rescue_dir_resolved)
            and lean_fp.exists()
        ):
            try:
                lean_fp.unlink(missing_ok=True)
            except OSError:
                pass
    try:
        json_path.unlink(missing_ok=True)
    except OSError:
        pass

_SAFE_PROBLEM_ID_RE = SAFE_PROBLEM_ID_RE
_WIN_RESERVED_NAMES: frozenset[str] = WIN_RESERVED_DEVICE_NAMES

_SORRY_RE = re.compile(r"\b(?:sorry|sorryAx|admit)\b")
_IMPORT_LINE_RE = re.compile(r"^(?:(?:public|meta|private)[ \t]+)*import[ \t]+")
_TOP_DECL_RE = re.compile(
    r"^[ \t]*"
    r"(?:set_option[ \t]+\S+[ \t]+\S+[ \t]+in[ \t]+)*"
    r"(?:@\[[^\]]*\][ \t]*)*"
    r"(?:(?:private|protected|noncomputable|partial|unsafe|scoped|local)[ \t]+)*"
    r"(theorem|lemma|def|abbrev|instance|structure|class|inductive|example|axiom|opaque|macro|syntax|elab|notation|end)\b",
    re.MULTILINE,
)

_OPEN_STATUSES: frozenset[str] = frozenset({"open", "claimed"})
_CLOSED_STATUSES: frozenset[str] = frozenset({"solved", "abandoned"})


def _validate_problem_id(problem_id: str) -> str:
    """Validate and normalize a rescue problem_id via shared `config.validate_problem_id`."""
    return validate_problem_id(problem_id)


def _validate_single_filename(name: str) -> str:
    """Validate a relative single-segment filename stored inside rescue metadata."""
    cleaned = str(name or "").strip()
    if (
        not cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or ":" in cleaned
        or "\x00" in cleaned
        or any(ord(c) < 32 or ord(c) == 127 for c in cleaned)
        or Path(cleaned).name != cleaned
    ):
        raise ValueError(f"Unsafe rescue filename {name!r}.")
    if cleaned.split(".", 1)[0].strip().upper() in _WIN_RESERVED_NAMES:
        raise ValueError(f"Unsafe rescue filename {name!r}: reserved filesystem device name.")
    return cleaned


def _validate_positive_hours(hours: Any) -> float:
    if isinstance(hours, bool) or not isinstance(hours, (int, float)):
        raise ValueError(f"max_age_hours must be a finite positive number, got {hours!r}.")
    val = float(hours)
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"max_age_hours must be a finite positive number, got {hours!r}.")
    return val


def _strip_lean_comments(text: str, *, mask_strings: bool = False) -> str:
    """Strip Lean comments (and optionally mask string literal contents) via `lean_syntax`."""
    stripped = strip_lean_comments(text)
    return mask_lean_string_literals(stripped) if mask_strings else stripped


def analyze_partial_lean(text: str) -> dict[str, Any]:
    """Analyze a partial Lean 4 proof for theorem/lemma progress and remaining sorry/sorryAx/admit sites."""
    raw = str(text or "")
    byte_size = len(raw.encode("utf-8"))
    line_count = len(raw.splitlines())

    code = _strip_lean_comments(raw, mask_strings=True)
    code_line_count = sum(
        1
        for line in code.splitlines()
        if (stripped := line.strip()) and not _IMPORT_LINE_RE.match(stripped)
    )
    sorry_count = len(_SORRY_RE.findall(code))

    decls = list(_TOP_DECL_RE.finditer(code))
    total_theorems_lemmas = 0
    proven_helper_count = 0

    for idx, match in enumerate(decls):
        kind = match.group(1)
        if kind not in ("theorem", "lemma"):
            continue
        total_theorems_lemmas += 1
        body_end = decls[idx + 1].start() if idx + 1 < len(decls) else len(code)
        body = code[match.start() : body_end]
        if _SORRY_RE.search(body) is None:
            proven_helper_count += 1

    has_meaningful_progress = bool(
        proven_helper_count >= 1
        or (code_line_count >= 25 and sorry_count <= 4 and total_theorems_lemmas >= 1)
    )

    return {
        "total_theorems_lemmas": total_theorems_lemmas,
        "sorry_count": sorry_count,
        "proven_helper_count": proven_helper_count,
        "byte_size": byte_size,
        "line_count": line_count,
        "code_line_count": code_line_count,
        "has_meaningful_progress": has_meaningful_progress,
    }


def _cap_diagnostics(
    diagnostics: list[str] | tuple[str, ...] | str | None,
    *,
    max_lines: int = _MAX_DIAGNOSTIC_LINES,
    max_bytes: int = _MAX_DIAGNOSTIC_BYTES,
) -> str:
    """Cap diagnostics to the last `max_lines` lines and at most `max_bytes` UTF-8 bytes."""
    if diagnostics is None:
        raw = ""
    elif isinstance(diagnostics, (list, tuple)):
        raw = "\n".join(str(line) for line in diagnostics)
    else:
        raw = str(diagnostics)

    lines = raw.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
    text = "\n".join(lines)
    encoded = text.encode("utf-8")
    if len(encoded) > max_bytes:
        tail = encoded[-max_bytes:]
        start = 0
        while start < len(tail) and (tail[start] & 0xC0) == 0x80:
            start += 1
        text = tail[start:].decode("utf-8", errors="ignore")
    return text


def _cap_notes(notes: str, *, max_bytes: int = _MAX_ATTEMPTED_NOTES_BYTES) -> str:
    """Cap attempted notes to at most `max_bytes` UTF-8 bytes on a valid character boundary."""
    cleaned = str(notes or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    encoded = cleaned.encode("utf-8")
    if len(encoded) <= max_bytes:
        return cleaned
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _max_proof_bytes(cfg: FleetConfig) -> int:
    ov = cfg.data.get("overseer", {}) if isinstance(cfg.data.get("overseer"), dict) else {}
    try:
        val = int(ov.get("max_proof_bytes", _DEFAULT_MAX_PROOF_BYTES))
    except (TypeError, ValueError):
        val = _DEFAULT_MAX_PROOF_BYTES
    return max(1, val)


def _safe_nonneg_int(value: Any) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return 0


def _progress_score(analysis: Any) -> tuple[int, int, int]:
    """Return comparable `(meaningful, proven_helpers, -sorry_count)` progress score."""
    if not isinstance(analysis, dict):
        return (0, 0, 0)
    meaningful = 1 if bool(analysis.get("has_meaningful_progress")) else 0
    helpers = _safe_nonneg_int(analysis.get("proven_helper_count"))
    sorries = _safe_nonneg_int(analysis.get("sorry_count"))
    return (meaningful, helpers, -sorries)


def _claim_stale_sec(cfg: FleetConfig) -> float:
    ov = cfg.data.get("overseer", {}) if isinstance(cfg.data.get("overseer"), dict) else {}
    raw = ov.get("claim_stale_minutes", _DEFAULT_CLAIM_STALE_MINUTES)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        mins = _DEFAULT_CLAIM_STALE_MINUTES
    else:
        mins = float(raw)
        if not math.isfinite(mins) or mins <= 0.0:
            mins = _DEFAULT_CLAIM_STALE_MINUTES
    return mins * 60.0


def _parse_iso_epoch(ts_str: str) -> float | None:
    from .claims import parse_iso_epoch

    return parse_iso_epoch(ts_str)


def _parse_finite_positive_epoch(raw: Any) -> float | None:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
        if math.isfinite(val) and val > 0.0:
            return val
    return None


def _parse_claimed_epoch(meta: dict[str, Any]) -> float | None:
    epoch = _parse_finite_positive_epoch(meta.get("claimed_epoch"))
    if epoch is not None:
        return epoch
    return _parse_iso_epoch(str(meta.get("claimed_utc") or ""))


def _bundle_created_epoch(meta: dict[str, Any]) -> float | None:
    epoch = _parse_finite_positive_epoch(meta.get("created_epoch"))
    if epoch is not None:
        return epoch
    return _parse_iso_epoch(str(meta.get("created_utc") or ""))


def _bundle_updated_epoch(meta: dict[str, Any]) -> float:
    best = 0.0
    for key in ("updated_epoch", "created_epoch", "claimed_epoch"):
        val = _parse_finite_positive_epoch(meta.get(key))
        if val is not None and val > best:
            best = val
    for key in ("created_utc", "claimed_utc"):
        val = _parse_iso_epoch(str(meta.get(key) or ""))
        if val is not None and val > best:
            best = val
    return best


def _has_active_claim_lock(
    cfg: FleetConfig,
    safe_id: str,
    *,
    expected_owner: str = "",
    exclude_owner: str = "",
    stale_sec: float,
    now_ts: float,
) -> bool:
    """Return True if `claims/<safe_id>.lock` is actively held matching the owner filter."""
    from .claims import is_claim_lock_active

    return is_claim_lock_active(
        cfg,
        safe_id,
        expected_owner=expected_owner,
        exclude_owner=exclude_owner,
        stale_sec=stale_sec,
        now_ts=now_ts,
    )


def _ensure_safe_rescue_dir(cfg: FleetConfig, *, create: bool = False) -> Path | None:
    """Verify claims/rescue directory is safe (not UNC or symlink/junction); optionally create it."""
    claims_dir = cfg.paths.claims_dir
    rescue_dir = cfg.paths.rescue_dir
    if is_unc_or_network_path(claims_dir):
        raise ValueError(f"Refusing to use UNC/network claims directory: {claims_dir}")
    if is_unc_or_network_path(rescue_dir):
        raise ValueError(f"Refusing to use UNC/network rescue directory: {rescue_dir}")
    if claims_dir.exists() and is_link_or_junction(claims_dir):
        raise ValueError(f"Refusing to use symlink/junction claims directory: {claims_dir}")
    if rescue_dir.exists():
        if is_link_or_junction(rescue_dir):
            raise ValueError(f"Refusing to use symlink/junction rescue directory: {rescue_dir}")
        if not rescue_dir.is_dir():
            raise ValueError(f"Rescue path exists and is not a directory: {rescue_dir}")
        return rescue_dir
    if not create:
        return None
    rescue_dir.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(rescue_dir):
        raise ValueError(f"Refusing to use symlink/junction rescue directory: {rescue_dir}")
    return rescue_dir


def _closed_rescue_dir(rescue_dir: Path, *, create: bool = False) -> Path | None:
    """Return `rescue_dir/closed` after verifying it is not UNC or a symlink/junction."""
    if is_unc_or_network_path(rescue_dir):
        raise ValueError(f"Refusing to use UNC/network rescue directory: {rescue_dir}")
    closed_dir = rescue_dir / "closed"
    if is_unc_or_network_path(closed_dir):
        raise ValueError(f"Refusing to use UNC/network closed rescue directory: {closed_dir}")
    if closed_dir.exists():
        if is_link_or_junction(closed_dir):
            raise ValueError(f"Refusing to use symlink/junction closed rescue directory: {closed_dir}")
        if not closed_dir.is_dir():
            raise ValueError(f"Closed rescue path exists and is not a directory: {closed_dir}")
        return closed_dir
    if not create:
        return None
    closed_dir.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(closed_dir):
        raise ValueError(f"Refusing to use symlink/junction closed rescue directory: {closed_dir}")
    return closed_dir


def _rescue_lock_path(cfg: FleetConfig) -> Path:
    lock_path = cfg.paths.claims_dir / "rescue.lock"
    if is_unc_or_network_path(lock_path):
        raise ValueError(f"Refusing to lock UNC/network path: {lock_path}")
    return lock_path


def _contained_in_dir(target: Path, parent: Path, *, parent_resolved: Path | None = None) -> bool:
    if is_unc_or_network_path(target) or is_unc_or_network_path(parent):
        return False
    if is_link_or_junction(target):
        return False
    # Fast path: a non-symlink direct child of a verified non-symlink directory stays inside it.
    if target.parent == parent:
        return True
    try:
        resolved_parent = parent_resolved if parent_resolved is not None else parent.resolve()
        return target.resolve(strict=False).parent == resolved_parent
    except OSError:
        return False


def _read_json_dict(path: Path, *, skip_path_checks: bool = False) -> dict[str, Any] | None:
    if not skip_path_checks and (is_unc_or_network_path(path) or is_link_or_junction(path) or not path.is_file()):
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def _load_closed_resolved_epochs(rescue_dir: Path) -> dict[str, float]:
    out: dict[str, float] = {}
    try:
        closed_dir = _closed_rescue_dir(rescue_dir, create=False)
    except ValueError:
        return out
    if closed_dir is None:
        return out
    closed_resolved = closed_dir.resolve()
    try:
        with os.scandir(closed_dir) as it:
            for entry in it:
                if not entry.name.endswith(".json"):
                    continue
                jp = Path(entry.path)
                if is_link_or_junction(jp) or not _contained_in_dir(jp, closed_dir, parent_resolved=closed_resolved):
                    continue
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                meta = _read_json_dict(jp, skip_path_checks=True)
                if not meta:
                    continue
                if str(meta.get("status") or "").strip().lower() not in _CLOSED_STATUSES:
                    continue
                rep = _parse_finite_positive_epoch(meta.get("resolved_epoch")) or _parse_iso_epoch(
                    str(meta.get("resolved_utc") or "")
                )
                if rep is not None and rep > 0.0:
                    out[jp.stem] = rep
    except OSError:
        return out
    return out


def _closed_resolved_epoch_for(closed_dir: Path | None, safe_id: str) -> float | None:
    if closed_dir is None:
        return None
    cand = closed_dir / f"{safe_id}.json"
    if is_unc_or_network_path(cand) or is_link_or_junction(cand):
        return None
    if not _contained_in_dir(cand, closed_dir, parent_resolved=closed_dir.resolve()):
        return None
    meta = _read_json_dict(cand)
    if not meta or str(meta.get("status") or "").strip().lower() not in _CLOSED_STATUSES:
        return None
    return _parse_finite_positive_epoch(meta.get("resolved_epoch")) or _parse_iso_epoch(
        str(meta.get("resolved_utc") or "")
    )


def _is_superseded_by_closed(meta: dict[str, Any], closed_resolved_ep: float | None) -> bool:
    if closed_resolved_ep is None or closed_resolved_ep <= 0.0:
        return False
    return closed_resolved_ep >= _bundle_updated_epoch(meta)


def _read_verified_lean_bytes(lean_path: Path, meta: dict[str, Any], *, skip_path_checks: bool = False) -> bytes | None:
    if not skip_path_checks and (is_unc_or_network_path(lean_path) or is_link_or_junction(lean_path)):
        return None
    try:
        st = os.lstat(lean_path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    expected_size = meta.get("lean_size")
    if isinstance(expected_size, int) and not isinstance(expected_size, bool) and expected_size >= 0:
        if st.st_size != expected_size:
            return None
    expected_sha = meta.get("lean_sha256")
    if isinstance(expected_sha, str) and expected_sha.strip():
        try:
            data = lean_path.read_bytes()
        except OSError:
            return None
        if hashlib.sha256(data).hexdigest() != expected_sha.strip().lower():
            return None
        return data
    return b""


def _verify_lean_artifact(lean_path: Path, meta: dict[str, Any], *, skip_path_checks: bool = False) -> bool:
    expected_sha = meta.get("lean_sha256")
    expected_size = meta.get("lean_size")
    if (isinstance(expected_sha, str) and expected_sha.strip()) or (
        isinstance(expected_size, int) and not isinstance(expected_size, bool) and expected_size >= 0
    ):
        return _read_verified_lean_bytes(lean_path, meta, skip_path_checks=skip_path_checks) is not None
    if not skip_path_checks and (is_unc_or_network_path(lean_path) or is_link_or_junction(lean_path)):
        return False
    try:
        return stat.S_ISREG(os.lstat(lean_path).st_mode)
    except OSError:
        return False


def _resolve_bundle_lean_path(
    rescue_dir: Path,
    meta: dict[str, Any],
    fallback_id: str,
    *,
    rescue_dir_resolved: Path | None = None,
) -> Path | None:
    resolved_dir = rescue_dir_resolved if rescue_dir_resolved is not None else rescue_dir.resolve()
    raw_meta_lp = meta.get("lean_path")
    if raw_meta_lp is not None:
        raw_meta_lp_s = str(raw_meta_lp).strip()
        if raw_meta_lp_s:
            if is_unc_or_network_path(raw_meta_lp_s):
                return None
            try:
                mp = ensure_contained_path(Path(raw_meta_lp_s), rescue_dir, require_file=True)
                if mp.parent != resolved_dir:
                    return None
            except ValueError:
                return None
    raw_name = str(meta.get("lean_file") or f"{fallback_id}.lean")
    try:
        safe_name = _validate_single_filename(raw_name)
    except ValueError:
        return None
    lean_path = rescue_dir / safe_name
    if (
        is_unc_or_network_path(lean_path)
        or is_link_or_junction(lean_path)
        or not _contained_in_dir(lean_path, rescue_dir, parent_resolved=resolved_dir)
    ):
        return None
    try:
        return ensure_contained_path(lean_path, rescue_dir, allow_missing=True)
    except ValueError:
        return None


def _effective_prune_ts(
    cfg: FleetConfig,
    safe_id: str,
    meta: dict[str, Any] | None,
    mtime: float,
    now_ts: float,
    stale_sec: float,
) -> float | None:
    """Return effective aging timestamp, or None when an actively claimed/locked bundle must be spared."""
    if _has_active_claim_lock(
        cfg,
        safe_id,
        stale_sec=stale_sec,
        now_ts=now_ts,
    ):
        return None
    if meta is None:
        return mtime
    status = str(meta.get("status") or "open").strip().lower()
    if status == "claimed":
        claimed_ts = _parse_claimed_epoch(meta)
        return claimed_ts if claimed_ts is not None else mtime

    # Age open bundles from max(mtime, updated_epoch), falling back to created_epoch only when
    # updated_epoch is absent (so actively worked/released rescues are not wiped immediately).
    updated_val = _parse_finite_positive_epoch(meta.get("updated_epoch"))
    created_val = _parse_finite_positive_epoch(meta.get("created_epoch"))
    if updated_val is not None:
        # Preserve backwards compatibility when callers backdate created_epoch + mtime on an untouched
        # single-attempt bundle without rewriting the initial updated_epoch matching created_utc.
        created_utc_ep = _parse_iso_epoch(str(meta.get("created_utc") or ""))
        if (
            created_val is not None
            and created_utc_ep is not None
            and abs(updated_val - created_utc_ep) <= 2.0
            and created_val < (updated_val - 60.0)
            and mtime < (updated_val - 60.0)
            and _safe_nonneg_int(meta.get("attempts")) <= 1
            and (_parse_finite_positive_epoch(meta.get("claimed_epoch")) or 0.0) <= 0.0
        ):
            return max(mtime, created_val)
        return max(mtime, updated_val)
    if created_val is not None:
        return max(mtime, created_val)
    return mtime


def _should_prune_open_bundle(
    cfg: FleetConfig,
    safe_id: str,
    meta: dict[str, Any] | None,
    mtime: float,
    *,
    now_ts: float,
    cutoff: float,
    stale_sec: float,
    defect_only: bool,
    closed_resolved_map: dict[str, float],
    obj_defect_ids: set[str],
) -> tuple[bool, str]:
    """Return `(should_prune, reason)` for an open rescue JSON candidate."""
    if meta is not None and _is_superseded_by_closed(meta, closed_resolved_map.get(safe_id)):
        return True, "superseded_by_closed"
    effective_ts = _effective_prune_ts(cfg, safe_id, meta, mtime, now_ts, stale_sec)
    if effective_ts is None:
        return False, ""
    if defect_only:
        if meta is not None and str(meta.get("status") or "open").strip().lower() == "claimed":
            claimed_ts = _parse_claimed_epoch(meta)
            if claimed_ts is not None and (now_ts - claimed_ts) < stale_sec:
                return False, ""
        if safe_id in obj_defect_ids:
            return True, "objective_defect_or_solved"
        helpers = _bundle_proven_helper_count(meta)
        if helpers == 0 and effective_ts < cutoff:
            return True, "stale_zero_helper"
        return False, ""
    if effective_ts < cutoff:
        return True, "stale_age"
    return False, ""


def create_rescue_bundle(
    cfg: FleetConfig,
    worker: str,
    problem_id: str,
    proof_path: Path,
    diagnostics: list[str] | str = "",
    *,
    attempted_notes: str = "",
    reason: str = "timeout",
    force: bool = False,
) -> dict[str, Any]:
    """Atomically store a partial Lean proof and metadata for handoff/rescue."""
    norm_worker = normalize_worker_id(worker, allow_empty=False)
    safe_id = _validate_problem_id(problem_id)

    if is_unc_or_network_path(proof_path):
        return {"ok": False, "reason": "unc_path_not_allowed"}
    src = Path(proof_path)
    if is_link_or_junction(src):
        return {"ok": False, "reason": "symlink_not_allowed"}
    if not src.is_file():
        return {"ok": False, "reason": "proof_not_found"}

    max_bytes = _max_proof_bytes(cfg)
    try:
        st_size = src.stat().st_size
    except OSError:
        return {"ok": False, "reason": "proof_unreadable"}
    if st_size > max_bytes:
        return {
            "ok": False,
            "reason": "exceeds_max_proof_bytes",
            "byte_size": st_size,
            "max_proof_bytes": max_bytes,
        }

    try:
        raw_bytes = src.read_bytes()
    except OSError:
        return {"ok": False, "reason": "proof_unreadable"}
    if len(raw_bytes) > max_bytes:
        return {
            "ok": False,
            "reason": "exceeds_max_proof_bytes",
            "byte_size": len(raw_bytes),
            "max_proof_bytes": max_bytes,
        }

    text = raw_bytes.decode("utf-8", errors="replace")
    analysis = analyze_partial_lean(text)
    if not analysis["has_meaningful_progress"] and not force:
        return {
            "ok": False,
            "reason": "insufficient_progress",
            "analysis": analysis,
        }

    rescue_dir = _ensure_safe_rescue_dir(cfg, create=True)
    assert rescue_dir is not None
    rescue_dir_resolved = rescue_dir.resolve()
    from . import claims as _claims_mod

    depth = _claims_mod.reduction_depth(safe_id)
    root_id = _ROOT_FROM_RESCUE_RE.sub("", safe_id)
    if not force and depth >= 2:
        if _lookup_root_catalog_kind(cfg, safe_id) == "open" and not _root_has_closed_rescue(rescue_dir, root_id):
            return {
                "ok": False,
                "reason": "deep_open_rescue_blocked",
                "depth": depth,
                "root": root_id,
            }

    json_dst = rescue_dir / f"{safe_id}.json"
    lean_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    lean_size = len(raw_bytes)

    lock_path = _rescue_lock_path(cfg)
    evicted_records: list[tuple[str, dict[str, Any]]] = []
    with file_lock(lock_path, timeout_sec=10.0) as have_lock:
        if not have_lock:
            return {"ok": False, "reason": "lock_busy"}

        if is_unc_or_network_path(json_dst):
            raise ValueError(f"Refusing to write UNC/network path: {json_dst}")
        if is_link_or_junction(json_dst):
            raise ValueError(f"Refusing to write through symlink/junction: {json_dst}")
        if not _contained_in_dir(json_dst, rescue_dir, parent_resolved=rescue_dir_resolved):
            raise ValueError(f"Rescue path escapes rescue_dir: {json_dst}")

        closed_json: Path | None = None
        closed_resolved_ep: float | None = None
        closed_dir = _closed_rescue_dir(rescue_dir, create=False)
        if closed_dir is not None:
            cand_closed = closed_dir / f"{safe_id}.json"
            if (
                not is_unc_or_network_path(cand_closed)
                and not is_link_or_junction(cand_closed)
                and _contained_in_dir(cand_closed, closed_dir, parent_resolved=closed_dir.resolve())
            ):
                closed_json = cand_closed
                prev_closed_for_ep = _read_json_dict(closed_json)
                if (
                    prev_closed_for_ep is not None
                    and str(prev_closed_for_ep.get("status") or "").strip().lower() in _CLOSED_STATUSES
                ):
                    closed_resolved_ep = _parse_finite_positive_epoch(
                        prev_closed_for_ep.get("resolved_epoch")
                    ) or _parse_iso_epoch(str(prev_closed_for_ep.get("resolved_utc") or ""))

        prev = _read_json_dict(json_dst)
        prev_is_live = prev is not None and not _is_superseded_by_closed(prev, closed_resolved_ep)
        prev_status_live = str(prev.get("status") or "open").strip().lower() if (prev and prev_is_live) else ""
        is_new_rescue = prev_status_live not in _OPEN_STATUSES

        prev_lean_existing: Path | None = None
        if prev is not None and prev_is_live:
            prev_lean_existing = _resolve_bundle_lean_path(
                rescue_dir, prev, safe_id, rescue_dir_resolved=rescue_dir_resolved
            )
            if not force:
                prev_status = str(prev.get("status") or "open").strip().lower()
                if (
                    prev_status in _OPEN_STATUSES
                    and prev_lean_existing is not None
                    and _verify_lean_artifact(prev_lean_existing, prev)
                ):
                    prev_analysis = prev.get("analysis")
                    new_score = _progress_score(analysis)
                    prev_score = _progress_score(prev_analysis)
                    if prev_status == "claimed":
                        raw_prev_owner = str(prev.get("claimed_by") or "").strip()
                        try:
                            prev_owner = normalize_worker_id(raw_prev_owner) if raw_prev_owner else ""
                        except ValueError:
                            prev_owner = raw_prev_owner
                        if prev_owner != norm_worker or _has_active_claim_lock(
                            cfg,
                            safe_id,
                            exclude_owner=norm_worker,
                            stale_sec=_claim_stale_sec(cfg),
                            now_ts=time.time(),
                        ):
                            return {
                                "ok": False,
                                "reason": "claimed_by_other",
                                "analysis": analysis,
                                "existing_analysis": prev_analysis if isinstance(prev_analysis, dict) else {},
                            }
                    if new_score < prev_score:
                        return {
                            "ok": False,
                            "reason": "worse_than_existing",
                            "analysis": analysis,
                            "existing_analysis": prev_analysis if isinstance(prev_analysis, dict) else {},
                        }

        # Cap check: compute eviction targets using the shared eviction order before writing, and unlink ONLY after both writes commit.
        to_evict: list[tuple[str, Path, dict[str, Any]]] = []
        if not force and is_new_rescue:
            closed_map = _load_closed_resolved_epochs(rescue_dir)
            live_open = _live_open_rescues_unlocked(rescue_dir, closed_map)
            if len(live_open) >= _MAX_OPEN_RESCUES:
                needed = (len(live_open) + 1) - _MAX_OPEN_RESCUES
                stale_sec = _claim_stale_sec(cfg)
                now_chk = time.time()
                ranked = _rank_eviction_candidates(
                    cfg,
                    live_open,
                    stale_sec=stale_sec,
                    now_ts=now_chk,
                    exclude_id=safe_id,
                )
                if depth >= 2:
                    new_helpers = _safe_nonneg_int(analysis.get("proven_helper_count"))
                    eligible = [
                        item
                        for item in ranked
                        if (
                            item[0][0] == 0
                            or (item[0][1] == 0 and (new_helpers >= 1 or (-item[0][2]) >= depth))
                            or (-item[0][2]) >= depth
                        )
                    ]
                else:
                    eligible = ranked
                if len(eligible) < needed:
                    return {
                        "ok": False,
                        "reason": "rescue_cap_reached",
                        "open_rescues": len(live_open),
                        "max_open_rescues": _MAX_OPEN_RESCUES,
                    }
                to_evict = [(sid, jp, m) for _sk, sid, jp, m in eligible[:needed]]

        prev_attempts = _safe_nonneg_int(prev.get("attempts")) if prev is not None else 0
        if prev is None and closed_json is not None:
            prev_closed = _read_json_dict(closed_json)
            if prev_closed is not None:
                prev_attempts = _safe_nonneg_int(prev_closed.get("attempts"))

        # Write updated .lean to a unique versioned filename (<safe_id>.<sha8>.lean) so the prior
        # checkpoint remains intact and readable if a crash/error occurs before json_dst replaces atomically.
        default_lean_name = f"{safe_id}.lean"
        default_lean_path = rescue_dir / default_lean_name
        sha8 = lean_sha256[:8]
        if prev_is_live or default_lean_path.exists():
            lean_name = f"{safe_id}.{sha8}.lean"
            if (
                (prev_lean_existing is not None and lean_name == prev_lean_existing.name)
                or (rescue_dir / lean_name).exists()
            ):
                seq = prev_attempts + 1
                while True:
                    cand_name = f"{safe_id}.{sha8}.v{seq}.lean"
                    if (
                        (prev_lean_existing is None or cand_name != prev_lean_existing.name)
                        and not (rescue_dir / cand_name).exists()
                    ):
                        lean_name = cand_name
                        break
                    seq += 1
        else:
            lean_name = default_lean_name

        lean_dst = rescue_dir / lean_name
        if is_unc_or_network_path(lean_dst):
            raise ValueError(f"Refusing to write UNC/network path: {lean_dst}")
        if is_link_or_junction(lean_dst):
            raise ValueError(f"Refusing to write through symlink/junction: {lean_dst}")
        if not _contained_in_dir(lean_dst, rescue_dir, parent_resolved=rescue_dir_resolved):
            raise ValueError(f"Rescue path escapes rescue_dir: {lean_dst}")

        prev_lean_to_clean: Path | None = (
            prev_lean_existing
            if (prev_lean_existing is not None and prev_lean_existing != lean_dst)
            else None
        )
        total_before_create = _count_live_rescue_jsons_unlocked(rescue_dir) if (is_new_rescue or to_evict) else 0

        now_ep = round(time.time(), 3)
        if closed_resolved_ep is not None and now_ep <= closed_resolved_ep:
            now_ep = round(closed_resolved_ep + 0.01, 3)

        pool = cfg.worker_pool(norm_worker)
        source_pool = str(pool.get("name") or "") if isinstance(pool, dict) else ""
        source_harness = cfg.worker_harness(norm_worker)
        clean_reason = str(reason or "timeout").strip() or "timeout"

        meta: dict[str, Any] = {
            "problem_id": safe_id,
            "source_worker": norm_worker,
            "source_harness": source_harness,
            "source_pool": source_pool,
            "created_utc": utc_now_iso(),
            "created_epoch": now_ep,
            "updated_epoch": now_ep,
            "reason": clean_reason,
            "diagnostics": _cap_diagnostics(diagnostics),
            "attempted_notes": _cap_notes(attempted_notes),
            "analysis": analysis,
            "lean_file": lean_name,
            "lean_sha256": lean_sha256,
            "lean_size": lean_size,
            "status": "open",
            "claimed_by": "",
            "claimed_utc": "",
            "claimed_epoch": 0.0,
            "attempts": prev_attempts + 1,
        }

        # Write .lean artifact and metadata .json atomically BEFORE unlinking old .lean or evicted pairs.
        atomic_write_bytes(lean_dst, raw_bytes)
        try:
            atomic_write_text(json_dst, json.dumps(meta, indent=2, allow_nan=False) + "\n")
        except BaseException:
            if lean_dst != prev_lean_existing:
                try:
                    lean_dst.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

        # Increment monotonic critic rescue counter before unlinking any superseded/evicted files.
        if is_new_rescue:
            _record_critic_rescue_counter(
                cfg,
                rescues_delta=1,
                min_rescues_total=total_before_create,
            )

        if prev_lean_to_clean is not None and _contained_in_dir(
            prev_lean_to_clean, rescue_dir, parent_resolved=rescue_dir_resolved
        ):
            try:
                prev_lean_to_clean.unlink(missing_ok=True)
            except OSError:
                pass
        if closed_json is not None:
            try:
                closed_json.unlink(missing_ok=True)
            except OSError:
                pass
        for e_sid, e_jp, e_meta in to_evict:
            _unlink_rescue_pair_unlocked(rescue_dir, rescue_dir_resolved, e_sid, e_jp, e_meta)
            evicted_records.append((e_sid, e_meta))

    if evicted_records:
        evicted_ids = [sid for sid, _m in evicted_records]
        log_event(
            cfg,
            norm_worker,
            "rescue_cap_evicted",
            touch_hb=False,
            evicted=len(evicted_ids),
            problem_ids=evicted_ids[:50],
            max_open=_MAX_OPEN_RESCUES,
            replaced_by=safe_id,
        )
        for e_sid, e_meta in evicted_records:
            _write_rescue_salvage_note(cfg, e_sid, e_meta, action="cap-evicted", reason="cap_exceeded")

    log_event(
        cfg,
        norm_worker,
        "rescue_created",
        problem_id=safe_id,
        sorry_count=analysis["sorry_count"],
        proven_helpers=analysis["proven_helper_count"],
        reason=clean_reason,
    )

    bundle = dict(meta)
    bundle["lean_path"] = str(lean_dst)
    return {"ok": True, "bundle": bundle}


def get_rescue_bundle(cfg: FleetConfig, problem_id: str) -> dict[str, Any] | None:
    """Load verified rescue metadata for `problem_id` under `rescue.lock`; attach `lean_path`."""
    safe_id = _validate_problem_id(problem_id)
    try:
        rescue_dir = _ensure_safe_rescue_dir(cfg, create=False)
    except ValueError:
        return None
    if rescue_dir is None:
        return None

    rescue_dir_resolved = rescue_dir.resolve()
    json_path = rescue_dir / f"{safe_id}.json"
    if not _contained_in_dir(json_path, rescue_dir, parent_resolved=rescue_dir_resolved):
        return None
    if not json_path.is_file():
        return None

    lock_path = _rescue_lock_path(cfg)
    with file_lock(lock_path, timeout_sec=2.0) as have_lock:
        if not have_lock:
            return None
        if not _contained_in_dir(json_path, rescue_dir, parent_resolved=rescue_dir_resolved):
            return None
        meta = _read_json_dict(json_path)
        if meta is None:
            return None
        closed_dir = _closed_rescue_dir(rescue_dir, create=False)
        closed_ep = _closed_resolved_epoch_for(closed_dir, safe_id)
        if _is_superseded_by_closed(meta, closed_ep):
            return None
        lean_path = _resolve_bundle_lean_path(rescue_dir, meta, safe_id, rescue_dir_resolved=rescue_dir_resolved)
        if lean_path is None or not _verify_lean_artifact(lean_path, meta):
            return None

    out = dict(meta)
    out["lean_path"] = str(lean_path)
    return out


def has_open_helper_rescue(
    cfg: FleetConfig,
    problem_id: str,
    attempt_entry: dict[str, Any] | None = None,
    *,
    now: float | None = None,
) -> bool:
    """Return True iff `problem_id` has a verified open helper-bearing rescue newer than active cooldown notes."""
    bundle = get_rescue_bundle(cfg, problem_id)
    if bundle is None:
        return False
    if str(bundle.get("status") or "").strip().lower() != "open":
        return False
    analysis = bundle.get("analysis") if isinstance(bundle.get("analysis"), dict) else {}
    helpers = analysis.get("proven_helper_count")
    if not (isinstance(helpers, int) and not isinstance(helpers, bool) and helpers >= 1):
        return False
    if attempt_entry is not None:
        cur_now = time.time() if now is None else float(now)
        created_ep = _bundle_created_epoch(bundle)
        latest_active_ep = _parse_finite_positive_epoch(attempt_entry.get("latest_active_note_epoch")) or 0.0
        for rec in attempt_entry.get("notes") or ():
            if not isinstance(rec, dict):
                continue
            cd_val = _parse_finite_positive_epoch(rec.get("cooldown_until_epoch")) or 0.0
            if cd_val <= cur_now:
                continue
            rec_ts = _parse_finite_positive_epoch(rec.get("ts_epoch")) or _parse_iso_epoch(str(rec.get("ts") or "")) or 0.0
            if rec_ts > latest_active_ep:
                latest_active_ep = rec_ts
        if latest_active_ep > 0.0:
            if created_ep is None or latest_active_ep > created_ep:
                return False
        elif attempt_entry.get("active_cooldown") and created_ep is None:
            return False
    return True


def matches_released_draft(
    cfg: FleetConfig,
    worker: str,
    problem_id: str,
    draft_bytes: bytes,
    extends_fn: Any,
) -> bool:
    """Check under `rescue.lock` whether `draft_bytes` matches an open or borrowed rescue checkpoint."""
    norm_worker = normalize_worker_id(worker, allow_empty=False)
    safe_id = _validate_problem_id(problem_id)
    try:
        rescue_dir = _ensure_safe_rescue_dir(cfg, create=False)
    except ValueError:
        return False
    if rescue_dir is None:
        return False
    rescue_dir_resolved = rescue_dir.resolve()
    json_path = rescue_dir / f"{safe_id}.json"
    if not _contained_in_dir(json_path, rescue_dir, parent_resolved=rescue_dir_resolved) or not json_path.is_file():
        return False
    lock_path = _rescue_lock_path(cfg)
    with file_lock(lock_path, timeout_sec=5.0) as have_lock:
        if not have_lock:
            return False
        if not _contained_in_dir(json_path, rescue_dir, parent_resolved=rescue_dir_resolved):
            return False
        meta = _read_json_dict(json_path)
        if meta is None:
            return False
        closed_dir = _closed_rescue_dir(rescue_dir, create=False)
        if _is_superseded_by_closed(meta, _closed_resolved_epoch_for(closed_dir, safe_id)):
            return False
        lean_path = _resolve_bundle_lean_path(rescue_dir, meta, safe_id, rescue_dir_resolved=rescue_dir_resolved)
        if lean_path is None or is_unc_or_network_path(lean_path) or is_link_or_junction(lean_path):
            return False
        try:
            st = os.lstat(lean_path)
            if not stat.S_ISREG(st.st_mode):
                return False
            r_bytes = lean_path.read_bytes()
        except OSError:
            return False
        exp_sha = meta.get("lean_sha256")
        if isinstance(exp_sha, str) and exp_sha.strip():
            if hashlib.sha256(r_bytes).hexdigest() != exp_sha.strip().lower():
                return False
        own_open = (
            (meta.get("status"), meta.get("source_worker"), meta.get("problem_id")) == ("open", norm_worker, safe_id)
            and bool(extends_fn(draft_bytes, r_bytes))
        )
        borrowed_claimed = (
            (meta.get("status"), meta.get("claimed_by"), meta.get("problem_id")) == ("claimed", norm_worker, safe_id)
            and r_bytes == draft_bytes
        )
        return own_open or borrowed_claimed


def _collect_rescue_bundles_from_dir(
    scan_dir: Path,
    rescue_dir: Path,
    rescue_dir_resolved: Path,
    *,
    include_claimed: bool,
    include_closed: bool,
    closed_resolved_map: dict[str, float] | None,
    seen_ids: set[str],
    out: list[dict[str, Any]],
) -> None:
    is_open_dir = scan_dir == rescue_dir
    scan_resolved = rescue_dir_resolved if is_open_dir else scan_dir.resolve()
    try:
        entries = sorted(os.scandir(scan_dir), key=lambda e: e.name)
    except OSError:
        return
    for entry in entries:
        if not entry.name.endswith(".json"):
            continue
        json_path = Path(entry.path)
        if is_link_or_junction(json_path):
            continue
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
        except OSError:
            continue
        meta = _read_json_dict(json_path, skip_path_checks=True)
        if meta is None:
            continue

        stem = json_path.stem
        if is_open_dir and closed_resolved_map and _is_superseded_by_closed(meta, closed_resolved_map.get(stem)):
            continue

        status = str(meta.get("status") or "open").strip().lower()
        if status == "open":
            pass
        elif status == "claimed":
            if not include_claimed:
                continue
        else:
            if not include_closed:
                continue

        fallback_id = str(meta.get("problem_id") or stem)
        if fallback_id in seen_ids:
            continue
        lean_path = _resolve_bundle_lean_path(
            rescue_dir, meta, fallback_id, rescue_dir_resolved=rescue_dir_resolved
        )
        has_lean = lean_path is not None and _verify_lean_artifact(lean_path, meta)

        if status in _OPEN_STATUSES and not has_lean:
            continue

        item = dict(meta)
        item["lean_path"] = str(lean_path) if has_lean and lean_path is not None else ""
        seen_ids.add(fallback_id)
        out.append(item)


def list_rescue_bundles(
    cfg: FleetConfig,
    *,
    include_claimed: bool = False,
    include_closed: bool = False,
) -> list[dict[str, Any]]:
    """List rescue bundles sorted highest-value first (proven helpers desc, sorries asc, newest first)."""
    try:
        rescue_dir = _ensure_safe_rescue_dir(cfg, create=False)
    except ValueError:
        return []
    if rescue_dir is None:
        return []

    rescue_dir_resolved = rescue_dir.resolve()
    closed_resolved_map = _load_closed_resolved_epochs(rescue_dir)
    bundles: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    _collect_rescue_bundles_from_dir(
        rescue_dir,
        rescue_dir,
        rescue_dir_resolved,
        include_claimed=include_claimed,
        include_closed=include_closed,
        closed_resolved_map=closed_resolved_map,
        seen_ids=seen_ids,
        out=bundles,
    )
    if include_closed:
        try:
            closed_dir = _closed_rescue_dir(rescue_dir, create=False)
        except ValueError:
            closed_dir = None
        if closed_dir is not None:
            _collect_rescue_bundles_from_dir(
                closed_dir,
                rescue_dir,
                rescue_dir_resolved,
                include_claimed=False,
                include_closed=True,
                closed_resolved_map=None,
                seen_ids=seen_ids,
                out=bundles,
            )

    def _sort_key(bundle: dict[str, Any]) -> tuple[int, int, float, str]:
        analysis = bundle.get("analysis") if isinstance(bundle.get("analysis"), dict) else {}
        helpers = _safe_nonneg_int(analysis.get("proven_helper_count"))
        sorries = _safe_nonneg_int(analysis.get("sorry_count"))
        created = _parse_finite_positive_epoch(bundle.get("created_epoch")) or 0.0
        pid = str(bundle.get("problem_id") or "")
        return (-helpers, sorries, -created, pid)

    bundles.sort(key=_sort_key)
    return bundles


def claim_rescue_bundle(cfg: FleetConfig, worker: str, problem_id: str) -> dict[str, Any] | None:
    """Atomically claim an open (or same-worker / expired-and-unlocked) rescue bundle under `rescue.lock`."""
    norm_worker = normalize_worker_id(worker, allow_empty=False)
    safe_id = _validate_problem_id(problem_id)

    rescue_dir = _ensure_safe_rescue_dir(cfg, create=False)
    if rescue_dir is None:
        return None
    rescue_dir_resolved = rescue_dir.resolve()

    json_path = rescue_dir / f"{safe_id}.json"
    if (
        is_unc_or_network_path(json_path)
        or is_link_or_junction(json_path)
        or not _contained_in_dir(json_path, rescue_dir, parent_resolved=rescue_dir_resolved)
        or not json_path.is_file()
    ):
        return None

    lock_path = _rescue_lock_path(cfg)
    updated: dict[str, Any] | None = None
    lean_path: Path | None = None
    with file_lock(lock_path, timeout_sec=10.0) as have_lock:
        if not have_lock:
            return None
        if (
            is_unc_or_network_path(json_path)
            or is_link_or_junction(json_path)
            or not _contained_in_dir(json_path, rescue_dir, parent_resolved=rescue_dir_resolved)
        ):
            return None
        meta = _read_json_dict(json_path)
        if meta is None:
            return None
        closed_dir = _closed_rescue_dir(rescue_dir, create=False)
        if _is_superseded_by_closed(meta, _closed_resolved_epoch_for(closed_dir, safe_id)):
            return None

        now_ts = time.time()
        stale_sec = _claim_stale_sec(cfg)
        status = str(meta.get("status") or "open").strip().lower()
        if status == "open":
            if _has_active_claim_lock(
                cfg,
                safe_id,
                exclude_owner=norm_worker,
                stale_sec=stale_sec,
                now_ts=now_ts,
            ):
                return None
        elif status == "claimed":
            prev_owner = str(meta.get("claimed_by") or "").strip()
            if prev_owner != norm_worker:
                if _has_active_claim_lock(
                    cfg,
                    safe_id,
                    exclude_owner=norm_worker,
                    stale_sec=stale_sec,
                    now_ts=now_ts,
                ):
                    return None
                claimed_ts = _parse_claimed_epoch(meta)
                if claimed_ts is None:
                    try:
                        claimed_ts = json_path.stat().st_mtime
                    except OSError:
                        return None
                if (now_ts - claimed_ts) < stale_sec:
                    return None
        else:
            return None

        lean_path = _resolve_bundle_lean_path(
            rescue_dir, meta, safe_id, rescue_dir_resolved=rescue_dir_resolved
        )
        if (
            lean_path is None
            or is_unc_or_network_path(lean_path)
            or is_link_or_junction(lean_path)
            or not lean_path.is_file()
        ):
            return None
        try:
            lean_path = ensure_contained_path(lean_path, rescue_dir, require_file=True)
        except ValueError:
            return None

        updated = dict(meta)
        updated["status"] = "claimed"
        updated["claimed_by"] = norm_worker
        updated["claimed_utc"] = utc_now_iso()
        updated["claimed_epoch"] = round(now_ts, 3)
        updated["updated_epoch"] = max(_bundle_updated_epoch(meta), round(now_ts, 3))
        atomic_write_text(json_path, json.dumps(updated, indent=2, allow_nan=False) + "\n")

    log_event(
        cfg,
        norm_worker,
        "rescue_claimed",
        problem_id=safe_id,
        source_worker=str(updated.get("source_worker") or ""),
    )

    out = dict(updated)
    out["lean_path"] = str(lean_path)
    return out


def release_rescue_claim(cfg: FleetConfig, problem_id: str, *, worker: str = "") -> bool:
    """Revert a `'claimed'` rescue bundle back to `'open'` under `rescue.lock`."""
    safe_id = _validate_problem_id(problem_id)
    norm_worker = normalize_worker_id(worker, allow_empty=True)
    rescue_dir = _ensure_safe_rescue_dir(cfg, create=False)
    if rescue_dir is None:
        return False
    rescue_dir_resolved = rescue_dir.resolve()

    json_path = rescue_dir / f"{safe_id}.json"
    if (
        is_unc_or_network_path(json_path)
        or is_link_or_junction(json_path)
        or not _contained_in_dir(json_path, rescue_dir, parent_resolved=rescue_dir_resolved)
        or not json_path.is_file()
    ):
        return False

    lock_path = _rescue_lock_path(cfg)
    with file_lock(lock_path, timeout_sec=10.0) as have_lock:
        if not have_lock:
            return False
        if (
            is_unc_or_network_path(json_path)
            or is_link_or_junction(json_path)
            or not _contained_in_dir(json_path, rescue_dir, parent_resolved=rescue_dir_resolved)
        ):
            return False
        meta = _read_json_dict(json_path)
        if meta is None:
            return False
        if str(meta.get("status") or "").strip().lower() != "claimed":
            return False
        if norm_worker and str(meta.get("claimed_by") or "").strip() != norm_worker:
            return False
        updated = dict(meta)
        updated["status"] = "open"
        updated["claimed_by"] = ""
        updated["claimed_utc"] = ""
        updated["claimed_epoch"] = 0.0
        updated["updated_epoch"] = round(max(time.time(), _bundle_updated_epoch(meta)), 3)
        atomic_write_text(json_path, json.dumps(updated, indent=2, allow_nan=False) + "\n")
    return True


def resolve_rescue_bundle(
    cfg: FleetConfig,
    problem_id: str,
    *,
    status: str = "solved",
    worker: str = "",
    force: bool = False,
    require_unclaimed: bool = False,
    expected_updated_epoch: float | None = None,
) -> bool:
    """Mark a rescue bundle `'solved'` or `'abandoned'`, move its metadata under `closed/`, and unlink `.lean`."""
    safe_id = _validate_problem_id(problem_id)
    norm_status = str(status or "").strip().lower()
    if norm_status not in _CLOSED_STATUSES:
        raise ValueError(f"Invalid rescue resolve status {status!r}: expected 'solved' or 'abandoned'.")
    norm_worker = normalize_worker_id(worker, allow_empty=True)

    rescue_dir = _ensure_safe_rescue_dir(cfg, create=False)
    if rescue_dir is None:
        return False
    rescue_dir_resolved = rescue_dir.resolve()

    json_path = rescue_dir / f"{safe_id}.json"
    if (
        is_unc_or_network_path(json_path)
        or is_link_or_junction(json_path)
        or not _contained_in_dir(json_path, rescue_dir, parent_resolved=rescue_dir_resolved)
        or not json_path.is_file()
    ):
        return False

    lock_path = _rescue_lock_path(cfg)
    with file_lock(lock_path, timeout_sec=10.0) as have_lock:
        if not have_lock:
            return False
        if (
            is_unc_or_network_path(json_path)
            or is_link_or_junction(json_path)
            or not _contained_in_dir(json_path, rescue_dir, parent_resolved=rescue_dir_resolved)
        ):
            return False
        meta = _read_json_dict(json_path)
        if meta is None:
            return False

        meta_status = str(meta.get("status") or "open").strip().lower()
        raw_claimed_by = str(meta.get("claimed_by") or "").strip()
        try:
            claimed_owner = normalize_worker_id(raw_claimed_by) if raw_claimed_by else ""
        except ValueError:
            claimed_owner = raw_claimed_by
        now_ts = time.time()
        stale_sec = _claim_stale_sec(cfg)

        # Atomic precondition guards under rescue.lock (unclaimed check and expected claim epoch match)
        if require_unclaimed:
            if meta_status == "claimed" or bool(raw_claimed_by):
                return False
            if _has_active_claim_lock(cfg, safe_id, stale_sec=stale_sec, now_ts=now_ts):
                return False

        if expected_updated_epoch is not None:
            if isinstance(expected_updated_epoch, bool):
                return False
            try:
                exp_ep = float(expected_updated_epoch)
            except (TypeError, ValueError):
                return False
            if not math.isfinite(exp_ep):
                return False
            cur_ep = _parse_finite_positive_epoch(meta.get("updated_epoch"))
            if cur_ep is None:
                cur_ep = 0.0
            if abs(cur_ep - exp_ep) > 1e-3:
                return False

        # Ownership and live foreign claim-lock guard (keeps trusted status=='solved' and force=True working)
        if not force and norm_status != "solved":
            if meta_status == "claimed" or bool(raw_claimed_by):
                if not norm_worker or claimed_owner != norm_worker:
                    return False
            if _has_active_claim_lock(
                cfg,
                safe_id,
                exclude_owner=norm_worker,
                stale_sec=stale_sec,
                now_ts=now_ts,
            ):
                return False

        closed_dir = _closed_rescue_dir(rescue_dir, create=True)
        assert closed_dir is not None
        closed_dir_resolved = closed_dir.resolve()
        closed_dst = closed_dir / f"{safe_id}.json"
        if (
            is_unc_or_network_path(closed_dst)
            or is_link_or_junction(closed_dst)
            or not _contained_in_dir(closed_dst, closed_dir, parent_resolved=closed_dir_resolved)
        ):
            raise ValueError(f"Closed rescue path escapes closed dir: {closed_dst}")

        resolved_ep = round(max(time.time(), _bundle_updated_epoch(meta) + 0.001), 3)
        updated = dict(meta)
        updated["status"] = norm_status
        updated["resolved_utc"] = utc_now_iso()
        updated["resolved_epoch"] = resolved_ep
        updated["updated_epoch"] = resolved_ep
        if norm_worker:
            updated["resolved_by"] = norm_worker
        else:
            updated.setdefault("resolved_by", "")

        atomic_write_text(closed_dst, json.dumps(updated, indent=2, allow_nan=False) + "\n")
        try:
            json_path.unlink(missing_ok=True)
        except OSError:
            pass

        lean_candidates: list[Path] = []
        lean_path = _resolve_bundle_lean_path(
            rescue_dir, updated, safe_id, rescue_dir_resolved=rescue_dir_resolved
        )
        if lean_path is not None:
            lean_candidates.append(lean_path)
        legacy_lean = rescue_dir / f"{safe_id}.lean"
        if legacy_lean not in lean_candidates:
            lean_candidates.append(legacy_lean)
        for cand_lean in lean_candidates:
            if (
                not is_unc_or_network_path(cand_lean)
                and not is_link_or_junction(cand_lean)
                and _contained_in_dir(cand_lean, rescue_dir, parent_resolved=rescue_dir_resolved)
                and cand_lean.exists()
            ):
                try:
                    cand_lean.unlink(missing_ok=True)
                except OSError:
                    pass

    log_event(
        cfg,
        norm_worker or "fleet",
        "rescue_resolved",
        touch_hb=bool(norm_worker and norm_worker in cfg.worker_names),
        problem_id=safe_id,
        status=norm_status,
    )
    return True


def prune_stale_rescues(
    cfg: FleetConfig,
    *,
    max_age_hours: float = _DEFAULT_RESCUE_PRUNE_HOURS,
    defect_only: bool = False,
    dry_run: bool = False,
    now: float | None = None,
) -> int:
    """Unlink stale/defective open `.json`/`.lean` rescue pairs while retaining `closed/` tombstones & active claims."""
    hours = _validate_positive_hours(max_age_hours)
    if now is None:
        now_ts = time.time()
    else:
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(float(now)):
            raise ValueError(f"now must be a finite number, got {now!r}.")
        now_ts = float(now)

    rescue_dir = _ensure_safe_rescue_dir(cfg, create=False)
    if rescue_dir is None:
        return 0
    rescue_dir_resolved = rescue_dir.resolve()

    cutoff = now_ts - hours * 3600.0
    stale_sec = _claim_stale_sec(cfg)
    lock_path = _rescue_lock_path(cfg)
    closed_resolved_map = _load_closed_resolved_epochs(rescue_dir)

    # Scan ONLY open rescues in `rescue_dir` (retain `closed/*.json` tombstones so closed-root
    # history and `prev_attempts` never reset at 36h).
    raw_open: list[tuple[Path, str, os.stat_result, dict[str, Any] | None]] = []
    try:
        entries = sorted(os.scandir(rescue_dir), key=lambda e: e.name)
    except OSError:
        entries = []
    for entry in entries:
        if not entry.name.endswith(".json"):
            continue
        json_path = Path(entry.path)
        if is_link_or_junction(json_path):
            continue
        try:
            st_cand = os.lstat(json_path)
        except OSError:
            continue
        if not stat.S_ISREG(st_cand.st_mode):
            continue
        try:
            safe_id = _validate_problem_id(json_path.stem)
        except ValueError:
            continue
        meta = _read_json_dict(json_path, skip_path_checks=True)
        raw_open.append((json_path, safe_id, st_cand, meta))

    obj_defect_ids: set[str] = set()
    if defect_only and raw_open:
        obj_defect_ids = _objectively_skipped_or_solved_ids(cfg, [sid for _jp, sid, _st, _m in raw_open])

    candidates: list[tuple[Path, str, os.stat_result, str]] = []
    for json_path, safe_id, st_cand, meta in raw_open:
        should_prune, prune_reason = _should_prune_open_bundle(
            cfg,
            safe_id,
            meta,
            st_cand.st_mtime,
            now_ts=now_ts,
            cutoff=cutoff,
            stale_sec=stale_sec,
            defect_only=defect_only,
            closed_resolved_map=closed_resolved_map,
            obj_defect_ids=obj_defect_ids,
        )
        if should_prune:
            candidates.append((json_path, safe_id, st_cand, prune_reason))

    # Identify stale orphaned .lean artifacts not referenced by any live .json record.
    referenced_leans: set[str] = set()
    for jp, _sid, _st, m in raw_open:
        if m is not None and m.get("lean_file"):
            referenced_leans.add(str(m["lean_file"]).strip())
        referenced_leans.add(f"{jp.stem}.lean")

    orphan_candidates: list[tuple[Path, os.stat_result]] = []
    for entry in entries:
        if not entry.name.endswith(".lean") or entry.name in referenced_leans:
            continue
        lean_path = Path(entry.path)
        if is_link_or_junction(lean_path):
            continue
        try:
            st_lean = os.lstat(lean_path)
        except OSError:
            continue
        if not stat.S_ISREG(st_lean.st_mode) or st_lean.st_mtime >= cutoff:
            continue
        if lean_path.with_suffix(".json").exists():
            continue
        try:
            _validate_problem_id(lean_path.stem)
        except ValueError:
            continue
        orphan_candidates.append((lean_path, st_lean))

    if dry_run:
        return len(candidates) + len(orphan_candidates)

    if candidates:
        # Latch monotonic rescue count before unlinking any open rescue bundle.
        total_before_prune = _count_live_rescue_jsons_unlocked(rescue_dir)
        _record_critic_rescue_counter(cfg, min_rescues_total=total_before_prune)

    pruned = 0
    pruned_ids: list[str] = []
    pruned_helper_bundles: list[tuple[str, dict[str, Any], str]] = []
    batch_size = 50
    for start in range(0, len(candidates), batch_size):
        batch = candidates[start : start + batch_size]
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock:
                break
            cur_now_ts = time.time() if now is None else now_ts
            for json_path, safe_id, st_orig, _orig_reason in batch:
                if is_link_or_junction(json_path):
                    continue
                try:
                    st_pre = os.lstat(json_path)
                except OSError:
                    continue
                if not stat.S_ISREG(st_pre.st_mode):
                    continue
                if (
                    st_pre.st_ino != st_orig.st_ino
                    or st_pre.st_mtime_ns != st_orig.st_mtime_ns
                    or st_pre.st_size != st_orig.st_size
                ):
                    continue
                meta = _read_json_dict(json_path, skip_path_checks=True)
                should_prune, prune_reason = _should_prune_open_bundle(
                    cfg,
                    safe_id,
                    meta,
                    st_pre.st_mtime,
                    now_ts=cur_now_ts,
                    cutoff=cutoff,
                    stale_sec=stale_sec,
                    defect_only=defect_only,
                    closed_resolved_map=closed_resolved_map,
                    obj_defect_ids=obj_defect_ids,
                )
                if not should_prune:
                    continue
                try:
                    st_post = os.lstat(json_path)
                except OSError:
                    continue
                if (
                    st_post.st_ino != st_pre.st_ino
                    or st_post.st_mtime_ns != st_pre.st_mtime_ns
                    or st_post.st_size != st_pre.st_size
                ):
                    continue
                lean_candidates: list[Path] = [rescue_dir / f"{safe_id}.lean"]
                if meta is not None:
                    resolved_lean = _resolve_bundle_lean_path(
                        rescue_dir, meta, json_path.stem, rescue_dir_resolved=rescue_dir_resolved
                    )
                    if resolved_lean is not None and resolved_lean not in lean_candidates:
                        lean_candidates.append(resolved_lean)
                for lean_fp in lean_candidates:
                    if (
                        not is_unc_or_network_path(lean_fp)
                        and not is_link_or_junction(lean_fp)
                        and _contained_in_dir(lean_fp, rescue_dir, parent_resolved=rescue_dir_resolved)
                        and lean_fp.exists()
                    ):
                        try:
                            lean_fp.unlink(missing_ok=True)
                        except OSError:
                            pass
                try:
                    json_path.unlink(missing_ok=True)
                    pruned += 1
                    pruned_ids.append(safe_id)
                    if (
                        meta is not None
                        and _bundle_proven_helper_count(meta) >= 1
                        and prune_reason != "superseded_by_closed"
                    ):
                        pruned_helper_bundles.append((safe_id, meta, prune_reason))
                except OSError:
                    continue

    # Clean up stale orphaned .lean artifacts not referenced by any live .json record
    for start in range(0, len(orphan_candidates), batch_size):
        batch_l = orphan_candidates[start : start + batch_size]
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock:
                break
            live_refs: set[str] = set()
            try:
                with os.scandir(rescue_dir) as it:
                    for entry in it:
                        if not entry.name.endswith(".json"):
                            continue
                        jp = Path(entry.path)
                        if is_link_or_junction(jp):
                            continue
                        m = _read_json_dict(jp, skip_path_checks=True)
                        if m is not None and m.get("lean_file"):
                            live_refs.add(str(m["lean_file"]).strip())
                        live_refs.add(f"{jp.stem}.lean")
            except OSError:
                continue
            for lean_path, st_orig in batch_l:
                if lean_path.name in live_refs or is_link_or_junction(lean_path):
                    continue
                if lean_path.with_suffix(".json").exists():
                    continue
                try:
                    st_post = os.lstat(lean_path)
                except OSError:
                    continue
                if (
                    stat.S_ISREG(st_post.st_mode)
                    and st_post.st_ino == st_orig.st_ino
                    and st_post.st_mtime_ns == st_orig.st_mtime_ns
                    and st_post.st_size == st_orig.st_size
                    and st_post.st_mtime < cutoff
                ):
                    try:
                        lean_path.unlink(missing_ok=True)
                        pruned += 1
                    except OSError:
                        continue

    if pruned > 0:
        log_event(
            cfg,
            "hygiene" if defect_only else "fleet",
            "rescue_pruned",
            touch_hb=False,
            pruned=pruned,
            problem_ids=pruned_ids[:50],
            defect_only=bool(defect_only),
            max_age_hours=hours,
        )
        for sid, meta, prune_reason in pruned_helper_bundles:
            _write_rescue_salvage_note(cfg, sid, meta, action="pruned", reason=prune_reason)

    return pruned


def enforce_rescue_cap(cfg: FleetConfig, *, max_open: int = _MAX_OPEN_RESCUES) -> int:
    """Evict excess unclaimed open rescues down to `max_open` using the shared cap-eviction order."""
    cap = max(0, int(max_open))
    rescue_dir = _ensure_safe_rescue_dir(cfg, create=False)
    if rescue_dir is None:
        return 0
    rescue_dir_resolved = rescue_dir.resolve()

    lock_path = _rescue_lock_path(cfg)
    evicted_records: list[tuple[str, dict[str, Any]]] = []
    with file_lock(lock_path, timeout_sec=10.0) as have_lock:
        if not have_lock:
            return 0
        closed_map = _load_closed_resolved_epochs(rescue_dir)
        live = _live_open_rescues_unlocked(rescue_dir, closed_map)
        excess = len(live) - cap
        if excess <= 0:
            return 0
        now_ts = time.time()
        stale_sec = _claim_stale_sec(cfg)
        ranked = _rank_eviction_candidates(
            cfg,
            live,
            stale_sec=stale_sec,
            now_ts=now_ts,
        )
        to_evict = ranked[:excess]
        if not to_evict:
            return 0
        # Latch monotonic rescue count before unlinking any open rescue bundle.
        total_before_evict = _count_live_rescue_jsons_unlocked(rescue_dir)
        _record_critic_rescue_counter(cfg, min_rescues_total=total_before_evict)
        for _sk, sid, jp, meta in to_evict:
            _unlink_rescue_pair_unlocked(rescue_dir, rescue_dir_resolved, sid, jp, meta)
            evicted_records.append((sid, meta))

    if evicted_records:
        evicted_ids = [sid for sid, _m in evicted_records]
        log_event(
            cfg,
            "hygiene",
            "rescue_cap_evicted",
            touch_hb=False,
            evicted=len(evicted_ids),
            problem_ids=evicted_ids[:50],
            max_open=cap,
        )
        for sid, meta in evicted_records:
            _write_rescue_salvage_note(cfg, sid, meta, action="cap-evicted", reason="cap_exceeded")
    return len(evicted_records)
