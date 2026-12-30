"""Structured partial-work rescue storage, Lean progress analysis, and lifecycle management."""
from __future__ import annotations

import json
import math
import re
import stat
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
    s = (ts_str or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        val = datetime.fromisoformat(s).astimezone(timezone.utc).timestamp()
    except (ValueError, OSError, OverflowError):
        return None
    return val if math.isfinite(val) and val > 0.0 else None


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


def _read_claim_lock_meta(lock_path: Path) -> dict[str, Any]:
    raw = lock_path.read_text(encoding="utf-8", errors="replace").strip()
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return obj
        except (json.JSONDecodeError, ValueError):
            pass
    out: dict[str, Any] = {}
    for tok in raw.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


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
    claims_dir = cfg.paths.claims_dir
    if is_unc_or_network_path(claims_dir):
        return False
    lock_file = claims_dir / f"{safe_id}.lock"
    if is_unc_or_network_path(lock_file) or is_link_or_junction(lock_file):
        return False
    try:
        st = lock_file.stat()
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    try:
        lock_meta = _read_claim_lock_meta(lock_file)
    except OSError:
        return False
    raw_solver = str(lock_meta.get("solver") or "").strip()
    try:
        lock_solver = normalize_worker_id(raw_solver) if raw_solver else ""
    except ValueError:
        lock_solver = ""
    if expected_owner:
        if lock_solver != expected_owner:
            return False
    elif not lock_solver:
        return False
    if exclude_owner and lock_solver == exclude_owner:
        return False

    # CLI claim invocations record their short-lived PID and exit, so freshness relies on mtime
    # (refreshed by heartbeats/renewals); a still-alive recorded PID also keeps the lock active.
    if (now_ts - st.st_mtime) < stale_sec:
        return True
    raw_pid = lock_meta.get("pid")
    if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0:
        from .resources import lock_owner_is_alive

        return lock_owner_is_alive(lock_meta)
    if isinstance(raw_pid, str) and raw_pid.isascii() and raw_pid.isdigit() and int(raw_pid) > 0:
        from .resources import lock_owner_is_alive

        return lock_owner_is_alive({"pid": int(raw_pid)})
    return False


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


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    if is_unc_or_network_path(path) or is_link_or_junction(path) or not path.is_file():
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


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
    """Return effective aging timestamp, or None when an actively claimed bundle must be spared."""
    if meta is None:
        return mtime
    status = str(meta.get("status") or "open").strip().lower()
    if status == "claimed":
        prev_owner = str(meta.get("claimed_by") or "").strip()
        if _has_active_claim_lock(
            cfg,
            safe_id,
            expected_owner=prev_owner,
            stale_sec=stale_sec,
            now_ts=now_ts,
        ):
            return None
        claimed_ts = _parse_claimed_epoch(meta)
        return claimed_ts if claimed_ts is not None else mtime

    effective_ts = mtime
    created_val = _parse_finite_positive_epoch(meta.get("created_epoch"))
    if created_val is not None:
        effective_ts = min(effective_ts, created_val)
    return effective_ts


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

    lean_name = f"{safe_id}.lean"
    lean_dst = rescue_dir / lean_name
    json_dst = rescue_dir / f"{safe_id}.json"

    lock_path = _rescue_lock_path(cfg)
    with file_lock(lock_path, timeout_sec=10.0) as have_lock:
        if not have_lock:
            return {"ok": False, "reason": "lock_busy"}

        for dst in (lean_dst, json_dst):
            if is_unc_or_network_path(dst):
                raise ValueError(f"Refusing to write UNC/network path: {dst}")
            if is_link_or_junction(dst):
                raise ValueError(f"Refusing to write through symlink/junction: {dst}")
            if not _contained_in_dir(dst, rescue_dir, parent_resolved=rescue_dir_resolved):
                raise ValueError(f"Rescue path escapes rescue_dir: {dst}")

        prev = _read_json_dict(json_dst)
        if prev is not None and not force:
            prev_status = str(prev.get("status") or "open").strip().lower()
            if prev_status in _OPEN_STATUSES:
                prev_lean = _resolve_bundle_lean_path(
                    rescue_dir, prev, safe_id, rescue_dir_resolved=rescue_dir_resolved
                )
                if (
                    prev_lean is not None
                    and not is_unc_or_network_path(prev_lean)
                    and not is_link_or_junction(prev_lean)
                    and prev_lean.is_file()
                ):
                    prev_analysis = prev.get("analysis")
                    new_score = _progress_score(analysis)
                    prev_score = _progress_score(prev_analysis)
                    reject_equal = False
                    if prev_status == "claimed":
                        raw_prev_owner = str(prev.get("claimed_by") or "").strip()
                        try:
                            prev_owner = normalize_worker_id(raw_prev_owner) if raw_prev_owner else ""
                        except ValueError:
                            prev_owner = raw_prev_owner
                        if prev_owner != norm_worker or _has_active_claim_lock(
                            cfg,
                            safe_id,
                            stale_sec=_claim_stale_sec(cfg),
                            now_ts=time.time(),
                        ):
                            reject_equal = True
                    if new_score < prev_score or (reject_equal and new_score == prev_score):
                        return {
                            "ok": False,
                            "reason": "worse_than_existing" if new_score < prev_score else "claimed_equal_score",
                            "analysis": analysis,
                            "existing_analysis": prev_analysis if isinstance(prev_analysis, dict) else {},
                        }

        prev_attempts = _safe_nonneg_int(prev.get("attempts")) if prev is not None else 0
        closed_json: Path | None = None
        closed_dir = _closed_rescue_dir(rescue_dir, create=False)
        if closed_dir is not None:
            cand_closed = closed_dir / f"{safe_id}.json"
            if (
                not is_unc_or_network_path(cand_closed)
                and not is_link_or_junction(cand_closed)
                and _contained_in_dir(cand_closed, closed_dir, parent_resolved=closed_dir.resolve())
            ):
                closed_json = cand_closed
                if prev is None:
                    prev_closed = _read_json_dict(closed_json)
                    if prev_closed is not None:
                        prev_attempts = _safe_nonneg_int(prev_closed.get("attempts"))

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
            "created_epoch": round(time.time(), 2),
            "reason": clean_reason,
            "diagnostics": _cap_diagnostics(diagnostics),
            "attempted_notes": _cap_notes(attempted_notes),
            "analysis": analysis,
            "lean_file": lean_name,
            "status": "open",
            "claimed_by": "",
            "claimed_utc": "",
            "claimed_epoch": 0.0,
            "attempts": prev_attempts + 1,
        }

        # Write .lean artifact before metadata .json so readers never observe a dangling metadata entry.
        atomic_write_bytes(lean_dst, raw_bytes)
        atomic_write_text(json_dst, json.dumps(meta, indent=2, allow_nan=False) + "\n")
        if closed_json is not None:
            try:
                closed_json.unlink(missing_ok=True)
            except OSError:
                pass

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
    """Load rescue metadata for `problem_id`, verifying its `.lean` file exists; attach `lean_path`."""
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
    meta = _read_json_dict(json_path)
    if meta is None:
        return None

    lean_path = _resolve_bundle_lean_path(rescue_dir, meta, safe_id, rescue_dir_resolved=rescue_dir_resolved)
    if lean_path is None or is_unc_or_network_path(lean_path) or is_link_or_junction(lean_path) or not lean_path.is_file():
        return None

    out = dict(meta)
    out["lean_path"] = str(lean_path)
    return out


def _collect_rescue_bundles_from_dir(
    scan_dir: Path,
    rescue_dir: Path,
    rescue_dir_resolved: Path,
    *,
    include_claimed: bool,
    include_closed: bool,
    seen_ids: set[str],
    out: list[dict[str, Any]],
) -> None:
    scan_resolved = rescue_dir_resolved if scan_dir == rescue_dir else scan_dir.resolve()
    for json_path in sorted(scan_dir.glob("*.json")):
        if not _contained_in_dir(json_path, scan_dir, parent_resolved=scan_resolved):
            continue
        meta = _read_json_dict(json_path)
        if meta is None:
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

        fallback_id = str(meta.get("problem_id") or json_path.stem)
        if fallback_id in seen_ids:
            continue
        lean_path = _resolve_bundle_lean_path(
            rescue_dir, meta, fallback_id, rescue_dir_resolved=rescue_dir_resolved
        )
        has_lean = (
            lean_path is not None
            and not is_unc_or_network_path(lean_path)
            and not is_link_or_junction(lean_path)
            and lean_path.is_file()
        )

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
    bundles: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    _collect_rescue_bundles_from_dir(
        rescue_dir,
        rescue_dir,
        rescue_dir_resolved,
        include_claimed=include_claimed,
        include_closed=include_closed,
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
        updated["claimed_epoch"] = round(now_ts, 2)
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
        atomic_write_text(json_path, json.dumps(updated, indent=2, allow_nan=False) + "\n")
    return True


def resolve_rescue_bundle(
    cfg: FleetConfig,
    problem_id: str,
    *,
    status: str = "solved",
    worker: str = "",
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

        updated = dict(meta)
        updated["status"] = norm_status
        updated["resolved_utc"] = utc_now_iso()
        updated["resolved_epoch"] = round(time.time(), 2)
        if norm_worker:
            updated["resolved_by"] = norm_worker
        else:
            updated.setdefault("resolved_by", "")

        atomic_write_text(closed_dst, json.dumps(updated, indent=2, allow_nan=False) + "\n")
        try:
            json_path.unlink(missing_ok=True)
        except OSError:
            pass

        lean_path = _resolve_bundle_lean_path(
            rescue_dir, updated, safe_id, rescue_dir_resolved=rescue_dir_resolved
        )
        if (
            lean_path is not None
            and not is_unc_or_network_path(lean_path)
            and not is_link_or_junction(lean_path)
            and _contained_in_dir(lean_path, rescue_dir, parent_resolved=rescue_dir_resolved)
            and lean_path.exists()
        ):
            try:
                lean_path.unlink(missing_ok=True)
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


def prune_stale_rescues(cfg: FleetConfig, *, max_age_hours: float = 72.0) -> int:
    """Unlink stale `.json`/`.lean` rescue pairs older than `max_age_hours` while preserving active claims."""
    hours = _validate_positive_hours(max_age_hours)
    rescue_dir = _ensure_safe_rescue_dir(cfg, create=False)
    if rescue_dir is None:
        return 0
    rescue_dir_resolved = rescue_dir.resolve()

    now_ts = time.time()
    cutoff = now_ts - hours * 3600.0
    stale_sec = _claim_stale_sec(cfg)
    lock_path = _rescue_lock_path(cfg)
    pruned = 0

    scan_dirs: list[tuple[Path, Path]] = [(rescue_dir, rescue_dir_resolved)]
    try:
        closed_dir = _closed_rescue_dir(rescue_dir, create=False)
    except ValueError:
        closed_dir = None
    if closed_dir is not None:
        scan_dirs.append((closed_dir, closed_dir.resolve()))

    for scan_dir, scan_resolved in scan_dirs:
        is_closed_dir = scan_dir != rescue_dir
        for json_path in sorted(scan_dir.glob("*.json")):
            if (
                is_unc_or_network_path(json_path)
                or is_link_or_junction(json_path)
                or not _contained_in_dir(json_path, scan_dir, parent_resolved=scan_resolved)
                or not json_path.is_file()
            ):
                continue
            try:
                safe_id = _validate_problem_id(json_path.stem)
            except ValueError:
                continue
            try:
                mtime = json_path.stat().st_mtime
            except OSError:
                continue

            meta = _read_json_dict(json_path)
            effective_ts = _effective_prune_ts(cfg, safe_id, meta, mtime, now_ts, stale_sec)
            if effective_ts is None or effective_ts >= cutoff:
                continue

            with file_lock(lock_path, timeout_sec=10.0) as have_lock:
                if not have_lock:
                    return pruned
                if (
                    is_unc_or_network_path(json_path)
                    or is_link_or_junction(json_path)
                    or not _contained_in_dir(json_path, scan_dir, parent_resolved=scan_resolved)
                    or not json_path.is_file()
                ):
                    continue
                try:
                    st_pre = json_path.stat()
                except OSError:
                    continue
                meta = _read_json_dict(json_path)
                effective_ts = _effective_prune_ts(cfg, safe_id, meta, st_pre.st_mtime, time.time(), stale_sec)
                if effective_ts is None or effective_ts >= cutoff:
                    continue

                try:
                    st_post = json_path.stat()
                except OSError:
                    continue
                if st_post.st_mtime_ns != st_pre.st_mtime_ns:
                    continue

                if not is_closed_dir or not (rescue_dir / json_path.name).exists():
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
                except OSError:
                    continue

    # Clean up any stale orphaned .lean artifacts without a corresponding .json record
    for lean_path in sorted(rescue_dir.glob("*.lean")):
        if (
            is_unc_or_network_path(lean_path)
            or is_link_or_junction(lean_path)
            or not _contained_in_dir(lean_path, rescue_dir, parent_resolved=rescue_dir_resolved)
            or not lean_path.is_file()
        ):
            continue
        if lean_path.with_suffix(".json").exists():
            continue
        try:
            safe_id = _validate_problem_id(lean_path.stem)
        except ValueError:
            continue
        try:
            if lean_path.stat().st_mtime >= cutoff:
                continue
        except OSError:
            continue
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock:
                return pruned
            if (
                is_unc_or_network_path(lean_path)
                or is_link_or_junction(lean_path)
                or not _contained_in_dir(lean_path, rescue_dir, parent_resolved=rescue_dir_resolved)
                or not lean_path.is_file()
            ):
                continue
            if lean_path.with_suffix(".json").exists():
                continue
            try:
                st_lean = lean_path.stat()
                if st_lean.st_mtime < cutoff:
                    lean_path.unlink(missing_ok=True)
                    pruned += 1
            except OSError:
                continue

    return pruned
