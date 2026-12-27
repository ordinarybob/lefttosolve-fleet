"""Structured partial-work rescue storage, Lean progress analysis, and lifecycle management."""
from __future__ import annotations

import json
import math
import re
import time
from pathlib import Path
from typing import Any

from .config import (
    FleetConfig,
    atomic_write_bytes,
    atomic_write_text,
    is_link_or_junction,
    normalize_worker_id,
)
from .events import log_event, utc_now_iso

_DEFAULT_MAX_PROOF_BYTES = 524288
_MAX_DIAGNOSTIC_LINES = 40
_MAX_DIAGNOSTIC_BYTES = 8192
_MAX_ATTEMPTED_NOTES_BYTES = 4096

_SAFE_PROBLEM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_WIN_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_OUTSIDE_COMMENT_RE = re.compile(r'"(?:\\.|[^"\\])*"|--[^\n]*|/\-')
_INSIDE_COMMENT_RE = re.compile(r'/\-|\-/')
_SORRY_RE = re.compile(r"\b(?:sorry|admit)\b")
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
    """Validate and normalize a rescue problem_id, rejecting path traversal and unsafe filenames."""
    if not isinstance(problem_id, str):
        raise ValueError(f"Invalid problem_id {problem_id!r}: must be a string.")
    pid = problem_id.strip()
    if pid.endswith(".lean"):
        pid = pid[:-5]
    if (
        not pid
        or "/" in pid
        or "\\" in pid
        or ".." in pid
        or "\x00" in pid
        or pid.endswith(".")
        or not _SAFE_PROBLEM_ID_RE.fullmatch(pid)
    ):
        raise ValueError(
            f"Invalid problem_id {problem_id!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]*$ "
            "with no path separators or '..'."
        )
    if pid.split(".", 1)[0].upper() in _WIN_RESERVED_NAMES:
        raise ValueError(f"Invalid problem_id {problem_id!r}: reserved filesystem name.")
    return pid


def _validate_single_filename(name: str) -> str:
    """Validate a relative single-segment filename stored inside rescue metadata."""
    cleaned = str(name or "").strip()
    if (
        not cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or "\x00" in cleaned
        or Path(cleaned).name != cleaned
    ):
        raise ValueError(f"Unsafe rescue filename {name!r}.")
    return cleaned


def _validate_positive_hours(hours: Any) -> float:
    if isinstance(hours, bool) or not isinstance(hours, (int, float)):
        raise ValueError(f"max_age_hours must be a finite positive number, got {hours!r}.")
    val = float(hours)
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"max_age_hours must be a finite positive number, got {hours!r}.")
    return val


def _strip_lean_comments(text: str, *, mask_strings: bool = False) -> str:
    """Strip Lean `--` line comments and nested `/- ... -/` block comments accurately.

    Handles string literals at depth 0 (so `--` or `/-` inside strings do not start comments)
    and ignores `--` and `"` inside block comments so they never swallow closing `-/`.
    Preserves line count by retaining newlines inside block comments.
    """
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    out: list[str] = []
    pos = 0
    depth = 0
    length = len(normalized)

    while pos < length:
        if depth == 0:
            m = _OUTSIDE_COMMENT_RE.search(normalized, pos)
            if m is None:
                out.append(normalized[pos:])
                break
            if m.start() > pos:
                out.append(normalized[pos : m.start()])
            tok = m.group(0)
            if tok.startswith('"'):
                if mask_strings:
                    nl = tok.count("\n")
                    out.append('"' + ("\n" * nl) + '"')
                else:
                    out.append(tok)
            elif tok.startswith("--"):
                pass
            else:
                depth = 1
            pos = m.end()
        else:
            m = _INSIDE_COMMENT_RE.search(normalized, pos)
            if m is None:
                nl = normalized[pos:].count("\n")
                if nl:
                    out.append("\n" * nl)
                break
            nl = normalized[pos : m.start()].count("\n")
            if nl:
                out.append("\n" * nl)
            tok = m.group(0)
            if tok == "/-":
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    out.append(" ")
            pos = m.end()

    return "".join(out)


def analyze_partial_lean(text: str) -> dict[str, Any]:
    """Analyze a partial Lean 4 proof for theorem/lemma progress and remaining sorry/admit sites."""
    raw = str(text or "")
    byte_size = len(raw.encode("utf-8"))
    line_count = len(raw.splitlines())

    code = _strip_lean_comments(raw, mask_strings=True)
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
        or (line_count >= 25 and sorry_count <= 4 and total_theorems_lemmas >= 1)
    )

    return {
        "total_theorems_lemmas": total_theorems_lemmas,
        "sorry_count": sorry_count,
        "proven_helper_count": proven_helper_count,
        "byte_size": byte_size,
        "line_count": line_count,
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


def _ensure_safe_rescue_dir(cfg: FleetConfig, *, create: bool = False) -> Path | None:
    """Verify claims/rescue directory is not a symlink/junction; optionally create it."""
    claims_dir = cfg.paths.claims_dir
    rescue_dir = cfg.paths.rescue_dir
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


def _contained_in_dir(target: Path, parent: Path) -> bool:
    try:
        return target.resolve(strict=False).parent == parent.resolve()
    except OSError:
        return False


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    if is_link_or_junction(path) or not path.is_file():
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def _resolve_bundle_lean_path(rescue_dir: Path, meta: dict[str, Any], fallback_id: str) -> Path | None:
    raw_name = str(meta.get("lean_file") or f"{fallback_id}.lean")
    try:
        safe_name = _validate_single_filename(raw_name)
    except ValueError:
        return None
    lean_path = rescue_dir / safe_name
    if is_link_or_junction(lean_path) or not _contained_in_dir(lean_path, rescue_dir):
        return None
    return lean_path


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

    lean_name = f"{safe_id}.lean"
    lean_dst = rescue_dir / lean_name
    json_dst = rescue_dir / f"{safe_id}.json"

    for dst in (lean_dst, json_dst):
        if is_link_or_junction(dst):
            raise ValueError(f"Refusing to write through symlink/junction: {dst}")
        if not _contained_in_dir(dst, rescue_dir):
            raise ValueError(f"Rescue path escapes rescue_dir: {dst}")

    prev = _read_json_dict(json_dst)
    prev_attempts = 0
    if prev is not None:
        raw_att = prev.get("attempts", 0)
        if isinstance(raw_att, int) and not isinstance(raw_att, bool) and raw_att >= 0:
            prev_attempts = raw_att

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
        "attempts": prev_attempts + 1,
    }

    # Write .lean artifact before metadata .json so readers never observe a dangling metadata entry.
    atomic_write_bytes(lean_dst, raw_bytes)
    atomic_write_text(json_dst, json.dumps(meta, indent=2, allow_nan=False) + "\n")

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

    json_path = rescue_dir / f"{safe_id}.json"
    if not _contained_in_dir(json_path, rescue_dir):
        return None
    meta = _read_json_dict(json_path)
    if meta is None:
        return None

    lean_path = _resolve_bundle_lean_path(rescue_dir, meta, safe_id)
    if lean_path is None or not lean_path.is_file():
        return None

    out = dict(meta)
    out["lean_path"] = str(lean_path)
    return out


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

    bundles: list[dict[str, Any]] = []
    for json_path in sorted(rescue_dir.glob("*.json")):
        if not _contained_in_dir(json_path, rescue_dir):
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
        lean_path = _resolve_bundle_lean_path(rescue_dir, meta, fallback_id)
        has_lean = lean_path is not None and lean_path.is_file()

        if status in _OPEN_STATUSES and not has_lean:
            continue

        item = dict(meta)
        item["lean_path"] = str(lean_path) if has_lean and lean_path is not None else ""
        bundles.append(item)

    def _sort_key(bundle: dict[str, Any]) -> tuple[int, int, float, str]:
        analysis = bundle.get("analysis") if isinstance(bundle.get("analysis"), dict) else {}
        helpers = int(analysis.get("proven_helper_count") or 0)
        sorries = int(analysis.get("sorry_count") or 0)
        try:
            created = float(bundle.get("created_epoch") or 0.0)
        except (TypeError, ValueError):
            created = 0.0
        pid = str(bundle.get("problem_id") or "")
        return (-helpers, sorries, -created, pid)

    bundles.sort(key=_sort_key)
    return bundles


def claim_rescue_bundle(cfg: FleetConfig, worker: str, problem_id: str) -> dict[str, Any] | None:
    """Claim an open (or active) rescue bundle for `worker`; return None if missing or already closed."""
    norm_worker = normalize_worker_id(worker, allow_empty=False)
    safe_id = _validate_problem_id(problem_id)

    rescue_dir = _ensure_safe_rescue_dir(cfg, create=False)
    if rescue_dir is None:
        return None

    json_path = rescue_dir / f"{safe_id}.json"
    if is_link_or_junction(json_path) or not _contained_in_dir(json_path, rescue_dir):
        return None
    meta = _read_json_dict(json_path)
    if meta is None:
        return None

    status = str(meta.get("status") or "open").strip().lower()
    if status not in _OPEN_STATUSES:
        return None

    lean_path = _resolve_bundle_lean_path(rescue_dir, meta, safe_id)
    if lean_path is None or not lean_path.is_file():
        return None

    updated = dict(meta)
    updated["status"] = "claimed"
    updated["claimed_by"] = norm_worker
    updated["claimed_utc"] = utc_now_iso()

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


def resolve_rescue_bundle(
    cfg: FleetConfig,
    problem_id: str,
    *,
    status: str = "solved",
    worker: str = "",
) -> bool:
    """Mark a rescue bundle `'solved'` or `'abandoned'` in its JSON metadata and unlink its `.lean` file."""
    safe_id = _validate_problem_id(problem_id)
    norm_status = str(status or "").strip().lower()
    if norm_status not in _CLOSED_STATUSES:
        raise ValueError(f"Invalid rescue resolve status {status!r}: expected 'solved' or 'abandoned'.")
    norm_worker = normalize_worker_id(worker, allow_empty=True)

    rescue_dir = _ensure_safe_rescue_dir(cfg, create=False)
    if rescue_dir is None:
        return False

    json_path = rescue_dir / f"{safe_id}.json"
    if is_link_or_junction(json_path) or not _contained_in_dir(json_path, rescue_dir):
        return False
    meta = _read_json_dict(json_path)
    if meta is None:
        return False

    updated = dict(meta)
    updated["status"] = norm_status
    updated["resolved_utc"] = utc_now_iso()
    updated["resolved_epoch"] = round(time.time(), 2)
    if norm_worker:
        updated["resolved_by"] = norm_worker
    else:
        updated.setdefault("resolved_by", "")

    atomic_write_text(json_path, json.dumps(updated, indent=2, allow_nan=False) + "\n")

    lean_path = _resolve_bundle_lean_path(rescue_dir, updated, safe_id)
    if lean_path is not None and lean_path.exists() and not is_link_or_junction(lean_path):
        try:
            lean_path.unlink(missing_ok=True)
        except OSError:
            pass

    log_event(
        cfg,
        norm_worker or "fleet",
        "rescue_resolved",
        touch_hb=bool(norm_worker),
        problem_id=safe_id,
        status=norm_status,
    )
    return True


def prune_stale_rescues(cfg: FleetConfig, *, max_age_hours: float = 72.0) -> int:
    """Unlink `.json`/`.lean` rescue pairs older than `max_age_hours` and return number pruned."""
    hours = _validate_positive_hours(max_age_hours)
    rescue_dir = _ensure_safe_rescue_dir(cfg, create=False)
    if rescue_dir is None:
        return 0

    cutoff = time.time() - hours * 3600.0
    pruned = 0

    for json_path in sorted(rescue_dir.glob("*.json")):
        if is_link_or_junction(json_path) or not json_path.is_file() or not _contained_in_dir(json_path, rescue_dir):
            continue
        try:
            mtime = json_path.stat().st_mtime
        except OSError:
            continue

        meta = _read_json_dict(json_path)
        effective_ts = mtime
        if meta is not None:
            raw_created = meta.get("created_epoch")
            if isinstance(raw_created, (int, float)) and not isinstance(raw_created, bool):
                created_val = float(raw_created)
                if math.isfinite(created_val) and created_val > 0.0:
                    effective_ts = min(effective_ts, created_val)

        if effective_ts >= cutoff:
            continue

        lean_candidates: list[Path] = [json_path.with_suffix(".lean")]
        if meta is not None:
            resolved_lean = _resolve_bundle_lean_path(rescue_dir, meta, json_path.stem)
            if resolved_lean is not None and resolved_lean not in lean_candidates:
                lean_candidates.append(resolved_lean)

        for lean_fp in lean_candidates:
            if lean_fp.exists() and not is_link_or_junction(lean_fp) and _contained_in_dir(lean_fp, rescue_dir):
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
        if is_link_or_junction(lean_path) or not lean_path.is_file() or not _contained_in_dir(lean_path, rescue_dir):
            continue
        if lean_path.with_suffix(".json").exists():
            continue
        try:
            if lean_path.stat().st_mtime < cutoff:
                lean_path.unlink(missing_ok=True)
                pruned += 1
        except OSError:
            continue

    return pruned
