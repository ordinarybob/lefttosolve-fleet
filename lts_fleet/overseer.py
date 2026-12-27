"""Built-in first-class LeftToSolve Overseer: velocity telemetry, audit, spot-checks, race checks, and config validation."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .backend import load_backend
from .claims import (
    add_fleet_skip,
    all_parent_branches,
    check_live_race_status,
    check_local_upstream_merged,
    clean_problem_id,
    get_active_cooldowns,
    halt_state,
    is_paused,
    is_worker_cooling_down,
    lineage_ids,
    list_active_locks,
    load_twins_map,
    parse_batch_tsv_entries,
    read_external_blocker,
)
from .config import (
    CONFIG_SCHEMA_VERSION,
    RESERVED_WORKER_IDS,
    SERVER_LEASE_CAP,
    VALID_HARNESSES,
    VALID_POOL_TIERS,
    VALID_QUOTA_POLICIES,
    FleetConfig,
    atomic_write_text,
    is_valid_github_handle,
    normalize_pools,
    normalize_worker_id,
)
from .daemon_ctl import daemon_status
from .events import log_event, post_inbox_message, read_events, read_inbox, utc_now_iso
from .http_util import fetch_problem_meta
from .lean_ops import check_max_proof_bytes, run_upstream_lint, strip_lean_comments
from .rescue import list_rescue_bundles
from .resources import (
    AGGRESSIVENESS_PROFILES,
    CompileSlotGate,
    HostSnapshot,
    compute_budget,
    lock_owner_is_alive,
    probe_host,
)
from .submitter import _oma_batch_lock_is_live, read_submitter_heartbeats
from .systematize import summarize_ledger

try:
    from .config import is_link_or_junction
except ImportError:

    def is_link_or_junction(path: Path) -> bool:
        try:
            if path.is_symlink():
                return True
        except OSError:
            return True
        isj = getattr(os.path, "isjunction", None)
        if callable(isj):
            try:
                if isj(str(path)):
                    return True
            except OSError:
                return True
        try:
            st = os.lstat(path)
            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
            if getattr(st, "st_file_attributes", 0) & reparse_flag:
                return True
        except FileNotFoundError:
            return False
        except OSError:
            return True
        return False


_is_link_or_junction = is_link_or_junction

_ALLOWED_SET_OPTION = {"maxHeartbeats", "maxRecDepth", "synthInstance.maxHeartbeats", "synthInstance.maxSize"}
# Unanchored match catches chained inline `set_option ... in set_option ...`
_SET_OPTION_RE = re.compile(r"\bset_option\b(?:\s+([A-Za-z_][\w.]*)\s+(\S+)(\s+in\b)?)?")
_SOLUTION_RE = re.compile(r"\bOMA\.(?:solution|disproof)\b|\btheorem\s+main\b")
_BANNED_META_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("unsafe", re.compile(r"\bunsafe\b")),
    ("partial", re.compile(r"\bpartial\b")),
    ("opaque", re.compile(r"\bopaque\b")),
    ("extern", re.compile(r"\bextern\b")),
    ("implemented_by", re.compile(r"\bimplemented_by\b")),
    ("ofReduceBool", re.compile(r"\bofReduceBool\b")),
    ("trustCompiler", re.compile(r"\btrustCompiler\b")),
    ("import Lean", re.compile(r"^[ \t]*import[ \t]+Lean\b", re.M)),
    ("decide := true", re.compile(r"\bdecide\s*:=\s*true\b")),
)
_FORBIDDEN_CMD_RE = re.compile(r"^[ \t]*#(?:eval|check|print|reduce)\b", re.M)

_NO_AUTO_FLAGS_LABEL = "NO_AUTO_FLAGS"
_LARGE_PROOF_MAX_BYTES = 4 * 1024 * 1024
_SNAPSHOT_MAX_AGE_SEC = 120.0
_STATE_SCHEMA_VERSION = 1
_STATE_INTERVAL_RETENTION_SEC = 48.0 * 3600.0
_DEFAULT_CROSS_WINDOW_RETRY_THRESHOLD = 6
_DEFAULT_MILESTONE_STALL_MINUTES = 90.0

_SCRIPT_SUFFIXES: frozenset[str] = frozenset(
    {".py", ".sh", ".ps1", ".js", ".ts", ".rb", ".pl", ".cmd", ".bat", ".mjs", ".cjs"}
)
_REDUCTION_LEAF_RE = re.compile(r"\.R\d+\.H\d+$", re.I)
_VERSIONED_SEP_RE = re.compile(
    r"^(.+?)(?:[._-]+(?:v|ver|run|try|attempt|iter|pass|rev|retry|probe|test|copy|part)[._-]*|[._-]+)(\d+)$",
    re.I,
)
_VERSIONED_COMPACT_RE = re.compile(r"^(.+?[A-Za-z_])(?:v|ver|run|retry)?(\d+)$", re.I)
_PROVIDER_SPEC_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*$"
)
_VALID_TRANSPORTS: frozenset[str] = frozenset({"local", "ssh", "http"})


def _is_real_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_finite_num(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        return math.isfinite(float(val))
    except (OverflowError, ValueError):
        return False


def _safe_float(val: Any, default: float) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        fv = float(val)
        return fv if math.isfinite(fv) else default
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_int(val: Any, default: int) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        if isinstance(val, float) and not math.isfinite(val):
            return default
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return default


def _parse_iso_epoch(raw: Any) -> float | None:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        fv = float(raw)
        return fv if math.isfinite(fv) and fv > 0.0 else None
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        fv = float(s)
        if math.isfinite(fv) and fv > 1_000_000_000.0:
            return fv
    except ValueError:
        pass
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).astimezone(timezone.utc).timestamp()
    except Exception:
        return None


def _load_large_proof_allowlist_set(oma_dir: Path | None) -> set[str]:
    """Load `tools/large_proofs.txt` entries once per worker OMA checkout."""
    if oma_dir is None:
        return set()
    allow_file = oma_dir / "tools" / "large_proofs.txt"
    if not allow_file.is_file() or _is_link_or_junction(allow_file):
        return set()
    try:
        return {
            ln.split("#", 1)[0].strip().replace("\\", "/")
            for ln in allow_file.read_text(encoding="utf-8", errors="replace").splitlines()
            if ln.split("#", 1)[0].strip()
        }
    except OSError:
        return set()


def _effective_proof_limit_bytes(
    path: Path,
    max_bytes: int,
    *,
    oma_dir: Path | None = None,
    cfg: FleetConfig | None = None,
    allowlist: set[str] | None = None,
) -> int:
    """Resolve effective max proof byte limit for `path`, honoring `tools/large_proofs.txt`."""
    base_max = max_bytes
    if cfg is not None:
        ov = cfg.data.get("overseer")
        if isinstance(ov, dict):
            base_max = max(1, _safe_int(ov.get("max_proof_bytes", max_bytes), max_bytes))
    eff_max = max(1, int(base_max))
    if oma_dir is not None:
        allowed = allowlist if allowlist is not None else _load_large_proof_allowlist_set(oma_dir)
        if allowed:
            try:
                rel = path.resolve().relative_to(oma_dir.resolve()).as_posix()
            except ValueError:
                rel = path.name
            if path.name in allowed or rel in allowed or path.stem in allowed:
                eff_max = max(eff_max, _LARGE_PROOF_MAX_BYTES)
    return eff_max


def _check_lean_memory_parity(cfg: FleetConfig, budget: Any | None = None) -> str | None:
    """Warn when configured or effective `lean_memory_mb` exceeds `overseer.ci_memory_ceiling_mb`."""
    ov = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    res = cfg.data.get("resources") if isinstance(cfg.data.get("resources"), dict) else {}
    ci_ceiling = _safe_int(ov.get("ci_memory_ceiling_mb", 16384), 16384)
    if ci_ceiling <= 0:
        return None

    raw_mem = res.get("lean_memory_mb")
    eff_mem: int | None = None
    if _is_real_int(raw_mem) and raw_mem > 0:
        eff_mem = int(raw_mem)
    elif budget is not None:
        b_mem = getattr(budget, "lean_memory_mb", None)
        if _is_real_int(b_mem) and b_mem > 0:
            eff_mem = int(b_mem)

    if eff_mem is not None and eff_mem > ci_ceiling:
        return (
            f"DOWNSTREAM_LIMIT_PARITY (lean_memory_mb={eff_mem} MB > "
            f"ci_memory_ceiling_mb={ci_ceiling} MB)"
        )
    return None


def inspect_lean_artifact(
    path: Path,
    max_bytes: int = 524288,
    *,
    oma_dir: Path | None = None,
    cfg: FleetConfig | None = None,
    is_scratch: bool = False,
) -> dict[str, Any]:
    """Independently inspect a primary `.lean` file on disk for soundness & lint traps.

    Strips Lean `--` and nested `/- ... -/` comments before scanning tokens, checks
    UTF-8 validity and NUL bytes, checks string literals (`"`), unanchored `set_option`,
    `axiom`/`axioms`, `admit`, `sorryAx`, `native_decide`, banned meta tokens, recognizes
    `OMA.solution` / `OMA.disproof` / `theorem main`, honors `tools/large_proofs.txt`,
    and flags `DOWNSTREAM_LIMIT_PARITY` when a production file exceeds 90% of its byte limit.
    """
    st = path.stat()
    raw = path.read_bytes()
    has_nul = b"\x00" in raw
    invalid_utf8 = False
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        invalid_utf8 = True
        txt = raw.decode("utf-8", errors="replace")

    code = strip_lean_comments(txt)
    sorry_count = len(re.findall(r"\bsorry\b", code))
    axiom_count = len(re.findall(r"\baxioms?\b", code))
    native_decide_count = len(re.findall(r"\bnative_decide\b", code))
    admit_count = len(re.findall(r"\badmit\b", code))
    sorry_ax_count = len(re.findall(r"\bsorryAx\b", code))
    has_double_quote = '"' in code
    has_solution = bool(_SOLUTION_RE.search(code))

    bad_set_options: list[str] = []
    legal_set_options = 0
    for m in _SET_OPTION_RE.finditer(code):
        name, val, has_in = m.group(1), m.group(2), m.group(3)
        if name in _ALLOWED_SET_OPTION and val and val.isdigit() and has_in:
            legal_set_options += 1
        else:
            bad_set_options.append(m.group(0).strip())

    banned_meta: list[str] = []
    for label, pat in _BANNED_META_RES:
        if pat.search(code):
            banned_meta.append(label)
    forbidden_cmds = _FORBIDDEN_CMD_RE.findall(code) if not is_scratch else []

    issues: list[str] = []
    warnings: list[str] = []

    eff_max = _effective_proof_limit_bytes(path, max_bytes, oma_dir=oma_dir, cfg=cfg)
    size_msg: str | None = None
    if cfg is not None and oma_dir is not None:
        ok_sz, sz_err = check_max_proof_bytes(cfg, oma_dir, path)
        if not ok_sz:
            size_msg = sz_err
    elif st.st_size > eff_max:
        size_msg = f"OVER_MAX_BYTES ({st.st_size / 1024:.1f} KiB > {eff_max / 1024:.1f} KiB)"
    if size_msg:
        issues.append(size_msg)

    if not is_scratch and st.st_size > int(eff_max * 0.90):
        parity_msg = (
            f"DOWNSTREAM_LIMIT_PARITY ({st.st_size / 1024:.1f} KiB > 90% of "
            f"{eff_max / 1024:.1f} KiB limit)"
        )
        warnings.append(parity_msg)
        issues.append(parity_msg)

    if invalid_utf8:
        issues.append("INVALID_UTF8")
    if has_nul:
        issues.append("NUL_BYTE")
    if not is_scratch and has_double_quote:
        issues.append("DOUBLE_QUOTE")
    if axiom_count > 0:
        issues.append(f"CUSTOM_AXIOM ({axiom_count})")
    if native_decide_count > 0:
        issues.append(f"NATIVE_DECIDE ({native_decide_count})")
    if admit_count > 0:
        issues.append(f"FORBIDDEN_ADMIT ({admit_count})")
    if sorry_ax_count > 0:
        issues.append(f"FORBIDDEN_SORRYAX ({sorry_ax_count})")
    if banned_meta:
        issues.append(f"BANNED_META ({', '.join(banned_meta[:3])})")
    if forbidden_cmds:
        issues.append(f"FORBIDDEN_CMD ({forbidden_cmds[0].strip()})")
    if bad_set_options:
        issues.append(f"ILLEGAL_SET_OPTION ({len(bad_set_options)}: {bad_set_options[0]})")

    return {
        "path": str(path),
        "name": path.name,
        "bytes": st.st_size,
        "kib": round(st.st_size / 1024.0, 1),
        "lines": txt.count("\n") + 1,
        "sorry": sorry_count,
        "axiom": axiom_count,
        "native_decide": native_decide_count,
        "admit": admit_count,
        "legal_set_option": legal_set_options,
        "bad_set_option": bad_set_options,
        "has_solution": has_solution,
        "mtime_epoch": st.st_mtime,
        "issues": issues,
        "warnings": warnings,
    }


def _iter_lean_files(d: Path, *, recursive: bool) -> list[Path]:
    if not d.is_dir() or _is_link_or_junction(d):
        return []
    if not recursive:
        return [fp for fp in d.glob("*.lean") if not _is_link_or_junction(fp)]
    try:
        d_resolved = d.resolve()
    except OSError:
        return []
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(d, topdown=True, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = [dn for dn in dirnames if not _is_link_or_junction(dp / dn)]
        for fn in filenames:
            if not fn.endswith(".lean"):
                continue
            fp = dp / fn
            if _is_link_or_junction(fp):
                continue
            try:
                if not fp.resolve().is_relative_to(d_resolved):
                    continue
            except OSError:
                continue
            found.append(fp)
    return found


def run_spot_check(cfg: FleetConfig, *, recent_minutes: int = 45, worker: str = "") -> dict[str, Any]:
    """Scan actual recent `.lean` files across workers (never trust worker summaries alone)."""
    max_bytes = _safe_int(cfg.data.get("overseer", {}).get("max_proof_bytes", 524288), 524288)
    cutoff = time.time() - recent_minutes * 60.0
    workers = [normalize_worker_id(worker)] if worker else list(cfg.worker_names)

    findings: dict[str, list[dict[str, Any]]] = {}
    flagged_total = 0
    checked_total = 0

    for w in workers:
        w_base = cfg.paths.worker_base(w)
        w_oma = w_base / "open-math-agents"
        has_upstream_lint = (w_oma / "tools" / "lint.py").is_file()
        scan_dirs = [
            ("proofs", w_oma / "proofs", False),
            ("reductions", w_oma / "reductions", False),
            ("statements", w_oma / "statements", False),
            ("scratch", w_base / "scratch", True),
        ]
        hits: list[dict[str, Any]] = []
        for tag, d, recursive in scan_dirs:
            for fp in _iter_lean_files(d, recursive=recursive):
                try:
                    if _is_link_or_junction(fp) or not fp.is_file():
                        continue
                    if fp.stat().st_mtime < cutoff:
                        continue
                    info = inspect_lean_artifact(
                        fp,
                        max_bytes=max_bytes,
                        oma_dir=w_oma if tag != "scratch" else None,
                        cfg=cfg if tag != "scratch" else None,
                        is_scratch=(tag == "scratch"),
                    )
                    info["area"] = tag
                    if tag in ("proofs", "reductions") and info["sorry"] > 0:
                        info["issues"].append(f"PROOF_HAS_SORRY ({info['sorry']})")
                    if tag in ("proofs", "reductions", "statements") and has_upstream_lint:
                        lrc, lout = run_upstream_lint(cfg, w_oma, fp)
                        if lrc != 0:
                            first_line = next((ln.strip() for ln in lout.splitlines() if ln.strip()), f"rc={lrc}")
                            info["issues"].append(f"UPSTREAM_LINT_FAIL ({first_line[:120]})")
                    hits.append(info)
                    checked_total += 1
                    if info["issues"]:
                        flagged_total += 1
                except OSError:
                    continue

        # Sort flagged files first, then production files ahead of scratch, then newest first
        hits.sort(
            key=lambda x: (
                0 if x["issues"] else 1,
                0 if x["area"] != "scratch" else 1,
                -x["mtime_epoch"],
            )
        )
        flagged_hits = [h for h in hits if h["issues"]]
        clean_hits = [h for h in hits if not h["issues"]]
        # Always retain all flagged files so scratch noise never hides a flagged proof
        findings[w] = flagged_hits + clean_hits[: max(0, 12 - len(flagged_hits))]

    spot_warnings: list[str] = []
    mem_warn = _check_lean_memory_parity(cfg)
    if mem_warn:
        spot_warnings.append(mem_warn)

    return {
        "ts": utc_now_iso(),
        "recent_minutes": recent_minutes,
        "checked_files": checked_total,
        "flagged_files": flagged_total,
        "warnings": spot_warnings,
        "workers": findings,
    }


def _has_unread_race_nudge(cfg: FleetConfig, solver: str, pid: str) -> bool:
    """True if worker already has an unread External Race nudge mentioning `pid`."""
    try:
        for m in read_inbox(cfg, solver, unread_only=True):
            msg = str(m.get("message", ""))
            if pid in msg and "External Race" in msg:
                return True
    except Exception:
        pass
    return False


def run_race_check(
    cfg: FleetConfig,
    *,
    auto_nudge: bool = False,
    touch_unraced: bool = False,
    check_problem_meta: bool = True,
) -> dict[str, Any]:
    """Check every active claim lock against local upstream ref, live `/api/pending` + `/api/desk/taken`, and `/api/problems`.

    Never marks locks `[CLEAN]` or touches them when live race APIs fail, refuses to touch
    already-stale locks, never permanently poisons `skip_targets.jsonl` on transient pending PRs,
    deduplicates repeated auto-nudges, and guards ownerless locks.
    """
    locks = list_active_locks(cfg)
    if not locks:
        return {
            "ts": utc_now_iso(),
            "active_locks": 0,
            "api_ok": True,
            "api_error": "",
            "raced": [],
            "unverified": [],
            "clean": [],
        }

    stale_mins = _safe_float(cfg.data.get("overseer", {}).get("claim_stale_minutes", 60), 60.0)
    race_map, api_ok, api_err = check_live_race_status(
        cfg,
        [item["problem"] for item in locks],
        timeout=10,
        include_desk_taken=True,
        update_cache=True,
        use_cache=False,
    )

    raced: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    clean: list[dict[str, Any]] = []

    for item in locks:
        pid = item["problem"]
        solver = str(item.get("solver", "")).strip()
        hb_age = float(item.get("heartbeat_age_min", item["age_min"]))
        local_reason = check_local_upstream_merged(cfg, pid)
        live_reason = race_map.get(pid) if not local_reason else None
        meta_reason = None
        if not local_reason and not live_reason and api_ok and check_problem_meta:
            meta = fetch_problem_meta(pid, timeout=5, cfg=cfg)
            if isinstance(meta, dict):
                if meta.get("solved") is True:
                    meta_reason = "already solved on server (/api/problems)"
                elif meta.get("blocked") is True:
                    meta_reason = "blocked on server (/api/problems)"

        reason = local_reason or live_reason or meta_reason
        is_permanent = bool(
            local_reason
            or meta_reason
            or (live_reason and ("on_main" in live_reason or "already merged" in live_reason))
        )

        if reason:
            rec = {"problem": pid, "solver": solver, "reason": reason, "permanent": is_permanent}
            raced.append(rec)
            if auto_nudge:
                # Only permanently skip confirmed merged/solved/blocked targets; transient PRs stay in TTL raced_cache
                if is_permanent:
                    add_fleet_skip(cfg, pid, "overseer", reason)
                if not solver:
                    log_event(cfg, "overseer", "race_check_ownerless_lock", problem=pid, reason=reason)
                elif not _has_unread_race_nudge(cfg, solver, pid):
                    post_inbox_message(
                        cfg,
                        solver,
                        f"URGENT STOP (External Race): {pid} — {reason}. Release claim immediately and pivot.",
                        severity="urgent",
                    )
        elif not api_ok:
            unverified.append(
                {
                    "problem": pid,
                    "solver": solver,
                    "age_min": item["age_min"],
                    "heartbeat_age_min": hb_age,
                    "reason": api_err or "live race API unavailable",
                }
            )
        else:
            did_touch = False
            if touch_unraced and hb_age < stale_mins:
                try:
                    os.utime(item["lock_path"], None)
                    did_touch = True
                except OSError:
                    pass
            clean.append(
                {
                    "problem": pid,
                    "solver": solver,
                    "age_min": item["age_min"],
                    "heartbeat_age_min": hb_age,
                    "touched": did_touch,
                }
            )

    log_event(
        cfg,
        "overseer",
        "race_check",
        active=len(locks),
        api_ok=api_ok,
        raced=len(raced),
        unverified=len(unverified),
        clean=len(clean),
    )
    return {
        "ts": utc_now_iso(),
        "active_locks": len(locks),
        "api_ok": api_ok,
        "api_error": api_err,
        "raced": raced,
        "unverified": unverified,
        "clean": clean,
    }


# ---------- Verified Solves/Hour Velocity Engine & Active-Clock Intervals ----------


def _merge_intervals(intervals: list[tuple[float, float]]) -> list[tuple[float, float]]:
    cleaned = [(float(s), float(e)) for s, e in intervals if math.isfinite(s) and math.isfinite(e) and e > s]
    if not cleaned:
        return []
    cleaned.sort(key=lambda iv: (iv[0], iv[1]))
    merged: list[tuple[float, float]] = [cleaned[0]]
    for s, e in cleaned[1:]:
        ps, pe = merged[-1]
        if s <= pe:
            if e > pe:
                merged[-1] = (ps, e)
        else:
            merged.append((s, e))
    return merged


def _overlap_seconds(intervals: list[tuple[float, float]], win_start: float, win_end: float) -> float:
    if win_end <= win_start or not intervals:
        return 0.0
    total = 0.0
    for s, e in intervals:
        if e <= win_start:
            continue
        if s >= win_end:
            break
        lo = s if s > win_start else win_start
        hi = e if e < win_end else win_end
        if hi > lo:
            total += hi - lo
    return total


def _rel_path_to_problem_id(rel_path: str) -> str:
    rp = (rel_path or "").strip().replace("\\", "/")
    for prefix in ("proofs/", "reductions/", "statements/"):
        if rp.startswith(prefix) and rp.endswith(".lean"):
            return clean_problem_id(rp[len(prefix) : -5])
    return clean_problem_id(rp)


def _normalize_attribution_worker(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        return ""
    try:
        w = normalize_worker_id(raw, allow_empty=True)
    except ValueError:
        return ""
    if not w or w in RESERVED_WORKER_IDS or w.startswith("submitter") or w == "unknown":
        return ""
    return w


def _load_handoff_worker_attribution(cfg: FleetConfig) -> dict[str, str]:
    """Map problem_id -> worker from `handoff/results.jsonl` solely to enrich TSV attribution."""
    out: dict[str, str] = {}
    rf = cfg.paths.handoff_results
    if not rf.is_file() or _is_link_or_junction(rf):
        return out
    try:
        lines = rf.read_text(encoding="utf-8", errors="replace").splitlines()[-2000:]
    except OSError:
        return out
    for raw in lines:
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        ev = str(obj.get("event") or obj.get("kind") or "")
        if ev not in ("submit_ok", "atomic_bundle_ok"):
            continue
        w = _normalize_attribution_worker(obj.get("worker"))
        if not w:
            continue
        if ev == "submit_ok":
            pid = clean_problem_id(str(obj.get("problem") or ""))
            if pid:
                out[pid] = w
        elif isinstance(obj.get("items"), list):
            for it in obj["items"]:
                pid = clean_problem_id(str(it or ""))
                if pid:
                    out[pid] = w
    return out


def _collect_verified_solves(
    cfg: FleetConfig,
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Collect deduplicated verified accepted solves strictly from accepted site.tsv, sent.tsv, and submit_ok events."""
    configured_workers = set(cfg.worker_names)
    problem_to_worker = _load_handoff_worker_attribution(cfg)

    # 1. Event records (submit_ok / atomic_submit_ok)
    verified_by_key: dict[str, dict[str, Any]] = {}
    event_seq = 0
    for ev in events:
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind") or "")
        if kind not in ("submit_ok", "atomic_submit_ok"):
            continue
        ts_ep = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts"))
        if ts_ep is None:
            continue
        w = _normalize_attribution_worker(ev.get("worker"))
        if kind == "submit_ok":
            pid = clean_problem_id(str(ev.get("problem") or ev.get("problem_id") or ""))
            receipt = str(ev.get("receipt_id") or ev.get("receipt") or "").strip()
            if pid:
                if w:
                    problem_to_worker[pid] = w
                key = pid
            elif receipt:
                key = f"receipt:{receipt}"
            else:
                event_seq += 1
                key = f"event:{int(ts_ep)}:{w or 'fleet'}:{event_seq}"
            prev = verified_by_key.get(key)
            if prev is None:
                verified_by_key[key] = {
                    "id": key,
                    "ts_epoch": ts_ep,
                    "worker": w or problem_to_worker.get(pid, ""),
                    "source": "event",
                    "receipt": receipt,
                }
            else:
                if not prev["worker"] and w:
                    prev["worker"] = w
                if receipt and not prev["receipt"]:
                    prev["receipt"] = receipt
        else:
            raw_items = ev.get("items")
            if isinstance(raw_items, list) and raw_items:
                for it in raw_items:
                    pid = clean_problem_id(str(it or ""))
                    if not pid:
                        continue
                    if w:
                        problem_to_worker[pid] = w
                    if pid not in verified_by_key:
                        verified_by_key[pid] = {
                            "id": pid,
                            "ts_epoch": ts_ep,
                            "worker": w or problem_to_worker.get(pid, ""),
                            "source": "event",
                            "receipt": "",
                        }
                    elif not verified_by_key[pid]["worker"] and w:
                        verified_by_key[pid]["worker"] = w
            else:
                cnt = max(0, _safe_int(ev.get("count", 0), 0))
                for _ in range(cnt):
                    event_seq += 1
                    key = f"atomic:{int(ts_ep)}:{w or 'fleet'}:{event_seq}"
                    verified_by_key[key] = {
                        "id": key,
                        "ts_epoch": ts_ep,
                        "worker": w,
                        "source": "event",
                        "receipt": "",
                    }

    # 2. Scan accepted site.tsv and verified sent.tsv rows across all OMA repos
    seen_receipts: set[str] = {
        rec["receipt"] for rec in verified_by_key.values() if rec.get("receipt")
    }
    site_accepted_ids: set[str] = set()
    site_rejected_ids: set[str] = set()

    for oma_repo in cfg.paths.all_oma_repos():
        bdir = oma_repo / ".oma" / "batch"
        if not bdir.is_dir() or _is_link_or_junction(bdir):
            continue

        site_fp = bdir / "site.tsv"
        if site_fp.is_file() and not _is_link_or_junction(site_fp):
            try:
                file_mtime = site_fp.stat().st_mtime
                lines = site_fp.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines = []
                file_mtime = 0.0
            for raw in lines:
                line = raw.strip()
                if not line:
                    continue
                cols = line.split("\t")
                rel_path = ""
                for col in cols:
                    c = col.strip()
                    if c.startswith(("proofs/", "reductions/", "statements/")) and c.endswith(".lean"):
                        rel_path = c
                        break
                status = cols[3].strip() if len(cols) >= 4 else ""
                status_low = status.lower()
                pid = _rel_path_to_problem_id(rel_path) if rel_path else ""
                is_accepted = (
                    status_low.startswith("receipt ")
                    and "reject" not in status_low
                    and "fail" not in status_low
                )
                if not is_accepted:
                    if pid:
                        site_rejected_ids.add(pid)
                    continue

                if pid:
                    site_accepted_ids.add(pid)
                receipt_key = status
                if receipt_key in seen_receipts and (not pid or pid in verified_by_key):
                    continue
                seen_receipts.add(receipt_key)

                parsed_ts = _parse_iso_epoch(cols[0]) if cols else None
                key = pid if pid else f"receipt:{receipt_key}"
                col_worker = ""
                if len(cols) >= 2:
                    cand_w = _normalize_attribution_worker(cols[1])
                    if cand_w and cand_w in configured_workers:
                        col_worker = cand_w
                worker_attr = problem_to_worker.get(pid, "") or col_worker

                prev = verified_by_key.get(key)
                if prev is not None:
                    prev["source"] = "site_tsv"
                    prev["receipt"] = receipt_key
                    if parsed_ts is not None:
                        prev["ts_epoch"] = parsed_ts
                    if not prev["worker"] and worker_attr:
                        prev["worker"] = worker_attr
                else:
                    verified_by_key[key] = {
                        "id": key,
                        "ts_epoch": parsed_ts if parsed_ts is not None else file_mtime,
                        "worker": worker_attr,
                        "source": "site_tsv",
                        "receipt": receipt_key,
                    }

        sent_fp = bdir / "sent.tsv"
        if sent_fp.is_file() and not _is_link_or_junction(sent_fp):
            try:
                file_mtime = sent_fp.stat().st_mtime
                lines = sent_fp.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines = []
                file_mtime = 0.0
            for raw in lines:
                line = raw.strip()
                if not line:
                    continue
                cols = line.split("\t")
                if any(c.strip().lower().startswith(("reject", "fail")) for c in cols):
                    continue
                rel_path = ""
                for col in cols:
                    c = col.strip()
                    if c.startswith(("proofs/", "reductions/", "statements/")) and c.endswith(".lean"):
                        rel_path = c
                        break
                if not rel_path:
                    continue
                pid = _rel_path_to_problem_id(rel_path)
                if not pid:
                    continue
                parsed_ts = _parse_iso_epoch(cols[0]) if cols else None
                col_worker = ""
                if len(cols) >= 2:
                    cand_w = _normalize_attribution_worker(cols[1])
                    if cand_w and cand_w in configured_workers:
                        col_worker = cand_w
                worker_attr = problem_to_worker.get(pid, "") or col_worker
                prev = verified_by_key.get(pid)
                if prev is not None:
                    if prev["source"] == "event":
                        prev["source"] = "sent_tsv"
                        if parsed_ts is not None:
                            prev["ts_epoch"] = parsed_ts
                    if not prev["worker"] and worker_attr:
                        prev["worker"] = worker_attr
                else:
                    verified_by_key[pid] = {
                        "id": pid,
                        "ts_epoch": parsed_ts if parsed_ts is not None else file_mtime,
                        "worker": worker_attr,
                        "source": "sent_tsv",
                        "receipt": "",
                    }

    # Drop event-only entries that were explicitly rejected in site.tsv and never accepted
    for rej_pid in site_rejected_ids:
        if rej_pid not in site_accepted_ids:
            rec = verified_by_key.get(rej_pid)
            if rec is not None and rec.get("source") == "event":
                verified_by_key.pop(rej_pid, None)

    return list(verified_by_key.values())


def _build_halt_and_cooldown_intervals(
    cfg: FleetConfig,
    events: list[dict[str, Any]],
    state: dict[str, Any] | None,
    now: float,
) -> tuple[list[tuple[float, float]], dict[str, list[tuple[float, float]]]]:
    """Reconstruct merged fleet halt intervals (pause/external-block) and per-worker cooldown intervals."""
    fleet_raw: list[tuple[float, float]] = []
    worker_raw: dict[str, list[tuple[float, float]]] = {}

    pool_workers_map: dict[str, list[str]] = {}
    for pool in cfg.pools:
        pname = str(pool.get("name") or "").strip().lower()
        if pname:
            pool_workers_map[pname] = [
                normalize_worker_id(str(wn), allow_empty=False) for wn in pool.get("worker_names", [])
            ]

    # 1. Persisted intervals from overseer_state (survives event log rotation)
    if isinstance(state, dict):
        for iv in state.get("halted_intervals", []) or []:
            if isinstance(iv, dict):
                s = _safe_float(iv.get("start"), 0.0)
                e = _safe_float(iv.get("end"), 0.0)
                if e > s > 0.0:
                    fleet_raw.append((s, min(e, now)))
        w_map = state.get("workers")
        if isinstance(w_map, dict):
            for w_key, wst in w_map.items():
                if not isinstance(wst, dict):
                    continue
                for iv in wst.get("cooldown_intervals", []) or []:
                    if isinstance(iv, dict):
                        s = _safe_float(iv.get("start"), 0.0)
                        e = _safe_float(iv.get("end"), 0.0)
                        if e > s > 0.0:
                            worker_raw.setdefault(str(w_key), []).append((s, min(e, now)))

    # 2. Event-derived pause, external-block, and cooldown intervals
    pause_open: float | None = None
    block_open: float | None = None
    open_worker_cd: dict[str, tuple[float, float]] = {}  # w -> (start, until_epoch)
    open_pool_cd: dict[str, tuple[float, float]] = {}  # pool -> (start, until_epoch)

    for ev in events:
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind") or "")
        ts_ep = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts"))
        if ts_ep is None:
            continue
        if kind == "pause":
            if pause_open is None:
                pause_open = ts_ep
        elif kind == "resume":
            if pause_open is not None and ts_ep > pause_open:
                fleet_raw.append((pause_open, min(ts_ep, now)))
            pause_open = None
        elif kind == "block_external":
            if block_open is None:
                block_open = ts_ep
        elif kind == "unblock_external":
            if block_open is not None and ts_ep > block_open:
                fleet_raw.append((block_open, min(ts_ep, now)))
            block_open = None
        elif kind == "pool_cooldown":
            scope = str(ev.get("scope") or "").strip().lower()
            until_ep = _parse_iso_epoch(ev.get("until_epoch")) or _parse_iso_epoch(ev.get("until_utc"))
            if until_ep is None or until_ep <= ts_ep:
                until_ep = ts_ep + 3600.0
            if scope == "pool":
                pname = str(ev.get("pool") or ev.get("target") or "").strip().lower()
                if pname:
                    prev = open_pool_cd.get(pname)
                    if prev is not None and ts_ep > prev[0]:
                        for wn in pool_workers_map.get(pname, []):
                            worker_raw.setdefault(wn, []).append((prev[0], min(prev[1], ts_ep, now)))
                    open_pool_cd[pname] = (ts_ep, until_ep)
            else:
                tw = _normalize_attribution_worker(ev.get("target_worker") or ev.get("target") or ev.get("worker"))
                if tw:
                    prev = open_worker_cd.get(tw)
                    if prev is not None and ts_ep > prev[0]:
                        worker_raw.setdefault(tw, []).append((prev[0], min(prev[1], ts_ep, now)))
                    open_worker_cd[tw] = (ts_ep, until_ep)
        elif kind == "pool_cooldown_expired":
            scope = str(ev.get("scope") or "").strip().lower()
            if scope == "pool":
                pname = str(ev.get("target") or ev.get("pool") or "").strip().lower()
                prev = open_pool_cd.pop(pname, None)
                if prev is not None and ts_ep > prev[0]:
                    end_t = min(prev[1], ts_ep, now)
                    for wn in pool_workers_map.get(pname, []):
                        worker_raw.setdefault(wn, []).append((prev[0], end_t))
            else:
                tw = _normalize_attribution_worker(ev.get("target") or ev.get("worker"))
                prev = open_worker_cd.pop(tw, None)
                if prev is not None and ts_ep > prev[0]:
                    worker_raw.setdefault(tw, []).append((prev[0], min(prev[1], ts_ep, now)))

    # Close any still-open event intervals conservatively against live flag/until state
    cur_halt = halt_state(cfg)
    if pause_open is not None and cur_halt["paused"] and now > pause_open:
        fleet_raw.append((pause_open, now))
    if block_open is not None and cur_halt["blocked_external"] and now > block_open:
        fleet_raw.append((block_open, now))

    for tw, (start_t, until_t) in open_worker_cd.items():
        end_t = min(until_t, now)
        if end_t > start_t:
            worker_raw.setdefault(tw, []).append((start_t, end_t))
    for pname, (start_t, until_t) in open_pool_cd.items():
        end_t = min(until_t, now)
        if end_t > start_t:
            for wn in pool_workers_map.get(pname, []):
                worker_raw.setdefault(wn, []).append((start_t, end_t))

    # 3. Live halt flags on disk (in case flag was created without a logged event)
    for flag_path in (cfg.paths.project_paused_flag, cfg.paths.paused_flag, cfg.paths.blocked_external_flag):
        if flag_path.is_file() and not _is_link_or_junction(flag_path):
            try:
                mt = flag_path.stat().st_mtime
                if now > mt:
                    fleet_raw.append((mt, now))
            except OSError:
                pass

    # 4. Live active cooldown files on disk (strictly read-only)
    active_cds = get_active_cooldowns(cfg, prune_expired=False)
    for w_id, rec in (active_cds.get("workers") or {}).items():
        set_ep = _parse_iso_epoch(rec.get("set_utc"))
        until_ep = _parse_iso_epoch(rec.get("until_epoch")) or _parse_iso_epoch(rec.get("until_utc"))
        if set_ep is not None and until_ep is not None:
            end_t = min(until_ep, now)
            if end_t > set_ep:
                worker_raw.setdefault(w_id, []).append((set_ep, end_t))
    for pname, rec in (active_cds.get("pools") or {}).items():
        set_ep = _parse_iso_epoch(rec.get("set_utc"))
        until_ep = _parse_iso_epoch(rec.get("until_epoch")) or _parse_iso_epoch(rec.get("until_utc"))
        if set_ep is not None and until_ep is not None:
            end_t = min(until_ep, now)
            if end_t > set_ep:
                for wn in pool_workers_map.get(pname, []):
                    worker_raw.setdefault(wn, []).append((set_ep, end_t))

    merged_fleet = _merge_intervals(fleet_raw)
    merged_workers: dict[str, list[tuple[float, float]]] = {}
    all_w = set(cfg.worker_names) | set(worker_raw.keys())
    for w in all_w:
        merged_workers[w] = _merge_intervals(merged_fleet + worker_raw.get(w, []))
    return merged_fleet, merged_workers


def _rate_for_window(count: int, active_sec: float, window_sec: float) -> float:
    if count <= 0:
        return 0.0
    if active_sec <= 0.0:
        # Avoid division by zero / inf if solves occurred right on the edge of a full-window halt
        eff_hours = min(window_sec, 60.0) / 3600.0
    else:
        eff_hours = max(active_sec, 60.0) / 3600.0
    return round(count / eff_hours, 2)


def compute_verified_solves_per_hour(
    cfg: FleetConfig,
    *,
    state: dict[str, Any] | None = None,
    _events: list[dict[str, Any]] | None = None,
    _now: float | None = None,
) -> dict[str, Any]:
    """Compute rolling 1h/4h/24h verified solves/hour normalized by active (non-halted, non-cooldown) hours.

    Counts strictly verified accepted solves from accepted `site.tsv` rows (excluding rejected/failed),
    verified `sent.tsv` rows, and `submit_ok` / `atomic_submit_ok` events deduplicated by problem/receipt ID.
    """
    now = float(_now) if _now is not None else time.time()
    events = _events if _events is not None else read_events(cfg, since_epoch=0.0, max_lines=50000)
    solves = _collect_verified_solves(cfg, events)
    fleet_halts, worker_halts = _build_halt_and_cooldown_intervals(cfg, events, state, now)

    windows: tuple[tuple[str, float], ...] = (("1h", 3600.0), ("4h", 14400.0), ("24h", 86400.0))

    # Fleet-wide counts & active hours
    fleet_counts: dict[str, int] = {}
    fleet_active_hrs: dict[str, float] = {}
    fleet_rates: dict[str, float] = {}
    for label, w_sec in windows:
        win_start = now - w_sec
        cnt = sum(1 for s in solves if float(s["ts_epoch"]) >= win_start)
        halted_sec = _overlap_seconds(fleet_halts, win_start, now)
        act_sec = max(0.0, w_sec - halted_sec)
        fleet_counts[label] = cnt
        fleet_active_hrs[label] = round(act_sec / 3600.0, 3)
        fleet_rates[label] = _rate_for_window(cnt, act_sec, w_sec)

    # Per-worker counts & active hours
    worker_ids: list[str] = list(cfg.worker_names)
    known_w = set(worker_ids)
    for s in solves:
        sw = str(s.get("worker") or "")
        if sw and sw not in known_w:
            worker_ids.append(sw)
            known_w.add(sw)

    by_worker: dict[str, dict[str, Any]] = {}
    worker_active_secs: dict[str, dict[str, float]] = {}
    for w in worker_ids:
        w_solves = [s for s in solves if s.get("worker") == w]
        w_ivs = worker_halts.get(w, fleet_halts)
        w_counts: dict[str, int] = {}
        w_rates: dict[str, float] = {}
        w_act_map: dict[str, float] = {}
        for label, w_sec in windows:
            win_start = now - w_sec
            cnt = sum(1 for s in w_solves if float(s["ts_epoch"]) >= win_start)
            halted_sec = _overlap_seconds(w_ivs, win_start, now)
            act_sec = max(0.0, w_sec - halted_sec)
            w_counts[label] = cnt
            w_act_map[label] = act_sec
            w_rates[label] = _rate_for_window(cnt, act_sec, w_sec)
        worker_active_secs[w] = w_act_map
        by_worker[w] = {
            "1h": w_rates["1h"],
            "4h": w_rates["4h"],
            "24h": w_rates["24h"],
            "total": len(w_solves),
            "counts": w_counts,
        }

    # Per-pool counts & active hours
    by_pool: dict[str, dict[str, Any]] = {}
    for pool in cfg.pools:
        pname = str(pool.get("name") or "default").strip().lower()
        p_workers = [normalize_worker_id(str(wn), allow_empty=False) for wn in pool.get("worker_names", [])]
        p_set = set(p_workers)
        p_solves = [s for s in solves if s.get("worker") in p_set]
        p_counts: dict[str, int] = {}
        p_rates: dict[str, float] = {}
        for label, w_sec in windows:
            win_start = now - w_sec
            cnt = sum(1 for s in p_solves if float(s["ts_epoch"]) >= win_start)
            if p_workers:
                avg_act_sec = sum(worker_active_secs.get(w, {}).get(label, w_sec) for w in p_workers) / len(p_workers)
            else:
                avg_act_sec = max(0.0, w_sec - _overlap_seconds(fleet_halts, win_start, now))
            p_counts[label] = cnt
            p_rates[label] = _rate_for_window(cnt, avg_act_sec, w_sec)
        by_pool[pname] = {
            "1h": p_rates["1h"],
            "4h": p_rates["4h"],
            "24h": p_rates["24h"],
            "total": len(p_solves),
            "counts": p_counts,
            "workers": p_workers,
        }

    return {
        "metric": "verified_solves_per_hour",
        "fleet": {
            "1h": fleet_rates["1h"],
            "4h": fleet_rates["4h"],
            "24h": fleet_rates["24h"],
            "total_verified": len(solves),
            "counts": fleet_counts,
            "active_hours": fleet_active_hrs,
        },
        "by_worker": by_worker,
        "by_pool": by_pool,
    }


# ---------- Persistent Cross-Window Overseer State & Disk Scans ----------


def _default_overseer_state() -> dict[str, Any]:
    return {
        "schema_version": _STATE_SCHEMA_VERSION,
        "last_tick_epoch": 0.0,
        "last_tick_utc": "",
        "was_halted": False,
        "fleet_active_seconds_since_solve": 0.0,
        "last_verified_total": 0,
        "last_step_back_solves": 0,
        "last_step_back_utc": "",
        "halted_intervals": [],
        "workers": {},
    }


def _load_overseer_state(cfg: FleetConfig) -> dict[str, Any]:
    """Read `claims/overseer_state.json` safely without creating files."""
    base = _default_overseer_state()
    sf = cfg.paths.overseer_state_file
    if _is_link_or_junction(sf) or not sf.is_file():
        return base
    try:
        raw = json.loads(sf.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return base
    if not isinstance(raw, dict):
        return base

    out = dict(base)
    out["last_tick_epoch"] = max(0.0, _safe_float(raw.get("last_tick_epoch"), 0.0))
    out["last_tick_utc"] = str(raw.get("last_tick_utc") or "")
    out["was_halted"] = bool(raw.get("was_halted", False))
    out["fleet_active_seconds_since_solve"] = max(
        0.0, _safe_float(raw.get("fleet_active_seconds_since_solve"), 0.0)
    )
    out["last_verified_total"] = max(0, _safe_int(raw.get("last_verified_total"), 0))
    out["last_step_back_solves"] = max(0, _safe_int(raw.get("last_step_back_solves"), 0))
    out["last_step_back_utc"] = str(raw.get("last_step_back_utc") or "")
    raw_ivs = raw.get("halted_intervals")
    if isinstance(raw_ivs, list):
        out["halted_intervals"] = [iv for iv in raw_ivs if isinstance(iv, dict)]
    raw_workers = raw.get("workers")
    if isinstance(raw_workers, dict):
        out["workers"] = {
            str(k): dict(v) for k, v in raw_workers.items() if isinstance(v, dict)
        }
    return out


def _save_overseer_state(cfg: FleetConfig, state: dict[str, Any]) -> None:
    sf = cfg.paths.overseer_state_file
    if cfg.paths.claims_dir.exists() and _is_link_or_junction(cfg.paths.claims_dir):
        return
    if sf.exists() and _is_link_or_junction(sf):
        return
    try:
        atomic_write_text(sf, json.dumps(state, indent=2, allow_nan=False) + "\n")
    except OSError:
        pass


def ack_step_back(cfg: FleetConfig) -> dict[str, Any]:
    """Acknowledge a completed systemic step-back review at the current verified solve total."""
    state = _load_overseer_state(cfg)
    velocity = compute_verified_solves_per_hour(cfg, state=state)
    total_verified = int(velocity["fleet"]["total_verified"])
    ov = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    every_n = max(1, _safe_int(ov.get("step_back_every_n_solves", 20), 20))
    acked_utc = utc_now_iso()

    state["last_step_back_solves"] = total_verified
    state["last_step_back_utc"] = acked_utc
    state["last_verified_total"] = max(int(state.get("last_verified_total", 0)), total_verified)

    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    _save_overseer_state(cfg, state)
    log_event(
        cfg,
        "overseer",
        "step_back_acked",
        touch_hb=False,
        total_verified=total_verified,
        next_due_at_solves=total_verified + every_n,
    )
    return {
        "ok": True,
        "last_step_back_solves": total_verified,
        "acked_utc": acked_utc,
        "step_back_every_n_solves": every_n,
        "next_due_at_solves": total_verified + every_n,
    }


def _extract_rerun_stem(filename: str) -> str | None:
    """Extract normalized base stem from a versioned scratch probe filename, or None if not versioned."""
    stem = Path(filename).stem
    if not stem or _REDUCTION_LEAF_RE.search(stem):
        return None
    m = _VERSIONED_SEP_RE.match(stem)
    if m:
        base = m.group(1).rstrip("._-").lower()
        return base if len(base) >= 2 else None
    m2 = _VERSIONED_COMPACT_RE.match(stem)
    if m2:
        base = m2.group(1).rstrip("._-").lower()
        if len(base) >= 2 and not re.search(r"\.[hr]$", base):
            return base
    return None


def _scan_worker_disk_activity(
    cfg: FleetConfig,
    worker: str,
    *,
    since_epoch: float,
    cutoff_48h: float,
    max_proof_bytes: int,
) -> dict[str, Any]:
    """Inspect a worker's production Lean files, scratch directory, and script writes safely (read-only)."""
    w_base = cfg.paths.worker_base(worker)
    w_oma = w_base / "open-math-agents"
    w_scratch = w_base / "scratch"

    prod_records: list[tuple[str, int, int, float, Path]] = []  # (rel, size, mtime_ns, mtime, path)
    recent_prod_lean_writes = 0
    latest_prod_lean_mtime = 0.0
    parity_prod_files: list[tuple[str, int, int]] = []
    allowlist: set[str] | None = None
    parity_threshold_base = int(max_proof_bytes * 0.90)

    for area in ("proofs", "reductions"):
        d = w_oma / area
        for fp in _iter_lean_files(d, recursive=False):
            try:
                if not fp.is_file():
                    continue
                st = fp.stat()
                if st.st_mtime < cutoff_48h:
                    continue
                rel = f"{area}/{fp.name}"
                prod_records.append((rel, st.st_size, st.st_mtime_ns, st.st_mtime, fp))
                if st.st_mtime > latest_prod_lean_mtime:
                    latest_prod_lean_mtime = st.st_mtime
                if st.st_mtime >= since_epoch:
                    recent_prod_lean_writes += 1
                    if st.st_size > parity_threshold_base:
                        if allowlist is None:
                            allowlist = _load_large_proof_allowlist_set(w_oma)
                        eff_max = _effective_proof_limit_bytes(
                            fp, max_proof_bytes, oma_dir=w_oma, cfg=cfg, allowlist=allowlist
                        )
                        if st.st_size > int(eff_max * 0.90):
                            parity_prod_files.append((rel, st.st_size, eff_max))
            except OSError:
                continue

    prod_records.sort(key=lambda r: r[0])
    if prod_records:
        h = hashlib.sha256()
        hash_contents = len(prod_records) <= 64
        for rel, sz, mt_ns, _, fp in prod_records:
            h.update(f"{rel}:{sz}:{mt_ns}\n".encode("utf-8"))
            if hash_contents and sz <= _LARGE_PROOF_MAX_BYTES:
                try:
                    h.update(hashlib.sha256(fp.read_bytes()).digest())
                except OSError:
                    pass
        prod_code_hash = h.hexdigest()[:24]
    else:
        prod_code_hash = ""

    recent_other_prod_writes = 0
    for fp in _iter_lean_files(w_oma / "statements", recursive=False):
        try:
            if fp.is_file() and fp.stat().st_mtime >= since_epoch:
                recent_other_prod_writes += 1
        except OSError:
            continue

    recent_meta_writes = 0
    oversized_scratch: list[tuple[str, int]] = []
    rerun_groups: dict[str, dict[str, Any]] = {}

    if w_scratch.is_dir() and not _is_link_or_junction(w_scratch):
        try:
            s_resolved = w_scratch.resolve()
        except OSError:
            s_resolved = None
        if s_resolved is not None:
            for dirpath, dirnames, filenames in os.walk(w_scratch, topdown=True, followlinks=False):
                dp = Path(dirpath)
                dirnames[:] = [
                    dn
                    for dn in dirnames
                    if dn != "__pycache__" and not _is_link_or_junction(dp / dn)
                ]
                for fn in filenames:
                    if fn.endswith(".pyc"):
                        continue
                    fp = dp / fn
                    if _is_link_or_junction(fp):
                        continue
                    try:
                        if not fp.resolve().is_relative_to(s_resolved):
                            continue
                        st = fp.lstat()
                        if not stat.S_ISREG(st.st_mode):
                            continue
                    except OSError:
                        continue
                    if st.st_mtime >= since_epoch:
                        recent_meta_writes += 1
                    if fn.endswith(".lean") and st.st_size > max_proof_bytes:
                        oversized_scratch.append((fn, st.st_size))
                    if st.st_mtime >= cutoff_48h:
                        stem = _extract_rerun_stem(fn)
                        if stem:
                            grp = rerun_groups.get(stem)
                            if grp is None:
                                rerun_groups[stem] = {
                                    "count": 1,
                                    "earliest_mtime": st.st_mtime,
                                    "latest_mtime": st.st_mtime,
                                }
                            else:
                                grp["count"] += 1
                                if st.st_mtime < grp["earliest_mtime"]:
                                    grp["earliest_mtime"] = st.st_mtime
                                if st.st_mtime > grp["latest_mtime"]:
                                    grp["latest_mtime"] = st.st_mtime

    # Also count recent script writes directly inside worker_base or worker_base/scripts
    for script_dir in (w_base, w_base / "scripts"):
        if not script_dir.is_dir() or _is_link_or_junction(script_dir):
            continue
        try:
            for child in script_dir.iterdir():
                if _is_link_or_junction(child) or not child.is_file():
                    continue
                if child.suffix.lower() not in _SCRIPT_SUFFIXES:
                    continue
                try:
                    if child.stat().st_mtime >= since_epoch:
                        recent_meta_writes += 1
                except OSError:
                    continue
        except OSError:
            continue

    oversized_scratch.sort(key=lambda item: (-item[1], item[0]))
    parity_prod_files.sort(key=lambda item: (-item[1], item[0]))

    return {
        "prod_code_hash": prod_code_hash,
        "latest_prod_lean_mtime": latest_prod_lean_mtime,
        "recent_prod_lean_writes": recent_prod_lean_writes,
        "recent_other_prod_writes": recent_other_prod_writes,
        "recent_meta_writes": recent_meta_writes,
        "oversized_scratch": oversized_scratch,
        "rerun_groups": rerun_groups,
        "parity_prod_files": parity_prod_files,
    }


def _extract_slot_worker(label: str, known_workers: set[str]) -> str:
    """Resolve worker ID from a CompileSlotGate slot label (e.g., 'compile:a', 'stage:solver-b')."""
    raw = str(label or "").strip().lower()
    if not raw:
        return ""
    if ":" in raw:
        prefix, rest = raw.split(":", 1)
        if prefix in ("compile", "stage", "lean", "worker", "solver"):
            cand = _normalize_attribution_worker(rest)
            if cand:
                return cand
        if prefix == "verify" and rest.startswith("atomic-"):
            cand = _normalize_attribution_worker(rest[len("atomic-") :])
            if cand:
                return cand
    cand = _normalize_attribution_worker(raw)
    if cand and cand in known_workers:
        return cand
    return ""


# ---------- Submitter, Refresher, Lock & Compile-Gate Summaries ----------


def _find_stale_git_and_batch_locks(cfg: FleetConfig) -> list[str]:
    stale: list[str] = []
    now = time.time()
    git_dir = cfg.paths.oma_root / ".git"
    if git_dir.is_dir():
        for rel in (
            Path("packed-refs.lock"),
            Path("refs/remotes/upstream/main.lock"),
        ):
            cand = git_dir / rel
            try:
                if cand.is_file() and (now - cand.stat().st_mtime) > 120.0:
                    stale.append(str(rel))
            except OSError:
                pass
        oma_refs = git_dir / "refs" / "oma"
        if oma_refs.is_dir() and not _is_link_or_junction(oma_refs):
            for lf in oma_refs.rglob("*.lock"):
                try:
                    if not _is_link_or_junction(lf) and lf.is_file() and (now - lf.stat().st_mtime) > 120.0:
                        stale.append(lf.relative_to(git_dir).as_posix())
                except OSError:
                    pass

    for oma_repo in cfg.paths.all_oma_repos():
        bdir = oma_repo / ".oma" / "batch"
        for lname in ("lock", "send.lock"):
            ldir = bdir / lname
            if ldir.is_dir() and not _oma_batch_lock_is_live(ldir):
                stale.append(f"{oma_repo.parent.name}/.oma/batch/{lname}")
    return stale


def _count_consecutive_send_failures(cfg: FleetConfig) -> int:
    rf = cfg.paths.handoff_results
    if not rf.is_file():
        return 0
    try:
        lines = rf.read_text(encoding="utf-8", errors="replace").splitlines()[-50:]
    except OSError:
        return 0
    send_rows: list[dict[str, Any]] = []
    for ln in lines:
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
            if isinstance(obj, dict) and (obj.get("event") or obj.get("kind")) == "send":
                send_rows.append(obj)
        except Exception:
            continue
    streak = 0
    for row in reversed(send_rows):
        if int(row.get("rc", 0)) != 0:
            streak += 1
        else:
            break
    return streak


def _refresher_summary(
    cfg: FleetConfig,
    *,
    claimed_pids: set[str] | None = None,
) -> dict[str, Any]:
    now = time.time()
    claimed = claimed_pids or set()
    hb_file = cfg.paths.heartbeats_dir / "refresher.json"
    hb_age: float | None = None
    last_error = ""
    if hb_file.is_file():
        try:
            hb = json.loads(hb_file.read_text(encoding="utf-8", errors="replace"))
            hb_age = round(max(0.0, now - float(hb.get("ts_epoch", hb_file.stat().st_mtime))), 1)
            last_error = str(hb.get("last_error", ""))
        except Exception:
            try:
                hb_age = round(max(0.0, now - hb_file.stat().st_mtime), 1)
            except OSError:
                pass

    queues: dict[str, Any] = {}
    has_valid_queue = False
    unclaimed_targets: set[str] = set()
    for key, qp in (("tree", cfg.paths.tree_queue), ("root", cfg.paths.root_queue)):
        if not qp.is_file():
            queues[f"{key}_age_sec"] = None
            queues[f"{key}_corrupt"] = False
            continue
        try:
            data = json.loads(qp.read_text(encoding="utf-8"))
            ts_ep = (
                float(data.get("refreshed_epoch", qp.stat().st_mtime))
                if isinstance(data, dict)
                else qp.stat().st_mtime
            )
            is_corrupt = not isinstance(data, dict) or not isinstance(data.get("items"), list)
            queues[f"{key}_age_sec"] = round(max(0.0, now - ts_ep), 1)
            queues[f"{key}_corrupt"] = is_corrupt
            if not is_corrupt:
                has_valid_queue = True
                for item in data["items"]:
                    if isinstance(item, str):
                        tid = clean_problem_id(item)
                        if tid and tid not in claimed:
                            unclaimed_targets.add(tid)
                    elif isinstance(item, dict):
                        tlist = item.get("targets")
                        if key == "tree" and isinstance(tlist, list) and tlist:
                            for t in tlist:
                                tid = clean_problem_id(str(t or ""))
                                if tid and tid not in claimed:
                                    unclaimed_targets.add(tid)
                        else:
                            tid = clean_problem_id(
                                str(item.get("target") or item.get("id") or item.get("rid") or "")
                            )
                            if tid and tid not in claimed:
                                unclaimed_targets.add(tid)
        except Exception:
            queues[f"{key}_age_sec"] = None
            queues[f"{key}_corrupt"] = True

    return {
        "heartbeat_age_sec": hb_age,
        "last_error": last_error,
        "has_queue_files": has_valid_queue,
        "unclaimed_items": len(unclaimed_targets) if has_valid_queue else None,
        **queues,
    }


def _submitter_summary(cfg: FleetConfig) -> dict[str, Any]:
    counts: dict[str, int] = {}
    now = time.time()
    oldest_pending_sec = 0.0
    oldest_processing_sec = 0.0
    for name, d in (
        ("pending", cfg.paths.handoff_pending),
        ("processing", cfg.paths.handoff_processing),
        ("done", cfg.paths.handoff_done),
        ("raced", cfg.paths.handoff_raced),
        ("failed", cfg.paths.handoff_failed),
    ):
        n = 0
        if d.is_dir():
            try:
                for p in d.glob("*.json"):
                    n += 1
                    if name == "pending":
                        try:
                            age = max(0.0, now - p.stat().st_mtime)
                            if age > oldest_pending_sec:
                                oldest_pending_sec = age
                        except OSError:
                            pass
                    elif name == "processing":
                        try:
                            age = max(0.0, now - p.stat().st_mtime)
                            if age > oldest_processing_sec:
                                oldest_processing_sec = age
                        except OSError:
                            pass
            except OSError:
                pass
        counts[name] = n

    site_total = 0
    site_rejected = 0
    sent_prs = 0
    queue_total = 0
    sending_total = 0
    per_repo_unsent: dict[str, int] = {}
    for oma_repo in cfg.paths.all_oma_repos():
        bdir = oma_repo / ".oma" / "batch"
        repo_owner = oma_repo.parent.name
        q_n = 0
        s_n = 0
        for key, fn in (("site", "site.tsv"), ("sent", "sent.tsv"), ("queue", "queue.tsv"), ("sending", "sending.tsv")):
            fp = bdir / fn
            if not fp.is_file():
                continue
            try:
                if key == "site":
                    acc, rej = parse_batch_tsv_entries(fp, is_site_tsv=True)
                    site_total += len(acc)
                    site_rejected += rej
                elif key == "sent":
                    acc, _ = parse_batch_tsv_entries(fp, is_site_tsv=False)
                    sent_prs += len(acc)
                elif key == "queue":
                    acc, _ = parse_batch_tsv_entries(fp, is_site_tsv=False)
                    q_n = len(acc)
                    queue_total += q_n
                else:
                    acc, _ = parse_batch_tsv_entries(fp, is_site_tsv=False)
                    s_n = len(acc)
                    sending_total += s_n
            except OSError:
                continue
        if q_n + s_n > 0:
            per_repo_unsent[repo_owner] = q_n + s_n

    hb_struct = read_submitter_heartbeats(cfg)
    hbs_age: dict[str, float] = {f"daemon_{k}": v["age_sec"] for k, v in hb_struct.items()}
    consecutive_send_failures = _count_consecutive_send_failures(cfg)
    stale_locks = _find_stale_git_and_batch_locks(cfg)

    return {
        "handoff": counts,
        "oldest_pending_sec": round(oldest_pending_sec, 1),
        "oldest_pending_min": round(oldest_pending_sec / 60.0, 1),
        "oldest_processing_sec": round(oldest_processing_sec, 1),
        "batch": {
            "queue": queue_total,
            "sending": sending_total,
            "sent_prs": sent_prs,
            "site_receipts": site_total,
            "site_rejected": site_rejected,
            "per_repo_unsent": per_repo_unsent,
        },
        "heartbeats": hb_struct,
        "heartbeats_age_sec": hbs_age,
        "consecutive_send_failures": consecutive_send_failures,
        "stale_locks": stale_locks,
    }


def _detect_lock_collisions(cfg: FleetConfig, locks: list[dict[str, Any]]) -> list[str]:
    """Detect active cross-worker ancestor/twin or parallel-branch collisions."""
    collisions: list[str] = []
    if len(locks) < 2:
        return collisions
    twins = load_twins_map(cfg.paths.oma_root)
    seen_pairs: set[tuple[str, str]] = set()
    for i, a in enumerate(locks):
        wa = str(a.get("solver", "")).strip()
        pa = str(a.get("problem", ""))
        if not wa or not pa:
            continue
        lin_a = set(lineage_ids(cfg, pa, twins_map=twins))
        branches_a = set(all_parent_branches(pa))
        for b in locks[i + 1 :]:
            wb = str(b.get("solver", "")).strip()
            pb = str(b.get("problem", ""))
            if not wb or not pb or wa == wb:
                continue
            pair_key = tuple(sorted((f"{wa}:{pa}", f"{wb}:{pb}")))
            if pair_key in seen_pairs:
                continue
            lin_b = set(lineage_ids(cfg, pb, twins_map=twins))
            if pa in lin_b or pb in lin_a:
                seen_pairs.add(pair_key)
                collisions.append(f"ancestor/twin ({wa}:{pa} vs {wb}:{pb})")
                continue
            branches_b = set(all_parent_branches(pb))
            for par_a, br_a in branches_a:
                for par_b, br_b in branches_b:
                    if par_a == par_b and br_a != br_b:
                        seen_pairs.add(pair_key)
                        collisions.append(f"parallel-branch ({wa}:{pa} vs {wb}:{pb})")
                        break
    return collisions


def _read_compile_gate_snapshot(
    cfg: FleetConfig,
    budget: Any,
    *,
    read_only: bool = True,
) -> dict[str, Any]:
    """Read live compile slots and FIFO wait tickets without creating dirs or unlinking live files."""
    slots_dir = cfg.paths.slots_dir
    if not slots_dir.is_dir():
        return {
            "active_slots": [],
            "waiting_tickets": [],
            "active_count": 0,
            "waiting_count": 0,
            "max_slots": budget.max_concurrent_compiles,
        }

    gate = CompileSlotGate(cfg, budget=budget)
    snap_fn = getattr(gate, "snapshot", None)
    if callable(snap_fn):
        try:
            res = snap_fn(reap=not read_only)
            if isinstance(res, dict):
                return res
        except TypeError:
            res = snap_fn()
            if isinstance(res, dict):
                return res

    # Fallback when CompileSlotGate lacks .snapshot(): strictly read-only when read_only=True
    now = time.time()
    res_cfg = cfg.data.get("resources", {}) or {}
    compile_timeout = _safe_float(res_cfg.get("compile_timeout_sec", 600), 600.0)
    if compile_timeout <= 0:
        compile_timeout = 600.0
    slot_max_age = max(3600.0, compile_timeout + 300.0)
    wait_timeout = _safe_float(res_cfg.get("slot_wait_timeout_sec", 900), 900.0)
    if wait_timeout <= 0:
        wait_timeout = 900.0
    ticket_max_age = max(960.0, wait_timeout + 60.0)

    active_slots: list[dict[str, Any]] = []
    if not read_only:
        for rec in gate.active_slots():
            started = float(rec.get("ts") or now)
            active_slots.append(
                {
                    "slot": str(rec.get("slot") or ""),
                    "label": str(rec.get("label") or "compile"),
                    "pid": int(rec.get("pid") or 0) or None,
                    "age_sec": round(max(0.0, now - started), 1),
                }
            )
    else:
        for p in sorted(slots_dir.glob("slot_*.lock")):
            try:
                meta = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                started = float(meta.get("ts") or p.stat().st_mtime)
                if lock_owner_is_alive(meta) and (now - started) < slot_max_age:
                    active_slots.append(
                        {
                            "slot": p.name,
                            "label": str(meta.get("label") or "compile"),
                            "pid": int(meta.get("pid") or 0) or None,
                            "age_sec": round(max(0.0, now - started), 1),
                        }
                    )
            except Exception:
                try:
                    age = now - p.stat().st_mtime
                    if age <= 30.0:
                        active_slots.append(
                            {
                                "slot": p.name,
                                "label": "compile",
                                "pid": None,
                                "age_sec": round(max(0.0, age), 1),
                            }
                        )
                except OSError:
                    continue

    waiting: list[dict[str, Any]] = []
    for tp in sorted(slots_dir.glob("wait_*.ticket")):
        try:
            st = tp.stat()
            meta = json.loads(tp.read_text(encoding="utf-8", errors="replace"))
            started = float(meta.get("ts") or st.st_mtime)
            if lock_owner_is_alive(meta) and (now - started) <= ticket_max_age:
                waiting.append(
                    {
                        "label": str(meta.get("label") or "waiting"),
                        "pid": int(meta.get("pid") or 0) or None,
                        "wait_sec": round(max(0.0, now - started), 1),
                    }
                )
        except Exception:
            continue

    return {
        "active_slots": active_slots,
        "waiting_tickets": waiting,
        "active_count": len(active_slots),
        "waiting_count": len(waiting),
        "max_slots": budget.max_concurrent_compiles,
    }


def _try_read_hygiene_snapshot(cfg: FleetConfig, now: float) -> dict[str, Any] | None:
    """Return cached hygiene audit snapshot if present and strictly fresher than 120s (read-only)."""
    sf = cfg.paths.hygiene_snapshot_file
    if _is_link_or_junction(sf) or not sf.is_file():
        return None
    try:
        st = sf.stat()
        obj = json.loads(sf.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None

    nested_audit = obj.get("audit") if isinstance(obj.get("audit"), dict) else None
    snap_ts = _parse_iso_epoch(obj.get("ts_epoch")) or _parse_iso_epoch(obj.get("ts"))
    if snap_ts is None and nested_audit is not None:
        snap_ts = _parse_iso_epoch(nested_audit.get("ts_epoch")) or _parse_iso_epoch(nested_audit.get("ts"))
    if snap_ts is None:
        snap_ts = st.st_mtime
    if snap_ts > now + 60.0:
        return None

    age_sec = max(now - snap_ts, now - st.st_mtime)
    if age_sec >= _SNAPSHOT_MAX_AGE_SEC:
        return None

    if isinstance(obj.get("audit"), dict) and "workers" in obj["audit"]:
        cached = dict(obj["audit"])
    elif "workers" in obj and "fleet_flags" in obj:
        cached = dict(obj)
    else:
        return None

    cached["from_snapshot"] = True
    cached["snapshot_age_sec"] = round(max(0.0, age_sec), 1)
    return cached


def _latest_resume_epoch(
    events: list[dict[str, Any]],
    after_epoch: float,
    up_to_epoch: float,
    *,
    worker: str = "",
    pool_name: str = "",
) -> float | None:
    """Return latest resume/unblock (or worker/pool cooldown expiration) timestamp in (after_epoch, up_to_epoch]."""
    latest: float | None = None
    for ev in events:
        if not isinstance(ev, dict):
            continue
        ts_ep = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts"))
        if ts_ep is None or ts_ep <= after_epoch or ts_ep > up_to_epoch:
            continue
        kind = str(ev.get("kind") or "")
        matched = kind in ("resume", "unblock_external")
        if not matched and worker and kind == "pool_cooldown_expired":
            scope = str(ev.get("scope") or "").strip().lower()
            target = str(ev.get("target") or "").strip().lower()
            if scope == "pool" and pool_name and target == pool_name:
                matched = True
            elif scope != "pool" and _normalize_attribution_worker(target or ev.get("worker")) == worker:
                matched = True
        if matched and (latest is None or ts_ep > latest):
            latest = ts_ep
    return latest


def run_audit(
    cfg: FleetConfig,
    window_minutes: int = 20,
    host: HostSnapshot | None = None,
    read_only: bool = True,
    from_snapshot: bool = False,
) -> dict[str, Any]:
    """Run full Layer 1 + Layer 2 fleet telemetry audit (100% harness-agnostic)."""
    now = time.time()
    if from_snapshot:
        cached = _try_read_hygiene_snapshot(cfg, now)
        if cached is not None:
            return cached

    since = now - window_minutes * 60.0
    cutoff_48h = now - 48.0 * 3600.0
    all_events = read_events(cfg, since_epoch=0.0, max_lines=50000)
    events = [
        e
        for e in all_events
        if (_parse_iso_epoch(e.get("ts_epoch")) or _parse_iso_epoch(e.get("ts")) or 0.0) >= since
    ]

    locks = list_active_locks(cfg) if cfg.paths.claims_dir.is_dir() else []
    locks_by_worker: dict[str, list[dict[str, Any]]] = {}
    for lk in locks:
        locks_by_worker.setdefault(str(lk.get("solver", "")).strip(), []).append(lk)

    ov_cfg = cfg.data.get("overseer", {}) if isinstance(cfg.data.get("overseer"), dict) else {}
    claim_warn = _safe_float(ov_cfg.get("claim_warn_minutes", 20), 20.0)
    idle_warn = _safe_float(ov_cfg.get("idle_warn_minutes", 25), 25.0)
    max_proof_bytes = _safe_int(ov_cfg.get("max_proof_bytes", 524288), 524288)
    backlog_warn_count = _safe_int(ov_cfg.get("backlog_warn_count", 15), 15)
    backlog_warn_oldest_min = _safe_float(ov_cfg.get("backlog_warn_oldest_min", 20), 20.0)
    asym_ratio = _safe_float(ov_cfg.get("asymmetry_harvest_ratio", 2.0), 2.0)
    step_back_every = _safe_int(ov_cfg.get("step_back_every_n_solves", 20), 20)
    max_meta_ratio = _safe_float(ov_cfg.get("max_meta_write_ratio", 0.70), 0.70)
    max_rerun_series = max(2, _safe_int(ov_cfg.get("max_rerun_series", 4), 4))
    cross_retry_thresh = max(
        2, _safe_int(ov_cfg.get("cross_window_retry_threshold", _DEFAULT_CROSS_WINDOW_RETRY_THRESHOLD), 6)
    )
    milestone_stall_sec = max(
        600.0, _safe_float(ov_cfg.get("milestone_stall_minutes", _DEFAULT_MILESTONE_STALL_MINUTES), 90.0) * 60.0
    )

    halt = halt_state(cfg)
    ext_blocker = read_external_blocker(cfg)
    is_halted = bool(halt["paused"] or halt["blocked_external"])
    cooldowns = get_active_cooldowns(cfg, prune_expired=not read_only)
    cooling_set = set(cooldowns.get("cooling_worker_ids") or [])

    state = _load_overseer_state(cfg)
    prev_tick = float(state.get("last_tick_epoch") or 0.0)
    was_halted = bool(state.get("was_halted", False))

    solves = _collect_verified_solves(cfg, all_events)
    fleet_halts, worker_halts = _build_halt_and_cooldown_intervals(cfg, all_events, state, now)
    velocity = compute_verified_solves_per_hour(cfg, state=state, _events=all_events, _now=now)
    total_verified = int(velocity["fleet"]["total_verified"])

    latest_fleet_solve_epoch = max((float(s["ts_epoch"]) for s in solves), default=0.0)
    latest_worker_solve_epoch: dict[str, float] = {}
    for s in solves:
        sw = str(s.get("worker") or "")
        ts_ep = float(s["ts_epoch"])
        if sw and ts_ep > latest_worker_solve_epoch.get(sw, 0.0):
            latest_worker_solve_epoch[sw] = ts_ep

    # Advance fleet active clock (frozen when paused or externally blocked; never charge halted gaps on resume)
    fleet_active_sec = float(state.get("fleet_active_seconds_since_solve") or 0.0)
    fleet_active_delta = 0.0
    if prev_tick > 0.0 and now > prev_tick:
        if is_halted:
            fleet_active_delta = 0.0
        elif was_halted:
            res_ts = _latest_resume_epoch(all_events, prev_tick, now)
            if res_ts is not None and now > res_ts:
                halted_after = _overlap_seconds(fleet_halts, res_ts, now)
                fleet_active_delta = max(0.0, (now - res_ts) - halted_after)
            else:
                fleet_active_delta = 0.0
        else:
            halted_ov = _overlap_seconds(fleet_halts, prev_tick, now)
            fleet_active_delta = max(0.0, (now - prev_tick) - halted_ov)

    prev_verified_total = int(state.get("last_verified_total") or 0)
    if total_verified > prev_verified_total or (prev_tick > 0.0 and latest_fleet_solve_epoch > prev_tick):
        if is_halted or latest_fleet_solve_epoch <= 0.0:
            fleet_active_sec = 0.0
        else:
            halted_since_solve = _overlap_seconds(fleet_halts, latest_fleet_solve_epoch, now)
            fleet_active_sec = max(0.0, min(fleet_active_delta, max(0.0, (now - latest_fleet_solve_epoch) - halted_since_solve)))
    else:
        fleet_active_sec += fleet_active_delta

    state["fleet_active_seconds_since_solve"] = round(fleet_active_sec, 2)
    state["last_verified_total"] = total_verified
    state["was_halted"] = is_halted
    state["last_tick_epoch"] = round(now, 2)
    state["last_tick_utc"] = utc_now_iso()
    state["halted_intervals"] = [
        {"start": round(s, 2), "end": round(e, 2)}
        for s, e in fleet_halts
        if e >= now - _STATE_INTERVAL_RETENTION_SEC
    ][-100:]

    # Host snapshot, resource budget, and compile gate (computed BEFORE worker loop for active liveness!)
    snap = host if host is not None else probe_host()
    budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
    gate_snap = _read_compile_gate_snapshot(cfg, budget, read_only=read_only)
    slots_active = int(gate_snap.get("active_count", len(gate_snap.get("active_slots", []))))
    slots_max = int(gate_snap.get("max_slots", budget.max_concurrent_compiles))

    # Union of configured workers + any active lock/heartbeat worker IDs (excluding reserved IDs)
    uninitialized_no_config = not cfg.config_path.is_file() and not cfg.paths.claims_dir.is_dir()
    worker_list: list[str] = [] if uninitialized_no_config else list(cfg.worker_names)
    known_set = set(worker_list)
    reserved_non_workers = set(RESERVED_WORKER_IDS) | {""}
    for w_extra in sorted(locks_by_worker.keys()):
        if w_extra not in reserved_non_workers and not w_extra.startswith("submitter") and w_extra not in known_set:
            worker_list.append(w_extra)
            known_set.add(w_extra)
    if cfg.paths.heartbeats_dir.is_dir():
        for hbf in sorted(cfg.paths.heartbeats_dir.glob("*.json")):
            wn = hbf.stem
            if wn not in reserved_non_workers and not wn.startswith("submitter") and wn not in known_set:
                worker_list.append(wn)
                known_set.add(wn)

    # Map active CompileSlotGate slots -> worker -> list of slot ages (minutes)
    active_slots_by_worker: dict[str, list[float]] = {}
    for slot in gate_snap.get("active_slots", []) or []:
        if not isinstance(slot, dict):
            continue
        sw = _extract_slot_worker(str(slot.get("label") or ""), known_set)
        if sw:
            age_min = max(0.0, _safe_float(slot.get("age_sec"), 0.0) / 60.0)
            active_slots_by_worker.setdefault(sw, []).append(age_min)

    # Pre-index per-worker recent failure events and 48h handoff timestamps
    failure_events_by_worker: dict[str, list[float]] = {}
    latest_handoff_48h_by_worker: dict[str, float] = {}
    lookback_fail_start = now - max(window_minutes * 60.0, 4.0 * 3600.0)
    for ev in all_events:
        if not isinstance(ev, dict):
            continue
        ew = _normalize_attribution_worker(ev.get("worker"))
        if not ew:
            continue
        ts_ep = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts"))
        if ts_ep is None:
            continue
        kind = str(ev.get("kind") or "")
        is_fail = (
            (kind == "compile" and _safe_int(ev.get("rc", 0), 0) != 0)
            or kind in ("compile_lint_fail", "submit_fail")
        )
        if is_fail and ts_ep >= lookback_fail_start:
            failure_events_by_worker.setdefault(ew, []).append(ts_ep)
        if kind in ("handoff", "atomic_handoff", "atomic_submit_ok", "submit_ok") and ts_ep >= cutoff_48h:
            if ts_ep > latest_handoff_48h_by_worker.get(ew, 0.0):
                latest_handoff_48h_by_worker[ew] = ts_ep

    workers_state = state.setdefault("workers", {})
    workers_report: list[dict[str, Any]] = []
    fleet_parity_files: list[str] = []

    for w in worker_list:
        w_events = [e for e in events if _normalize_attribution_worker(e.get("worker")) == w]
        compiles = [e for e in w_events if e.get("kind") in ("compile", "compile_lint_fail")]
        compile_fails = [
            e
            for e in w_events
            if (e.get("kind") == "compile" and _safe_int(e.get("rc", 0), 0) != 0)
            or e.get("kind") == "compile_lint_fail"
        ]
        discovers = [e for e in w_events if e.get("kind") == "discover"]
        claims_ev = [e for e in w_events if e.get("kind") == "claim"]
        handoffs = [e for e in w_events if e.get("kind") in ("handoff", "atomic_submit_ok", "atomic_handoff")]
        raced_mid = [e for e in w_events if e.get("kind") == "raced_mid_flight"]
        submit_fails = [e for e in w_events if e.get("kind") == "submit_fail"]
        unread_inbox = len(read_inbox(cfg, w, unread_only=True))

        pool_cfg = cfg.worker_pool(w)
        pool_name = str(pool_cfg.get("name") or "") if isinstance(pool_cfg, dict) else ""
        cd_rec = is_worker_cooling_down(cfg, w)
        is_cooling = cd_rec is not None
        if is_cooling:
            cooling_set.add(w)

        disk = _scan_worker_disk_activity(
            cfg,
            w,
            since_epoch=since,
            cutoff_48h=cutoff_48h,
            max_proof_bytes=max_proof_bytes,
        )

        # Update per-worker persistent cross-window state
        prev_ws = workers_state.get(w) if isinstance(workers_state.get(w), dict) else {}
        w_was_cooling = bool(prev_ws.get("was_cooling_down", False))
        w_active_sec = max(0.0, _safe_float(prev_ws.get("active_seconds_since_solve"), 0.0))
        w_prev_verified = max(0, _safe_int(prev_ws.get("last_verified_total"), 0))
        w_cur_verified = int(velocity["by_worker"].get(w, {}).get("total", 0))
        w_latest_solve = latest_worker_solve_epoch.get(w, 0.0)
        w_ivs = worker_halts.get(w, fleet_halts)

        w_halted_now = is_halted or is_cooling
        w_was_halted = was_halted or w_was_cooling
        w_active_delta = 0.0
        if prev_tick > 0.0 and now > prev_tick:
            if w_halted_now:
                w_active_delta = 0.0
            elif w_was_halted:
                res_ts = _latest_resume_epoch(all_events, prev_tick, now, worker=w, pool_name=pool_name)
                if res_ts is not None and now > res_ts:
                    w_active_delta = max(0.0, (now - res_ts) - _overlap_seconds(w_ivs, res_ts, now))
                else:
                    w_active_delta = 0.0
            else:
                w_active_delta = max(0.0, (now - prev_tick) - _overlap_seconds(w_ivs, prev_tick, now))

        if w_cur_verified > w_prev_verified or (prev_tick > 0.0 and w_latest_solve > prev_tick):
            if w_halted_now or w_latest_solve <= 0.0:
                w_active_sec = 0.0
            else:
                h_since = _overlap_seconds(w_ivs, w_latest_solve, now)
                w_active_sec = max(0.0, min(w_active_delta, max(0.0, (now - w_latest_solve) - h_since)))
        else:
            w_active_sec += w_active_delta

        # Code-write-aware CROSS_WINDOW_RETRY_BURN tracking (reset_on_code_write + reset on verified solve)
        prev_retry_count = max(0, _safe_int(prev_ws.get("retry_burn_count"), 0))
        prev_fail_wm = max(0.0, _safe_float(prev_ws.get("last_failure_epoch"), 0.0))
        prev_code_hash = str(prev_ws.get("last_code_hash") or "")
        prev_win_fails = max(0, _safe_int(prev_ws.get("windows_with_failures"), 0))
        has_prev_ws = bool(prev_ws)

        cur_code_hash = str(disk["prod_code_hash"])
        latest_code_mtime = float(disk["latest_prod_lean_mtime"])
        w_fail_ts = sorted(failure_events_by_worker.get(w, []))

        retry_count = prev_retry_count
        fail_wm = prev_fail_wm
        win_fails = prev_win_fails

        # 1) Reset if a verified solve landed after the previous failure watermark
        if w_cur_verified > w_prev_verified or (w_latest_solve > 0.0 and w_latest_solve >= fail_wm):
            retry_count = 0
            win_fails = 0
            if w_latest_solve > fail_wm:
                fail_wm = w_latest_solve

        # 2) reset_on_code_write: reset if worker materially modified a .lean file in proofs/ or reductions/
        code_changed = (
            has_prev_ws
            and cur_code_hash != prev_code_hash
            and bool(cur_code_hash)
            and latest_code_mtime > 0.0
        )
        if code_changed:
            retry_count = 0
            win_fails = 0
            # Only count failures strictly after the material code write (small 50ms tolerance for FS mtime granularity)
            write_floor = max(fail_wm, latest_code_mtime - 0.05)
            new_fails = [t for t in w_fail_ts if t > write_floor]
        else:
            new_fails = [t for t in w_fail_ts if t > fail_wm]

        if new_fails:
            retry_count += len(new_fails)
            fail_wm = max(fail_wm, new_fails[-1])
            win_fails += 1

        workers_state[w] = {
            "active_seconds_since_solve": round(w_active_sec, 2),
            "was_cooling_down": is_cooling,
            "last_verified_total": w_cur_verified,
            "retry_burn_count": retry_count,
            "windows_with_failures": win_fails,
            "last_failure_epoch": round(fail_wm, 3),
            "last_code_hash": cur_code_hash,
            "last_code_mtime": round(latest_code_mtime, 3),
            "cooldown_intervals": [
                {"start": round(s, 2), "end": round(e, 2)}
                for s, e in w_ivs
                if e >= now - _STATE_INTERVAL_RETENTION_SEC
            ][-50:],
        }

        # Worker heartbeat & active liveness computation
        hb_file = cfg.paths.heartbeats_dir / f"{w}.json"
        hb_age_min: float | None = None
        last_action = ""
        if hb_file.is_file():
            try:
                hb = json.loads(hb_file.read_text(encoding="utf-8"))
                hb_age_min = round(max(0.0, (now - float(hb.get("ts_epoch", hb_file.stat().st_mtime))) / 60.0), 1)
                last_action = str(hb.get("kind", ""))
            except Exception:
                try:
                    hb_age_min = round(max(0.0, (now - hb_file.stat().st_mtime) / 60.0), 1)
                except OSError:
                    pass

        w_locks = locks_by_worker.get(w, [])
        w_slot_ages = active_slots_by_worker.get(w, [])
        has_active_compile_slot = bool(w_slot_ages)

        liveness_candidates: list[float] = []
        if hb_age_min is not None:
            liveness_candidates.append(hb_age_min)
        if w_locks:
            liveness_candidates.append(min(float(lk.get("heartbeat_age_min", lk["age_min"])) for lk in w_locks))
        if w_slot_ages:
            liveness_candidates.append(min(w_slot_ages))
        liveness_age_min: float | None = round(min(liveness_candidates), 1) if liveness_candidates else None

        flags: list[str] = []

        # CLAIM_OVER_20M strictly uses immutable claimed_utc (age_min), never renewed mtime!
        for lk in w_locks:
            if lk["age_min"] >= claim_warn:
                flags.append(f"CLAIM_OVER_{int(claim_warn)}M ({lk['problem']}: {lk['age_min']}m)")

        # IDLE_OR_STALLED & MILESTONE_STALL suppressed while cooling down, halted, or holding an active compile slot
        if not is_cooling and not is_halted:
            if liveness_age_min is not None and liveness_age_min >= idle_warn and not has_active_compile_slot:
                flags.append(f"IDLE_OR_STALLED ({liveness_age_min}m)")
            if w_active_sec >= milestone_stall_sec and not has_active_compile_slot:
                flags.append(f"MILESTONE_STALL ({round(w_active_sec / 60.0, 1)}m active without verified solve)")

        # Disk-mtime-aware ZERO_COMPILE_SHOPPING (do not flag if worker wrote/updated a prod .lean file in window)
        if (
            len(discovers) + len(claims_ev) >= 4
            and len(compiles) == 0
            and len(handoffs) == 0
            and disk["recent_prod_lean_writes"] == 0
        ):
            flags.append("ZERO_COMPILE_SHOPPING")

        if len(compile_fails) >= 6 and len(handoffs) == 0:
            flags.append(f"HIGH_COMPILE_RETRY_BURN ({len(compile_fails)} failed compiles)")

        if retry_count >= cross_retry_thresh and (win_fails >= 2 or retry_count > len(compile_fails)):
            flags.append(
                f"CROSS_WINDOW_RETRY_BURN ({retry_count} failures across windows without prod .lean edit/solve)"
            )

        # META_WORK_RATIO: scratch/script writes > max_meta_write_ratio with >= 4 writes and 0 prod .lean writes
        total_recent_writes = (
            disk["recent_meta_writes"] + disk["recent_prod_lean_writes"] + disk["recent_other_prod_writes"]
        )
        if (
            total_recent_writes >= 4
            and disk["recent_prod_lean_writes"] == 0
            and (disk["recent_meta_writes"] / total_recent_writes) > max_meta_ratio
        ):
            ratio_pct = round(100.0 * disk["recent_meta_writes"] / total_recent_writes)
            flags.append(
                f"META_WORK_RATIO ({disk['recent_meta_writes']}/{total_recent_writes} = {ratio_pct}% meta/scratch, 0 prod .lean)"
            )

        # RERUN_SERIES_BLOAT: >= max_rerun_series versioned probe files sharing stem in 48h without handoff
        last_ho = latest_handoff_48h_by_worker.get(w, 0.0)
        best_series: tuple[str, int] | None = None
        for stem, grp in disk["rerun_groups"].items():
            if grp["count"] >= max_rerun_series and last_ho < grp["earliest_mtime"]:
                if best_series is None or grp["count"] > best_series[1]:
                    best_series = (stem, grp["count"])
        if best_series is not None:
            flags.append(
                f"RERUN_SERIES_BLOAT ({best_series[0]}: {best_series[1]} versioned scratch files in 48h without handoff)"
            )

        # OVERSIZED_SCRATCH: .lean file in scratch/ exceeding max_proof_bytes
        if disk["oversized_scratch"]:
            top_name, top_sz = disk["oversized_scratch"][0]
            flags.append(
                f"OVERSIZED_SCRATCH ({top_name}: {top_sz / 1024:.1f} KiB > {max_proof_bytes / 1024:.0f} KiB)"
            )

        # DOWNSTREAM_LIMIT_PARITY: production .lean file > 90% of effective max_proof_bytes
        if disk["parity_prod_files"]:
            p_rel, p_sz, p_lim = disk["parity_prod_files"][0]
            flags.append(
                f"DOWNSTREAM_LIMIT_PARITY ({p_rel}: {p_sz / 1024:.1f} KiB > 90% of {p_lim / 1024:.0f} KiB)"
            )
            fleet_parity_files.append(f"{w}:{p_rel}")

        if w not in cfg.worker_names:
            flags.append("UNCONFIGURED_WORKER")

        if is_cooling:
            w_state_label = "QUOTA_COOLDOWN"
        elif halt["blocked_external"]:
            w_state_label = "BLOCKED_EXTERNAL"
        elif halt["paused"]:
            w_state_label = "PAUSED"
        elif has_active_compile_slot:
            w_state_label = "COMPILING"
        elif w_locks:
            w_state_label = "ACTIVE"
        else:
            w_state_label = "IDLE"

        workers_report.append(
            {
                "worker": w,
                "state": w_state_label,
                "pool": pool_name,
                "harness": cfg.worker_harness(w),
                "cooldown": cd_rec,
                "idle_min": liveness_age_min,
                "hb_age_min": hb_age_min,
                "active_compile_slot": has_active_compile_slot,
                "active_seconds_since_solve": round(w_active_sec, 1),
                "retry_burn_count": retry_count,
                "last_action": last_action,
                "unread_inbox": unread_inbox,
                "verified_solves_per_hour": velocity["by_worker"].get(
                    w, {"1h": 0.0, "4h": 0.0, "24h": 0.0, "total": 0, "counts": {"1h": 0, "4h": 0, "24h": 0}}
                ),
                "active_claims": [
                    {
                        "problem": l["problem"],
                        "age_min": l["age_min"],
                        "heartbeat_age_min": l.get("heartbeat_age_min", l["age_min"]),
                    }
                    for l in w_locks
                ],
                "window_stats": {
                    "discover": len(discovers),
                    "claim": len(claims_ev),
                    "compile": len(compiles),
                    "compile_fail": len(compile_fails),
                    "handoff": len(handoffs),
                    "raced_mid_flight": len(raced_mid),
                    "submit_fail": len(submit_fails),
                },
                "flags": flags or [_NO_AUTO_FLAGS_LABEL],
            }
        )

    backend_name = "local"
    backend_err = ""
    try:
        backend = load_backend(cfg)
        backend_name = getattr(backend, "name", "unknown")
        if hasattr(backend, "resource_status") and callable(getattr(backend, "resource_status")):
            rs = backend.resource_status()
            if isinstance(rs, dict):
                rs_active = rs.get("compile_slots_active")
                rs_max = rs.get("compile_slots_max")
                if _is_real_int(rs_active):
                    slots_active = rs_active
                if _is_real_int(rs_max):
                    slots_max = rs_max
    except Exception as exc:
        backend_name = "error"
        backend_err = str(exc)

    claimed_pids = {str(lk.get("problem") or "") for lk in locks if lk.get("problem")}
    sub = _submitter_summary(cfg)
    ref = _refresher_summary(cfg, claimed_pids=claimed_pids)
    sys_summary = summarize_ledger(cfg)
    open_rescues = list_rescue_bundles(cfg, include_claimed=False, include_closed=False)

    fleet_flags: list[str] = []

    if backend_err:
        fleet_flags.append(f"BACKEND_LOAD_ERROR ({backend_err[:80]})")
    if sub["handoff"]["failed"] > 0:
        fleet_flags.append(f"HANDOFF_FAILURES ({sub['handoff']['failed']})")

    # BACKLOG_PRESSURE: pending count >= backlog_warn_count OR oldest pending age >= backlog_warn_oldest_min
    pending_n = int(sub["handoff"]["pending"])
    oldest_pend_min = float(sub["oldest_pending_min"])
    if pending_n >= backlog_warn_count or (pending_n > 0 and oldest_pend_min >= backlog_warn_oldest_min):
        fleet_flags.append(f"BACKLOG_PRESSURE (pending={pending_n}, oldest={oldest_pend_min:.1f}m)")

    alive_submitters = {k for k, v in sub["heartbeats"].items() if v.get("alive")}
    if pending_n > 0 and not alive_submitters:
        fleet_flags.append("SUBMITTER_OFFLINE_WITH_PENDING")
    if sub["handoff"]["processing"] > 0 and (not alive_submitters or sub["oldest_processing_sec"] > 2400.0):
        fleet_flags.append(f"STALE_PROCESSING ({sub['handoff']['processing']})")
    for sname in cfg.submitter_names:
        unsent_n = sub["batch"]["per_repo_unsent"].get(sname, 0)
        if unsent_n > 0 and sname not in alive_submitters:
            fleet_flags.append(f"OFFLINE_SUBMITTER_UNSENT ({sname}: {unsent_n})")
        elif len(cfg.submitter_names) > 1 and sname in sub["heartbeats"] and sname not in alive_submitters:
            fleet_flags.append(f"SUBMITTER_OFFLINE ({sname})")
    if sub["consecutive_send_failures"] >= 3:
        fleet_flags.append(f"REPEATED_SEND_FAILURES ({sub['consecutive_send_failures']})")
    if sub["stale_locks"]:
        fleet_flags.append(f"STALE_GIT_OR_BATCH_LOCKS ({len(sub['stale_locks'])})")

    refresh_int = _safe_float(cfg.data.get("discovery", {}).get("refresh_interval_sec", 480), 480.0)
    stale_q_thresh = max(1800.0, refresh_int * 3.0)
    if ref["tree_corrupt"] or ref["root_corrupt"]:
        fleet_flags.append("QUEUE_CORRUPT")
    elif (ref["tree_age_sec"] is not None and ref["tree_age_sec"] > stale_q_thresh) or (
        ref["root_age_sec"] is not None and ref["root_age_sec"] > stale_q_thresh
    ):
        fleet_flags.append("QUEUE_STALE")

    # QUEUE_EXHAUSTION_APPROACHING: unclaimed queue items < 2 * active_worker_count (only when queue files exist)
    active_configured_workers = [w for w in cfg.worker_names if w not in cooling_set]
    if (
        ref.get("has_queue_files")
        and ref.get("unclaimed_items") is not None
        and len(active_configured_workers) > 0
        and int(ref["unclaimed_items"]) < 2 * len(active_configured_workers)
    ):
        fleet_flags.append(
            f"QUEUE_EXHAUSTION_APPROACHING (unclaimed={ref['unclaimed_items']} < "
            f"{2 * len(active_configured_workers)} for {len(active_configured_workers)} active workers)"
        )

    # THROUGHPUT_ASYMMETRY + WIN_HARVEST_DUE
    if len(active_configured_workers) >= 2 and not is_halted and asym_ratio > 0.0:
        counts_1h = sum(
            int(velocity["by_worker"].get(w, {}).get("counts", {}).get("1h", 0)) for w in active_configured_workers
        )
        counts_4h = sum(
            int(velocity["by_worker"].get(w, {}).get("counts", {}).get("4h", 0)) for w in active_configured_workers
        )
        eval_win = "1h" if counts_1h >= 3 else ("4h" if counts_4h >= 3 else "")
        if eval_win:
            w_rates = [
                (w, float(velocity["by_worker"].get(w, {}).get(eval_win, 0.0)))
                for w in active_configured_workers
            ]
            best_w, best_rate = max(w_rates, key=lambda pair: (pair[1], pair[0]))
            med_rate = float(statistics.median([r for _, r in w_rates]))
            if best_rate > 0.0 and best_rate >= asym_ratio * med_rate:
                fleet_flags.append(
                    f"THROUGHPUT_ASYMMETRY (worker-{best_w}: {best_rate:.2f}/hr vs median {med_rate:.2f}/hr over {eval_win})"
                )
                fleet_flags.append(
                    f"WIN_HARVEST_DUE (harvest & systematize top-worker workflow from worker-{best_w})"
                )

    # SYSTEMIC_STEP_BACK_DUE
    last_sb_solves = int(state.get("last_step_back_solves") or 0)
    if step_back_every > 0 and (total_verified - last_sb_solves) >= step_back_every:
        fleet_flags.append(
            f"SYSTEMIC_STEP_BACK_DUE ({total_verified - last_sb_solves} verified solves since last step-back; threshold={step_back_every})"
        )

    # DOWNSTREAM_LIMIT_PARITY (memory ceiling & near-cap production files)
    mem_parity_warn = _check_lean_memory_parity(cfg, budget=budget)
    if mem_parity_warn:
        fleet_flags.append(mem_parity_warn)
    if fleet_parity_files:
        fleet_flags.append(f"DOWNSTREAM_LIMIT_PARITY (near-limit prod files: {', '.join(fleet_parity_files[:4])})")

    # Systematization ledger flags (Rule of Two & incomplete Rung 3/4 fixes)
    un_rep = sys_summary.get("unsystematized_repeats") or []
    if un_rep:
        cats = ", ".join(f"{r['category']}({r['open_nudges']})" for r in un_rep[:5])
        fleet_flags.append(f"UNSYSTEMATIZED_REPEAT ({cats})")
    inc_fix = sys_summary.get("incomplete_fixes") or []
    if inc_fix:
        items_str = ", ".join(
            f"{f.get('category', '?')}[{','.join(f.get('incomplete_reasons', []))}]" for f in inc_fix[:5]
        )
        fleet_flags.append(f"SYSTEMATIZATION_INCOMPLETE ({items_str})")

    # External blocker recheck reminder after configured max_blocked_hours_before_recheck
    if halt["blocked_external"] and cfg.paths.blocked_external_flag.is_file():
        eb_cfg = ov_cfg.get("external_blocker") if isinstance(ov_cfg.get("external_blocker"), dict) else {}
        recheck_hrs = _safe_float(eb_cfg.get("max_blocked_hours_before_recheck", 4.0), 4.0)
        if recheck_hrs > 0.0:
            try:
                blk_age_hr = (now - cfg.paths.blocked_external_flag.stat().st_mtime) / 3600.0
                if blk_age_hr >= recheck_hrs:
                    fleet_flags.append(
                        f"EXTERNAL_BLOCKER_RECHECK_DUE ({blk_age_hr:.1f}h >= {recheck_hrs:.1f}h)"
                    )
            except OSError:
                pass

    ownerless = locks_by_worker.get("", [])
    if ownerless:
        fleet_flags.append(f"OWNERLESS_CLAIM_LOCKS ({len(ownerless)})")
    for col in _detect_lock_collisions(cfg, locks):
        fleet_flags.append(f"LOCK_COLLISION ({col})")

    if not read_only:
        _save_overseer_state(cfg, state)

    paused_flag = (
        "PROJECT_PAUSED.flag"
        if cfg.paths.project_paused_flag.is_file()
        else ("PAUSED.flag" if cfg.paths.paused_flag.is_file() else "")
    )

    return {
        "ts": utc_now_iso(),
        "ts_epoch": round(now, 2),
        "from_snapshot": False,
        "paused": is_paused(cfg),
        "paused_flag": paused_flag,
        "halt": halt,
        "blocked_external": ext_blocker,
        "cooldowns": cooldowns,
        "rescue_count": len(open_rescues),
        "window_minutes": window_minutes,
        "backend": backend_name,
        "verified_solves_per_hour": velocity,
        "active_seconds_since_solve": round(fleet_active_sec, 1),
        "overseer_state": {
            "fleet_active_seconds_since_solve": round(fleet_active_sec, 1),
            "last_verified_total": total_verified,
            "last_step_back_solves": last_sb_solves,
            "last_step_back_utc": str(state.get("last_step_back_utc") or ""),
            "step_back_every_n_solves": step_back_every,
            "was_halted": is_halted,
        },
        "systematization": sys_summary,
        "host": {
            "platform": snap.platform,
            "cpus": snap.logical_cpus,
            "ram_used_gb": snap.used_ram_gb,
            "ram_total_gb": snap.total_ram_gb,
            "ram_avail_gb": snap.avail_ram_gb,
            "ram_used_pct": snap.ram_used_pct,
            "load_1m": snap.load_1m,
            "aggressiveness": budget.aggressiveness,
            "compile_slots_active": slots_active,
            "compile_slots_max": slots_max,
        },
        "compile_gate_snapshot": gate_snap,
        "submitter": sub,
        "handoff": sub["handoff"],
        "refresher": ref,
        "daemons": daemon_status(cfg),
        "ownerless_locks": [l["problem"] for l in ownerless],
        "fleet_flags": fleet_flags or [_NO_AUTO_FLAGS_LABEL],
        "workers": workers_report,
    }


# ---------- Configuration Validator (`check-config`) ----------


def validate_config(cfg: FleetConfig) -> dict[str, Any]:
    """Validate schema_version 2 fleet configuration (pools, hygiene, overseer, resources, backend)."""
    errors: list[str] = []
    warnings: list[str] = []
    data = cfg.data if isinstance(cfg.data, dict) else {}

    if getattr(cfg, "load_error", ""):
        errors.append(f"config_load_error: {cfg.load_error}")

    # 1. Schema version & legacy v1 key rejection
    sv = data.get("schema_version")
    if not _is_real_int(sv) or sv != CONFIG_SCHEMA_VERSION:
        errors.append(f"schema_version must be integer {CONFIG_SCHEMA_VERSION}, got {sv!r}.")
    legacy_present = [k for k in ("worker_count", "worker_names", "submitter_count") if k in data]
    if legacy_present:
        errors.append(
            f"Legacy v1 config key(s) {legacy_present} are disallowed in schema_version {CONFIG_SCHEMA_VERSION}."
        )

    # 2. Top-level identity & aggressiveness
    raw_gh = data.get("github_handle", "")
    if not isinstance(raw_gh, str):
        errors.append("github_handle must be a string.")
    else:
        gh = raw_gh.strip()
        if not gh:
            warnings.append("github_handle is empty (required before submitting to lefttosolve.com).")
        elif not is_valid_github_handle(gh):
            errors.append(f"github_handle {gh!r} is not a valid GitHub handle.")

    agg = data.get("aggressiveness", "balanced")
    if not isinstance(agg, str) or agg.strip().lower() not in AGGRESSIVENESS_PROFILES:
        errors.append(
            f"aggressiveness must be one of {', '.join(AGGRESSIVENESS_PROFILES)}, got {agg!r}."
        )

    # 3. Worker pools
    validated_pools: list[dict[str, Any]] = []
    raw_pools = data.get("pools")
    if not isinstance(raw_pools, list) or not raw_pools:
        errors.append("pools must be a non-empty list of pool objects.")
    else:
        try:
            validated_pools = normalize_pools(raw_pools)
        except (ValueError, TypeError) as exc:
            errors.append(f"pools: {exc}")
        else:
            total_w = sum(int(p.get("workers", 0)) for p in validated_pools)
            if total_w > SERVER_LEASE_CAP:
                warnings.append(
                    f"Total pool workers ({total_w}) exceeds server lease cap ({SERVER_LEASE_CAP}); "
                    "extra workers will operate lease-free."
                )

    # 4. Submission config
    sub = data.get("submission")
    if not isinstance(sub, dict):
        errors.append("submission must be a JSON object.")
    else:
        mode = sub.get("mode", "site")
        if not isinstance(mode, str) or mode.strip().lower() not in ("site", "pr"):
            errors.append(f"submission.mode must be 'site' or 'pr', got {mode!r}.")
        sc = sub.get("submitters", 1)
        if not _is_real_int(sc) or not (1 <= sc <= 4):
            errors.append(f"submission.submitters must be an integer between 1 and 4, got {sc!r}.")
        for k, lo in (("flush_min_files", 1), ("flush_idle_sec", 5), ("send_watchdog_sec", 30)):
            val = sub.get(k)
            if val is not None and (not _is_real_int(val) or val < lo):
                errors.append(f"submission.{k} must be an integer >= {lo}, got {val!r}.")
        sb = sub.get("oma_sandbox", "auto")
        if not isinstance(sb, str) or sb.strip().lower() not in ("auto", "on", "off"):
            errors.append(f"submission.oma_sandbox must be 'auto', 'on', or 'off', got {sb!r}.")

    # 5. Discovery config
    disc = data.get("discovery")
    if not isinstance(disc, dict):
        errors.append("discovery must be a JSON object.")
    else:
        ri = disc.get("refresh_interval_sec", 480)
        if not _is_real_int(ri) or ri < 10:
            errors.append(f"discovery.refresh_interval_sec must be an integer >= 10, got {ri!r}.")
        md = disc.get("max_depth", 2)
        bd = disc.get("block_depth_gte", 4)
        if not _is_real_int(md) or md < 0:
            errors.append(f"discovery.max_depth must be an integer >= 0, got {md!r}.")
        if not _is_real_int(bd) or bd < 1:
            errors.append(f"discovery.block_depth_gte must be an integer >= 1, got {bd!r}.")
        if _is_real_int(md) and _is_real_int(bd) and bd <= md:
            errors.append(f"discovery.block_depth_gte ({bd}) must be strictly greater than discovery.max_depth ({md}).")

    # 6. Resources config
    res = data.get("resources")
    lean_mem_explicit: int | None = None
    if not isinstance(res, dict):
        errors.append("resources must be a JSON object.")
    else:
        for k, lo in (("max_concurrent_compiles", 1), ("lean_threads", 1), ("lean_memory_mb", 2048)):
            val = res.get(k, "auto")
            if isinstance(val, str) and val.strip().lower() == "auto":
                continue
            if not _is_real_int(val) or val < lo:
                errors.append(f"resources.{k} must be 'auto' or an integer >= {lo}, got {val!r}.")
            elif k == "lean_memory_mb":
                lean_mem_explicit = int(val)
        rr = res.get("ram_reserve_gb", "auto")
        if not (isinstance(rr, str) and rr.strip().lower() == "auto"):
            if not _is_finite_num(rr) or float(rr) < 1.0:
                errors.append(f"resources.ram_reserve_gb must be 'auto' or a finite number >= 1.0, got {rr!r}.")
        for k, lo in (("compile_timeout_sec", 30.0), ("slot_wait_timeout_sec", 10.0), ("poll_interval_sec", 0.1)):
            val = res.get(k)
            if val is not None and (not _is_finite_num(val) or float(val) < lo):
                errors.append(f"resources.{k} must be a finite number >= {lo}, got {val!r}.")

    # 7. Hygiene daemon config
    hyg = data.get("hygiene")
    if not isinstance(hyg, dict):
        errors.append("hygiene must be a JSON object.")
    else:
        for bk in (
            "enabled",
            "auto_nudge_races",
            "auto_nudge_soundness",
            "orphan_guard_enabled",
            "orphan_guard_enforce",
        ):
            if bk in hyg and not isinstance(hyg[bk], bool):
                errors.append(f"hygiene.{bk} must be a boolean, got {hyg[bk]!r}.")
        for nk, lo in (
            ("interval_sec", 5.0),
            ("race_check_interval_sec", 10.0),
            ("spot_check_interval_sec", 10.0),
            ("max_worker_rss_mb", 1024.0),
            ("scratch_prune_hours", 0.1),
            ("artifact_prune_hours", 0.1),
        ):
            if nk in hyg:
                val = hyg[nk]
                if not _is_finite_num(val) or float(val) < lo:
                    errors.append(f"hygiene.{nk} must be a finite number >= {lo}, got {val!r}.")
        if _is_finite_num(hyg.get("interval_sec")) and float(hyg["interval_sec"]) < 15.0:
            warnings.append(f"hygiene.interval_sec ({hyg['interval_sec']}s) is very aggressive (< 15s).")
        if _is_finite_num(hyg.get("max_worker_rss_mb")) and float(hyg["max_worker_rss_mb"]) < 4096.0:
            warnings.append(
                f"hygiene.max_worker_rss_mb ({hyg['max_worker_rss_mb']} MB) is below typical Mathlib compile RSS (~4-6 GiB)."
            )

    # 8. Overseer thresholds
    ov = data.get("overseer")
    if not isinstance(ov, dict):
        errors.append("overseer must be a JSON object.")
    else:
        nsm = ov.get("north_star_metric", "verified_solves_per_hour")
        if not isinstance(nsm, str) or not nsm.strip():
            errors.append("overseer.north_star_metric must be a non-empty string.")
        elif nsm.strip() != "verified_solves_per_hour":
            warnings.append(
                f"overseer.north_star_metric is {nsm!r}; recommended north star is 'verified_solves_per_hour'."
            )

        cw = ov.get("claim_warn_minutes", 20)
        cs = ov.get("claim_stale_minutes", 60)
        iw = ov.get("idle_warn_minutes", 25)
        ri_m = ov.get("review_interval_minutes", 15)
        if not _is_finite_num(cw) or float(cw) < 1.0:
            errors.append(f"overseer.claim_warn_minutes must be >= 1, got {cw!r}.")
        if not _is_finite_num(cs) or float(cs) < 5.0:
            errors.append(f"overseer.claim_stale_minutes must be >= 5, got {cs!r}.")
        if _is_finite_num(cw) and _is_finite_num(cs) and float(cs) < float(cw):
            errors.append(
                f"overseer.claim_stale_minutes ({cs}) must be >= overseer.claim_warn_minutes ({cw})."
            )
        if not _is_finite_num(iw) or float(iw) < 1.0:
            errors.append(f"overseer.idle_warn_minutes must be >= 1, got {iw!r}.")
        if not _is_finite_num(ri_m) or float(ri_m) < 1.0:
            errors.append(f"overseer.review_interval_minutes must be >= 1, got {ri_m!r}.")

        mpb = ov.get("max_proof_bytes", 524288)
        if not _is_real_int(mpb) or mpb < 1024:
            errors.append(f"overseer.max_proof_bytes must be an integer >= 1024, got {mpb!r}.")
        elif mpb > 524288:
            warnings.append(
                f"overseer.max_proof_bytes ({mpb}) exceeds upstream default 524288 bytes (512 KiB)."
            )

        ci_ceil = ov.get("ci_memory_ceiling_mb", 16384)
        if not _is_real_int(ci_ceil) or ci_ceil < 2048:
            errors.append(f"overseer.ci_memory_ceiling_mb must be an integer >= 2048, got {ci_ceil!r}.")
        elif lean_mem_explicit is not None and lean_mem_explicit > ci_ceil:
            warnings.append(
                f"DOWNSTREAM_LIMIT_PARITY: resources.lean_memory_mb ({lean_mem_explicit} MB) "
                f"exceeds overseer.ci_memory_ceiling_mb ({ci_ceil} MB)."
            )

        bwc = ov.get("backlog_warn_count", 15)
        if not _is_real_int(bwc) or bwc < 1:
            errors.append(f"overseer.backlog_warn_count must be an integer >= 1, got {bwc!r}.")
        bwo = ov.get("backlog_warn_oldest_min", 20)
        if not _is_finite_num(bwo) or float(bwo) < 1.0:
            errors.append(f"overseer.backlog_warn_oldest_min must be a finite number >= 1, got {bwo!r}.")

        ahr = ov.get("asymmetry_harvest_ratio", 2.0)
        if not _is_finite_num(ahr) or float(ahr) <= 1.0:
            errors.append(f"overseer.asymmetry_harvest_ratio must be a finite number > 1.0, got {ahr!r}.")

        rnt = ov.get("repeat_nudge_threshold", 2)
        if not _is_real_int(rnt) or rnt < 2:
            errors.append(f"overseer.repeat_nudge_threshold must be an integer >= 2, got {rnt!r}.")

        sbn = ov.get("step_back_every_n_solves", 20)
        if not _is_real_int(sbn) or sbn < 0:
            errors.append(f"overseer.step_back_every_n_solves must be a non-negative integer, got {sbn!r}.")

        mmr = ov.get("max_meta_write_ratio", 0.70)
        if not _is_finite_num(mmr) or not (0.0 < float(mmr) <= 1.0):
            errors.append(f"overseer.max_meta_write_ratio must be in (0.0, 1.0], got {mmr!r}.")

        mrs = ov.get("max_rerun_series", 4)
        if not _is_real_int(mrs) or mrs < 2:
            errors.append(f"overseer.max_rerun_series must be an integer >= 2, got {mrs!r}.")

        tpat = ov.get("transient_skip_reason_patterns", [])
        if not isinstance(tpat, list):
            errors.append("overseer.transient_skip_reason_patterns must be a list of regex strings.")
        else:
            for idx, pat in enumerate(tpat):
                if not isinstance(pat, str) or not pat.strip():
                    errors.append(f"overseer.transient_skip_reason_patterns[{idx}] must be a non-empty string.")
                else:
                    try:
                        re.compile(pat)
                    except re.error as exc:
                        errors.append(f"overseer.transient_skip_reason_patterns[{idx}] invalid regex: {exc}")

        eb = ov.get("external_blocker")
        if eb is not None:
            if not isinstance(eb, dict):
                errors.append("overseer.external_blocker must be a JSON object.")
            else:
                pc = eb.get("probe_cmd", "")
                if not isinstance(pc, str) and not (isinstance(pc, list) and all(isinstance(x, str) for x in pc)):
                    errors.append("overseer.external_blocker.probe_cmd must be a string or list of strings.")
                wf = eb.get("watch_files", [])
                if not isinstance(wf, list) or not all(isinstance(x, str) for x in wf):
                    errors.append("overseer.external_blocker.watch_files must be a list of file path strings.")
                mbh = eb.get("max_blocked_hours_before_recheck", 4.0)
                if not _is_finite_num(mbh) or float(mbh) <= 0.0:
                    errors.append(
                        f"overseer.external_blocker.max_blocked_hours_before_recheck must be > 0, got {mbh!r}."
                    )

        if str(ov.get("nudge_command_template") or "").strip():
            warnings.append(
                "overseer.nudge_command_template is deprecated and disabled; migrate to overseer.nudge_command_argv."
            )
        argv = ov.get("nudge_command_argv", [])
        if not isinstance(argv, list) or any(
            not isinstance(tok, str) or not tok.strip() or "\x00" in tok for tok in argv
        ):
            errors.append("overseer.nudge_command_argv must be a list of non-empty strings without NUL bytes.")

    # 9. Backend config & node affinity cross-check
    bcfg = data.get("backend")
    node_ids_and_tags: set[str] = set()
    if not isinstance(bcfg, dict):
        errors.append("backend must be a JSON object.")
    else:
        provider = str(bcfg.get("provider") or "").strip()
        if not provider:
            errors.append("backend.provider cannot be empty.")
        elif provider.lower() not in ("local", "ssh", "http", "hybrid") and not _PROVIDER_SPEC_RE.fullmatch(provider):
            errors.append(
                f"backend.provider {provider!r} must be 'local', 'ssh', 'http', 'hybrid', or 'package.module:ClassName'."
            )
        if "fallback_local" in bcfg and not isinstance(bcfg["fallback_local"], bool):
            errors.append(f"backend.fallback_local must be a boolean, got {bcfg['fallback_local']!r}.")
        opts = bcfg.get("options", {})
        if not isinstance(opts, dict):
            errors.append("backend.options must be a JSON object.")

        nodes = bcfg.get("nodes")
        if nodes is not None:
            if not isinstance(nodes, list):
                errors.append("backend.nodes must be a list of node objects.")
            else:
                seen_nids: set[str] = set()
                transports_seen: set[str] = set()
                for idx, node in enumerate(nodes):
                    if not isinstance(node, dict):
                        errors.append(f"backend.nodes[{idx}] must be an object.")
                        continue
                    nid = str(node.get("id") or "").strip()
                    if not nid:
                        errors.append(f"backend.nodes[{idx}].id cannot be empty.")
                    elif nid in seen_nids:
                        errors.append(f"Duplicate backend node id {nid!r}.")
                    else:
                        seen_nids.add(nid)
                        node_ids_and_tags.add(nid)
                    tr = str(node.get("transport") or "").strip().lower()
                    if tr not in _VALID_TRANSPORTS:
                        errors.append(
                            f"backend.nodes[{idx}].transport must be one of {sorted(_VALID_TRANSPORTS)}, got {tr!r}."
                        )
                    else:
                        transports_seen.add(tr)
                    tags = node.get("tags", [])
                    if not isinstance(tags, list) or any(not isinstance(t, str) or not t.strip() for t in tags):
                        errors.append(f"backend.nodes[{idx}].tags must be a list of non-empty strings.")
                    else:
                        for t in tags:
                            node_ids_and_tags.add(t.strip())
                prov_low = provider.lower()
                if prov_low in ("ssh", "http") and prov_low not in transports_seen and not opts:
                    warnings.append(
                        f"backend.provider is {prov_low!r} but no {prov_low!r} node or backend.options entry is configured."
                    )
                if prov_low == "hybrid" and not (transports_seen & {"ssh", "http"}) and not opts:
                    warnings.append(
                        "backend.provider is 'hybrid' but no remote ('ssh' or 'http') node is configured."
                    )

    if node_ids_and_tags and validated_pools:
        for p in validated_pools:
            aff = str(p.get("node_affinity") or "any").strip()
            if aff and aff != "any" and aff not in node_ids_and_tags:
                warnings.append(
                    f"Pool {p['name']!r} has node_affinity={aff!r} which does not match any backend node id or tag."
                )

    return {
        "ok": len(errors) == 0,
        "schema_version": data.get("schema_version"),
        "errors": errors,
        "warnings": warnings,
    }


# ---------- Fleet Pause/Resume & Subtraction-First Cleanup ----------


def pause_fleet(cfg: FleetConfig, reason: str = "owner_pause", project_wide: bool = False) -> Path:
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    flag = cfg.paths.project_paused_flag if project_wide else cfg.paths.paused_flag
    atomic_write_text(flag, f"{utc_now_iso()} | {reason.strip()}\n")
    log_event(cfg, "overseer", "pause", flag=flag.name, reason=reason)
    return flag


def resume_fleet(cfg: FleetConfig, *, project_wide: bool = False) -> list[str]:
    """Remove pause flag(s) and protect fresh pre-pause claim locks from immediate stale-pruning.

    By default removes only `PAUSED.flag`, preserving a project-wide `PROJECT_PAUSED.flag`
    unless `project_wide=True` is explicitly passed.
    """
    flags = (cfg.paths.paused_flag, cfg.paths.project_paused_flag) if project_wide else (cfg.paths.paused_flag,)
    removed: list[str] = []
    earliest_pause_mtime: float | None = None
    for flag in flags:
        if flag.is_file():
            try:
                mt = flag.stat().st_mtime
                if earliest_pause_mtime is None or mt < earliest_pause_mtime:
                    earliest_pause_mtime = mt
            except OSError:
                pass
            flag.unlink(missing_ok=True)
            removed.append(flag.name)

    # Touch locks that were fresh when the pause started so a >60m pause doesn't wipe them on next claim
    touched = 0
    if removed and not is_paused(cfg) and earliest_pause_mtime is not None:
        stale_sec = _safe_float(cfg.data.get("overseer", {}).get("claim_stale_minutes", 60), 60.0) * 60.0
        if cfg.paths.claims_dir.is_dir():
            for lp in cfg.paths.claims_dir.glob("*.lock"):
                if lp.name in ("send.lock", ".prune.lock"):
                    continue
                try:
                    st = lp.stat()
                    if st.st_size > 0 and st.st_mtime >= (earliest_pause_mtime - stale_sec):
                        os.utime(lp, None)
                        touched += 1
                except OSError:
                    pass

    log_event(cfg, "overseer", "resume", removed=removed, project_wide=project_wide, touched_locks=touched)
    return removed


def _validate_positive_hours(older_than_hours: float) -> float:
    if isinstance(older_than_hours, bool) or not isinstance(older_than_hours, (int, float)):
        raise ValueError("older_than_hours must be a finite positive number")
    hours = float(older_than_hours)
    if not math.isfinite(hours) or hours <= 0:
        raise ValueError("older_than_hours must be a finite positive number")
    return hours


def prune_scratch(
    cfg: FleetConfig,
    *,
    older_than_hours: float = 24.0,
    dry_run: bool = False,
    worker: str = "",
) -> dict[str, Any]:
    """Subtraction-first cleanup: delete dead worker scratch files strictly older than N hours."""
    hours = _validate_positive_hours(older_than_hours)
    workers = [normalize_worker_id(worker)] if worker else list(cfg.worker_names)
    cutoff = time.time() - hours * 3600.0
    removed_files = 0
    reclaimed_bytes = 0

    for w in workers:
        sdir = cfg.paths.worker_scratch(w)
        if not sdir.is_dir() or _is_link_or_junction(sdir):
            continue
        sdir_resolved = sdir.resolve()
        for dirpath, dirnames, filenames in os.walk(sdir, topdown=True, followlinks=False):
            dp = Path(dirpath)
            # Never descend into symlinks or Windows NTFS junctions
            dirnames[:] = [d for d in dirnames if not _is_link_or_junction(dp / d)]
            for fn in filenames:
                fp = dp / fn
                if _is_link_or_junction(fp):
                    continue
                try:
                    if not fp.resolve().is_relative_to(sdir_resolved):
                        continue
                    st = fp.lstat()
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    if st.st_mtime < cutoff:
                        reclaimed_bytes += st.st_size
                        removed_files += 1
                        if not dry_run:
                            fp.unlink(missing_ok=True)
                except OSError:
                    continue

    reclaimed_mb = round(reclaimed_bytes / (1024.0 * 1024.0), 2)
    if not dry_run:
        log_event(
            cfg,
            "overseer",
            "prune_scratch",
            target_worker=worker or "all",
            older_than_hours=hours,
            files=removed_files,
            reclaimed_mb=reclaimed_mb,
        )
    return {
        "dry_run": dry_run,
        "worker": normalize_worker_id(worker) if worker else "all",
        "older_than_hours": hours,
        "files": removed_files,
        "reclaimed_mb": reclaimed_mb,
    }


def prune_merged_artifacts(
    cfg: FleetConfig,
    *,
    older_than_hours: float = 48.0,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Reclaim aged staged `.lean` copies in `handoff/{done,raced}` (keeping `done_index.txt` intact)."""
    hours = _validate_positive_hours(older_than_hours)
    cutoff = time.time() - hours * 3600.0
    removed_files = 0
    reclaimed_bytes = 0
    for d in (cfg.paths.handoff_done, cfg.paths.handoff_raced):
        if not d.is_dir() or _is_link_or_junction(d):
            continue
        for fp in d.glob("*.lean"):
            if _is_link_or_junction(fp):
                continue
            try:
                st = fp.lstat()
                if stat.S_ISREG(st.st_mode) and st.st_mtime < cutoff:
                    reclaimed_bytes += st.st_size
                    removed_files += 1
                    if not dry_run:
                        fp.unlink(missing_ok=True)
            except OSError:
                continue
    reclaimed_mb = round(reclaimed_bytes / (1024.0 * 1024.0), 2)
    if not dry_run:
        log_event(
            cfg,
            "overseer",
            "prune_artifacts",
            older_than_hours=hours,
            files=removed_files,
            reclaimed_mb=reclaimed_mb,
        )
    return {
        "dry_run": dry_run,
        "older_than_hours": hours,
        "files": removed_files,
        "reclaimed_mb": reclaimed_mb,
    }
