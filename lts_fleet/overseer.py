"""Built-in first-class LeftToSolve Overseer: telemetry audit, primary-artifact spot-checks, race checks, and nudges."""
from __future__ import annotations

import json
import math
import os
import re
import stat
import time
from pathlib import Path
from typing import Any

from .backend import load_backend
from .claims import (
    add_fleet_skip,
    all_parent_branches,
    check_live_race_status,
    check_local_upstream_merged,
    is_paused,
    lineage_ids,
    list_active_locks,
    load_twins_map,
    parse_batch_tsv_entries,
)
from .config import FleetConfig, atomic_write_text, normalize_worker_id
from .daemon_ctl import daemon_status
from .events import log_event, post_inbox_message, read_events, read_inbox, utc_now_iso
from .http_util import fetch_problem_meta
from .lean_ops import check_max_proof_bytes, run_upstream_lint, strip_lean_comments
from .resources import CompileSlotGate, HostSnapshot, compute_budget, lock_owner_is_alive, probe_host
from .submitter import _oma_batch_lock_is_live, read_submitter_heartbeats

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
    `OMA.solution` / `OMA.disproof` / `theorem main`, and honors `tools/large_proofs.txt`.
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
    # Dynamic max-bytes check (honoring tools/large_proofs.txt when oma_dir + cfg available)
    size_msg: str | None = None
    if cfg is not None and oma_dir is not None:
        ok_sz, sz_err = check_max_proof_bytes(cfg, oma_dir, path)
        if not ok_sz:
            size_msg = sz_err
    else:
        eff_max = max_bytes
        if oma_dir is not None:
            allow_file = oma_dir / "tools" / "large_proofs.txt"
            if allow_file.is_file():
                try:
                    allowed = {
                        ln.split("#", 1)[0].strip()
                        for ln in allow_file.read_text(encoding="utf-8", errors="replace").splitlines()
                        if ln.split("#", 1)[0].strip()
                    }
                    rel = ""
                    try:
                        rel = path.resolve().relative_to(oma_dir.resolve()).as_posix()
                    except ValueError:
                        rel = path.name
                    if path.name in allowed or rel in allowed or path.stem in allowed:
                        eff_max = max(eff_max, 4 * 1024 * 1024)
                except OSError:
                    pass
        if st.st_size > eff_max:
            size_msg = f"OVER_MAX_BYTES ({st.st_size / 1024:.1f} KiB > {eff_max / 1024:.1f} KiB)"
    if size_msg:
        issues.append(size_msg)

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
    max_bytes = int(cfg.data.get("overseer", {}).get("max_proof_bytes", 524288))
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

    return {
        "ts": utc_now_iso(),
        "recent_minutes": recent_minutes,
        "checked_files": checked_total,
        "flagged_files": flagged_total,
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

    stale_mins = float(cfg.data.get("overseer", {}).get("claim_stale_minutes", 60))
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


def _refresher_summary(cfg: FleetConfig) -> dict[str, Any]:
    now = time.time()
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
    for key, qp in (("tree", cfg.paths.tree_queue), ("root", cfg.paths.root_queue)):
        if not qp.is_file():
            queues[f"{key}_age_sec"] = None
            queues[f"{key}_corrupt"] = False
            continue
        try:
            data = json.loads(qp.read_text(encoding="utf-8"))
            ts_ep = float(data.get("refreshed_epoch", qp.stat().st_mtime)) if isinstance(data, dict) else qp.stat().st_mtime
            queues[f"{key}_age_sec"] = round(max(0.0, now - ts_ep), 1)
            queues[f"{key}_corrupt"] = not isinstance(data, dict) or not isinstance(data.get("items"), list)
        except Exception:
            queues[f"{key}_age_sec"] = None
            queues[f"{key}_corrupt"] = True

    return {
        "heartbeat_age_sec": hb_age,
        "last_error": last_error,
        **queues,
    }


def _submitter_summary(cfg: FleetConfig) -> dict[str, Any]:
    counts: dict[str, int] = {}
    now = time.time()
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
                    if name == "processing":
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
    try:
        compile_timeout = float(res_cfg.get("compile_timeout_sec", 600))
        if not math.isfinite(compile_timeout) or compile_timeout <= 0:
            compile_timeout = 600.0
    except (TypeError, ValueError):
        compile_timeout = 600.0
    slot_max_age = max(3600.0, compile_timeout + 300.0)
    try:
        wait_timeout = float(res_cfg.get("slot_wait_timeout_sec", 900))
        if not math.isfinite(wait_timeout) or wait_timeout <= 0:
            wait_timeout = 900.0
    except (TypeError, ValueError):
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


def run_audit(
    cfg: FleetConfig,
    window_minutes: int = 20,
    *,
    host: HostSnapshot | None = None,
    read_only: bool = True,
) -> dict[str, Any]:
    """Run full Layer 1 + Layer 2 fleet telemetry audit (100% harness-agnostic)."""
    now = time.time()
    since = now - window_minutes * 60.0
    events = read_events(cfg, since_epoch=since)
    locks = list_active_locks(cfg) if cfg.paths.claims_dir.is_dir() else []
    locks_by_worker: dict[str, list[dict[str, Any]]] = {}
    for lk in locks:
        locks_by_worker.setdefault(str(lk.get("solver", "")).strip(), []).append(lk)

    ov_cfg = cfg.data.get("overseer", {})
    claim_warn = float(ov_cfg.get("claim_warn_minutes", 20))
    idle_warn = float(ov_cfg.get("idle_warn_minutes", 25))

    # Union of configured workers + any active lock/heartbeat/event worker IDs
    uninitialized_no_config = not cfg.config_path.is_file() and not cfg.paths.claims_dir.is_dir()
    worker_list: list[str] = [] if uninitialized_no_config else list(cfg.worker_names)
    known_set = set(worker_list)
    reserved_non_workers = {"", "fleet", "overseer", "refresher", "daemon_ctl"}
    for w_extra in sorted(locks_by_worker.keys()):
        if w_extra not in reserved_non_workers and w_extra not in known_set:
            worker_list.append(w_extra)
            known_set.add(w_extra)
    if cfg.paths.heartbeats_dir.is_dir():
        for hbf in sorted(cfg.paths.heartbeats_dir.glob("*.json")):
            wn = hbf.stem
            if wn not in reserved_non_workers and not wn.startswith("submitter") and wn not in known_set:
                worker_list.append(wn)
                known_set.add(wn)

    workers_report: list[dict[str, Any]] = []
    for w in worker_list:
        w_events = [e for e in events if e.get("worker") == w]
        compiles = [e for e in w_events if e.get("kind") in ("compile", "compile_lint_fail")]
        compile_fails = [
            e
            for e in w_events
            if (e.get("kind") == "compile" and e.get("rc", 0) != 0) or e.get("kind") == "compile_lint_fail"
        ]
        discovers = [e for e in w_events if e.get("kind") == "discover"]
        claims_ev = [e for e in w_events if e.get("kind") == "claim"]
        handoffs = [e for e in w_events if e.get("kind") in ("handoff", "atomic_submit_ok", "atomic_handoff")]
        raced_mid = [e for e in w_events if e.get("kind") == "raced_mid_flight"]
        submit_fails = [e for e in w_events if e.get("kind") == "submit_fail"]
        unread_inbox = len(read_inbox(cfg, w, unread_only=True))

        hb_file = cfg.paths.heartbeats_dir / f"{w}.json"
        idle_min: float | None = None
        last_action = ""
        if hb_file.is_file():
            try:
                hb = json.loads(hb_file.read_text(encoding="utf-8"))
                idle_min = round((now - float(hb.get("ts_epoch", hb_file.stat().st_mtime))) / 60.0, 1)
                last_action = str(hb.get("kind", ""))
            except Exception:
                try:
                    idle_min = round((now - hb_file.stat().st_mtime) / 60.0, 1)
                except OSError:
                    pass

        flags: list[str] = []
        w_locks = locks_by_worker.get(w, [])
        for lk in w_locks:
            if lk["age_min"] >= claim_warn:
                flags.append(f"CLAIM_OVER_{int(claim_warn)}M ({lk['problem']}: {lk['age_min']}m)")
        if idle_min is not None and idle_min >= idle_warn:
            flags.append(f"IDLE_OR_STALLED ({idle_min}m)")
        if len(discovers) + len(claims_ev) >= 4 and len(compiles) == 0 and len(handoffs) == 0:
            flags.append("ZERO_COMPILE_SHOPPING")
        if len(compile_fails) >= 6 and len(handoffs) == 0:
            flags.append(f"HIGH_COMPILE_RETRY_BURN ({len(compile_fails)} failed compiles)")
        if w not in cfg.worker_names:
            flags.append("UNCONFIGURED_WORKER")

        workers_report.append(
            {
                "worker": w,
                "idle_min": idle_min,
                "last_action": last_action,
                "unread_inbox": unread_inbox,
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
                "flags": flags or ["NONE"],
            }
        )

    snap = host if host is not None else probe_host()
    budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
    gate_snap = _read_compile_gate_snapshot(cfg, budget, read_only=read_only)
    slots_active = int(gate_snap.get("active_count", len(gate_snap.get("active_slots", []))))
    slots_max = int(gate_snap.get("max_slots", budget.max_concurrent_compiles))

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
                if isinstance(rs_active, int) and not isinstance(rs_active, bool):
                    slots_active = rs_active
                if isinstance(rs_max, int) and not isinstance(rs_max, bool):
                    slots_max = rs_max
    except Exception as exc:
        backend_name = "error"
        backend_err = str(exc)

    sub = _submitter_summary(cfg)
    ref = _refresher_summary(cfg)
    fleet_flags: list[str] = []

    if backend_err:
        fleet_flags.append(f"BACKEND_LOAD_ERROR ({backend_err[:80]})")
    if sub["handoff"]["failed"] > 0:
        fleet_flags.append(f"HANDOFF_FAILURES ({sub['handoff']['failed']})")

    alive_submitters = {k for k, v in sub["heartbeats"].items() if v.get("alive")}
    if sub["handoff"]["pending"] > 0 and not alive_submitters:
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

    refresh_int = float(cfg.data.get("discovery", {}).get("refresh_interval_sec", 480))
    stale_q_thresh = max(1800.0, refresh_int * 3.0)
    if ref["tree_corrupt"] or ref["root_corrupt"]:
        fleet_flags.append("QUEUE_CORRUPT")
    elif (ref["tree_age_sec"] is not None and ref["tree_age_sec"] > stale_q_thresh) or (
        ref["root_age_sec"] is not None and ref["root_age_sec"] > stale_q_thresh
    ):
        fleet_flags.append("QUEUE_STALE")

    ownerless = locks_by_worker.get("", [])
    if ownerless:
        fleet_flags.append(f"OWNERLESS_CLAIM_LOCKS ({len(ownerless)})")
    for col in _detect_lock_collisions(cfg, locks):
        fleet_flags.append(f"LOCK_COLLISION ({col})")

    paused_flag = (
        "PROJECT_PAUSED.flag"
        if cfg.paths.project_paused_flag.is_file()
        else ("PAUSED.flag" if cfg.paths.paused_flag.is_file() else "")
    )

    return {
        "ts": utc_now_iso(),
        "paused": is_paused(cfg),
        "paused_flag": paused_flag,
        "window_minutes": window_minutes,
        "backend": backend_name,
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
        "refresher": ref,
        "daemons": daemon_status(cfg),
        "ownerless_locks": [l["problem"] for l in ownerless],
        "fleet_flags": fleet_flags or ["NONE"],
        "workers": workers_report,
    }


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
        stale_sec = float(cfg.data.get("overseer", {}).get("claim_stale_minutes", 60)) * 60.0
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
