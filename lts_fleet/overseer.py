"""Built-in first-class LeftToSolve Overseer: telemetry audit, primary-artifact spot-checks, race checks, and nudges."""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

from .claims import (
    add_fleet_skip,
    add_raced_cache,
    check_local_upstream_merged,
    is_paused,
    list_active_locks,
)
from .config import FleetConfig, normalize_worker_id
from .events import log_event, post_inbox_message, read_events, utc_now_iso
from .http_util import query_pending_earliest
from .resources import CompileSlotGate, compute_budget, probe_host

_ALLOWED_SET_OPTION = {"maxHeartbeats", "maxRecDepth", "synthInstance.maxHeartbeats", "synthInstance.maxSize"}
_SET_OPTION_RE = re.compile(r"^\s*set_option\b(?:\s+([\w.]+)\s+(\S+)(\s+in\b)?)?", re.M)


def inspect_lean_artifact(path: Path, max_bytes: int = 524288) -> dict[str, Any]:
    """Independently inspect a primary `.lean` file on disk for soundness & lint traps."""
    st = path.stat()
    txt = path.read_text(encoding="utf-8", errors="replace")
    sorry_count = len(re.findall(r"\bsorry\b", txt))
    axiom_count = len(re.findall(r"^\s*axiom\b", txt, re.M))
    native_decide_count = len(re.findall(r"\bnative_decide\b", txt))
    has_solution = "OMA.solution" in txt

    bad_set_options: list[str] = []
    legal_set_options = 0
    for m in _SET_OPTION_RE.finditer(txt):
        name, val, has_in = m.group(1), m.group(2), m.group(3)
        if name in _ALLOWED_SET_OPTION and val and val.isdigit() and has_in:
            legal_set_options += 1
        else:
            bad_set_options.append(m.group(0).strip())

    issues: list[str] = []
    if st.st_size > max_bytes:
        issues.append(f"OVER_512K ({st.st_size / 1024:.1f} KiB > {max_bytes // 1024} KiB)")
    if axiom_count > 0:
        issues.append(f"CUSTOM_AXIOM ({axiom_count})")
    if native_decide_count > 0:
        issues.append(f"NATIVE_DECIDE ({native_decide_count})")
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
        "legal_set_option": legal_set_options,
        "bad_set_option": bad_set_options,
        "has_solution": has_solution,
        "mtime_epoch": st.st_mtime,
        "issues": issues,
    }


def run_spot_check(cfg: FleetConfig, *, recent_minutes: int = 45, worker: str = "") -> dict[str, Any]:
    """Scan actual recent `.lean` files across workers (never trust worker summaries alone)."""
    max_bytes = int(cfg.data.get("overseer", {}).get("max_proof_bytes", 524288))
    cutoff = time.time() - recent_minutes * 60.0
    workers = [normalize_worker_id(worker)] if worker else cfg.worker_names

    findings: dict[str, list[dict[str, Any]]] = {}
    flagged_total = 0
    checked_total = 0

    for w in workers:
        w_base = cfg.paths.worker_base(w)
        scan_dirs = [
            ("proofs", w_base / "open-math-agents" / "proofs"),
            ("reductions", w_base / "open-math-agents" / "reductions"),
            ("scratch", w_base / "scratch"),
        ]
        hits: list[dict[str, Any]] = []
        for tag, d in scan_dirs:
            if not d.is_dir():
                continue
            for fp in d.glob("*.lean"):
                try:
                    if fp.stat().st_mtime < cutoff:
                        continue
                    info = inspect_lean_artifact(fp, max_bytes=max_bytes)
                    info["area"] = tag
                    if tag == "proofs" and info["sorry"] > 0 and info["bytes"] > 1200:
                        info["issues"].append(f"PROOF_HAS_SORRY ({info['sorry']})")
                    hits.append(info)
                    checked_total += 1
                    if info["issues"]:
                        flagged_total += 1
                except OSError:
                    continue
        hits.sort(key=lambda x: x["mtime_epoch"], reverse=True)
        findings[w] = hits[:12]

    return {
        "ts": utc_now_iso(),
        "recent_minutes": recent_minutes,
        "checked_files": checked_total,
        "flagged_files": flagged_total,
        "workers": findings,
    }


def run_race_check(
    cfg: FleetConfig,
    *,
    auto_nudge: bool = False,
    touch_unraced: bool = False,
) -> dict[str, Any]:
    """Check every active claim lock against local upstream/main and live /api/pending?view=earliest."""
    locks = list_active_locks(cfg)
    if not locks:
        return {"ts": utc_now_iso(), "active_locks": 0, "raced": [], "clean": []}

    paths = [f"proofs/{item['problem']}.lean" for item in locks]
    earliest = query_pending_earliest(paths, github_handle=cfg.github_handle, timeout=10, cfg=cfg)
    handle = cfg.github_handle.lower()

    raced: list[dict[str, Any]] = []
    clean: list[dict[str, Any]] = []

    for item in locks:
        pid = item["problem"]
        solver = item["solver"]
        reason = check_local_upstream_merged(cfg, pid)
        if not reason:
            hit = earliest.get(f"proofs/{pid}.lean")
            if isinstance(hit, dict) and str(hit.get("by", "")).lower() != handle:
                who = str(hit.get("by") or "another agent")
                pr = f"PR #{hit['pr']}" if hit.get("pr") else "site receipt"
                reason = f"@{who} already filed proofs/{pid}.lean ({pr})"
                add_raced_cache(cfg, pid, reason, permanent=False)

        if reason:
            rec = {"problem": pid, "solver": solver, "reason": reason}
            raced.append(rec)
            if auto_nudge:
                add_fleet_skip(cfg, pid, "overseer", reason)
                post_inbox_message(
                    cfg,
                    solver,
                    f"URGENT STOP (External Race): {pid} — {reason}. Release claim immediately and pivot.",
                    severity="urgent",
                )
        else:
            if touch_unraced:
                try:
                    os.utime(item["lock_path"], None)
                except OSError:
                    pass
            clean.append({"problem": pid, "solver": solver, "age_min": item["age_min"], "touched": touch_unraced})

    log_event(cfg, "overseer", "race_check", active=len(locks), raced=len(raced), clean=len(clean))
    return {"ts": utc_now_iso(), "active_locks": len(locks), "raced": raced, "clean": clean}


def _submitter_summary(cfg: FleetConfig) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for name, d in (
        ("pending", cfg.paths.handoff_pending),
        ("processing", cfg.paths.handoff_processing),
        ("done", cfg.paths.handoff_done),
        ("raced", cfg.paths.handoff_raced),
        ("failed", cfg.paths.handoff_failed),
    ):
        counts[name] = sum(1 for _ in d.glob("*.json")) if d.is_dir() else 0

    site_total = 0
    queue_total = 0
    sending_total = 0
    for oma_repo in cfg.paths.all_oma_repos():
        bdir = oma_repo / ".oma" / "batch"
        for key, fn in (("site", "site.tsv"), ("queue", "queue.tsv"), ("sending", "sending.tsv")):
            fp = bdir / fn
            if fp.is_file():
                n = sum(1 for l in fp.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip())
                if key == "site":
                    site_total += n
                elif key == "queue":
                    queue_total += n
                else:
                    sending_total += n

    hbs: dict[str, float] = {}
    now = time.time()
    if cfg.paths.handoff_dir.is_dir():
        for hb in sorted(cfg.paths.handoff_dir.glob("daemon_*.heartbeat")):
            hbs[hb.stem] = round(now - hb.stat().st_mtime, 1)

    return {
        "handoff": counts,
        "batch": {"queue": queue_total, "sending": sending_total, "site_receipts": site_total},
        "heartbeats_age_sec": hbs,
    }


def run_audit(cfg: FleetConfig, *, window_minutes: int = 20) -> dict[str, Any]:
    """Run full Layer 1 + Layer 2 fleet telemetry audit (100% harness-agnostic)."""
    now = time.time()
    since = now - window_minutes * 60.0
    events = read_events(cfg, since_epoch=since)
    locks = list_active_locks(cfg)
    locks_by_worker: dict[str, list[dict[str, Any]]] = {}
    for lk in locks:
        locks_by_worker.setdefault(lk["solver"], []).append(lk)

    ov_cfg = cfg.data.get("overseer", {})
    claim_warn = float(ov_cfg.get("claim_warn_minutes", 20))
    idle_warn = float(ov_cfg.get("idle_warn_minutes", 25))

    workers_report: list[dict[str, Any]] = []
    for w in cfg.worker_names:
        w_events = [e for e in events if e.get("worker") == w]
        compiles = [e for e in w_events if e.get("kind") == "compile"]
        compile_fails = [e for e in compiles if e.get("rc", 0) != 0]
        discovers = [e for e in w_events if e.get("kind") == "discover"]
        claims_ev = [e for e in w_events if e.get("kind") == "claim"]
        handoffs = [e for e in w_events if e.get("kind") == "handoff"]

        hb_file = cfg.paths.heartbeats_dir / f"{w}.json"
        idle_min: float | None = None
        last_action = ""
        if hb_file.is_file():
            try:
                hb = json.loads(hb_file.read_text(encoding="utf-8"))
                idle_min = round((now - float(hb.get("ts_epoch", hb_file.stat().st_mtime))) / 60.0, 1)
                last_action = str(hb.get("kind", ""))
            except Exception:
                idle_min = round((now - hb_file.stat().st_mtime) / 60.0, 1)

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

        workers_report.append(
            {
                "worker": w,
                "idle_min": idle_min,
                "last_action": last_action,
                "active_claims": [{"problem": l["problem"], "age_min": l["age_min"]} for l in w_locks],
                "window_stats": {
                    "discover": len(discovers),
                    "claim": len(claims_ev),
                    "compile": len(compiles),
                    "compile_fail": len(compile_fails),
                    "handoff": len(handoffs),
                },
                "flags": flags or ["NONE"],
            }
        )

    snap = probe_host()
    budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
    slots = CompileSlotGate(cfg, budget=budget).active_slots()
    sub = _submitter_summary(cfg)
    fleet_flags: list[str] = []
    if sub["handoff"]["failed"] > 0:
        fleet_flags.append(f"HANDOFF_FAILURES ({sub['handoff']['failed']})")
    if sub["handoff"]["pending"] > 0 and not any(age < 120 for age in sub["heartbeats_age_sec"].values()):
        fleet_flags.append("SUBMITTER_OFFLINE_WITH_PENDING")

    return {
        "ts": utc_now_iso(),
        "paused": is_paused(cfg),
        "window_minutes": window_minutes,
        "host": {
            "platform": snap.platform,
            "cpus": snap.logical_cpus,
            "ram_used_gb": snap.used_ram_gb,
            "ram_total_gb": snap.total_ram_gb,
            "ram_avail_gb": snap.avail_ram_gb,
            "ram_used_pct": snap.ram_used_pct,
            "load_1m": snap.load_1m,
            "aggressiveness": budget.aggressiveness,
            "compile_slots_active": len(slots),
            "compile_slots_max": budget.max_concurrent_compiles,
        },
        "submitter": sub,
        "fleet_flags": fleet_flags or ["NONE"],
        "workers": workers_report,
    }


def pause_fleet(cfg: FleetConfig, reason: str = "owner_pause", project_wide: bool = False) -> Path:
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    flag = cfg.paths.project_paused_flag if project_wide else cfg.paths.paused_flag
    flag.write_text(f"{utc_now_iso()} | {reason.strip()}\n", encoding="utf-8", newline="\n")
    log_event(cfg, "overseer", "pause", flag=flag.name, reason=reason)
    return flag


def resume_fleet(cfg: FleetConfig) -> list[str]:
    removed: list[str] = []
    for flag in (cfg.paths.paused_flag, cfg.paths.project_paused_flag):
        if flag.is_file():
            flag.unlink(missing_ok=True)
            removed.append(flag.name)
    log_event(cfg, "overseer", "resume", removed=removed)
    return removed


def prune_scratch(cfg: FleetConfig, *, older_than_hours: float = 24.0, dry_run: bool = False) -> dict[str, Any]:
    """Subtraction-first cleanup: delete dead worker scratch files strictly older than N hours."""
    cutoff = time.time() - older_than_hours * 3600.0
    removed_files = 0
    reclaimed_bytes = 0
    for w in cfg.worker_names:
        sdir = cfg.paths.worker_scratch(w)
        if not sdir.is_dir():
            continue
        for fp in sdir.rglob("*"):
            if not fp.is_file():
                continue
            try:
                st = fp.stat()
                if st.st_mtime < cutoff:
                    reclaimed_bytes += st.st_size
                    removed_files += 1
                    if not dry_run:
                        fp.unlink(missing_ok=True)
            except OSError:
                continue
    return {
        "dry_run": dry_run,
        "older_than_hours": older_than_hours,
        "files": removed_files,
        "reclaimed_mb": round(reclaimed_bytes / (1024.0 * 1024.0), 2),
    }
