"""Closed-loop telemetry reaper: mines solves, skips, races, results, and scratch patterns."""
from __future__ import annotations

import collections
import json
import math
import os
import re
import stat
from pathlib import Path
from typing import Any

from .config import (
    FleetConfig,
    atomic_write_text,
    is_link_or_junction,
    reject_json_constant,
)
from .events import utc_now_iso
from .cargo_pack import load_cargo_pack_discovery_priors, load_cargo_pack_failure_rules
from .systematize import normalize_category, summarize_ledger

TELEMETRY_WEIGHTS_NAME = "telemetry_weights.json"
_MAX_READ_BYTES = 16 * 1024 * 1024
_MAX_WEIGHTS_BYTES = 2 * 1024 * 1024
_MAX_SCRATCH_FILES_PER_WORKER = 500
_MAX_SCRATCH_READ_BYTES = 32768
_ADJ_MIN = -12.0
_ADJ_MAX = 10.0

_FAILURE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "open_pr_duplicate",
        re.compile(
            r"\bopen\s+(?:github\s+)?pr\b|\bcompeting\s+(?:root\s+)?pr\b|\bduplicate\s+(?:pr|submission)\b",
            re.I,
        ),
    ),
    (
        "open_conjecture_core",
        re.compile(
            r"open\s+(?:problem|conjecture|core|question|case|branch)|remains\s+open|"
            r"leaves?\s+[^\n]{0,40}\bopen\b|still\s+open|conjecture|unsolved|famous|"
            r"research[\s_-]*core|millennium|riemann|collatz|goldbach",
            re.I,
        ),
    ),
    (
        "false_or_misstated",
        re.compile(
            r"\bfalse\b|counterexample|\bcex\b|mis-?stated|unfaithful|typo|"
            r"broken\s+statement|trivially\s+false",
            re.I,
        ),
    ),
    (
        "oom_or_memory",
        re.compile(
            r"\boom\b|memory|ram|rss|excessive\s+memory|heartbeat|timeout|whnf|blowup",
            re.I,
        ),
    ),
    (
        "size_or_cert_budget",
        re.compile(
            r"\bkib\b|512|1850|too\s+large|table|certificate|exponential|combinatorial",
            re.I,
        ),
    ),
    (
        "sorryAx_or_tainted",
        re.compile(r"sorryax|tainted|\baxiom\b", re.I),
    ),
    (
        "reported_elsewhere",
        re.compile(r"reported|flagged|refuted", re.I),
    ),
    (
        "unregistered_4th",
        re.compile(r"unregistered|4th\+", re.I),
    ),
    (
        "rate_limit_429",
        re.compile(r"\b429\b|too\s+many\s+requests|rate[\s_-]*limit", re.I),
    ),
)

_PY_SCRATCH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("lean_code_generator", re.compile(r"def\s+(?:gen|emit|build|write)\w*lean|proofs/|reductions/", re.I)),
    ("sat_solver_bridge", re.compile(r"\b(?:z3|pysat|cadical|kissat|glucose|minisat|dimacs|cnf)\b", re.I)),
    ("ilp_cp_solver", re.compile(r"\b(?:ortools|pulp|cvxpy|milp|cp_model)\b", re.I)),
    ("symbolic_cas", re.compile(r"\b(?:sympy|mpmath|gmpy2|flint)\b", re.I)),
    ("graph_engine", re.compile(r"\b(?:networkx|igraph)\b", re.I)),
)

_LEAN_SCRATCH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("plift_decide_chunking", re.compile(r"\bPLift\b")),
    ("opaque_classical_choose", re.compile(r"\bClassical\.choose\b|\bopaque\s+")),
    ("decide_kernel_cert", re.compile(r"decide\s+\+kernel")),
    ("bv_decide_tactic", re.compile(r"\bbv_decide\b")),
    ("grind_tactic", re.compile(r"\bgrind\b")),
    ("sat_rup_lrat_checker", re.compile(r"\b(?:rup|lrat|filterMask|OTree)\b", re.I)),
)


def _root_family(problem_id: str) -> str:
    root = re.sub(r"\.R\d+.*$", "", (problem_id or "").strip())
    low = root.lower()
    if low.startswith("mo-"):
        return "mo"
    if low.startswith("mse-"):
        return "mse"
    if low.startswith("arxiv-"):
        return "arxiv"
    if low.startswith("oeis-"):
        return "oeis"
    if low.startswith("opg-"):
        return "opg"
    if low.startswith("erdos"):
        return "erdos"
    if "-" in low:
        head = re.sub(r"[^a-z0-9]+", "", low.split("-", 1)[0])
        return head or "other"
    m = re.match(r"([a-z]+)", low)
    return m.group(1) if m else "other"


def _read_jsonl_tail(path: Path, max_lines: int) -> list[dict[str, Any]]:
    if max_lines <= 0 or is_link_or_junction(path) or not path.is_file():
        return []
    try:
        st = path.lstat()
    except OSError:
        return []
    if not stat.S_ISREG(st.st_mode):
        return []
    try:
        with path.open("rb") as fh:
            if st.st_size > _MAX_READ_BYTES:
                fh.seek(st.st_size - _MAX_READ_BYTES)
                fh.readline()
            raw = fh.read(_MAX_READ_BYTES)
    except OSError:
        return []
    lines = raw.decode("utf-8", errors="replace").splitlines()
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
    out: list[dict[str, Any]] = []
    for line in lines:
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s, parse_constant=reject_json_constant)
        except (ValueError, TypeError):
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _classify_failure(
    text: str,
    *,
    fallback: str = "",
    patterns: tuple[tuple[str, re.Pattern[str]], ...] | None = None,
) -> str:
    sample = (text or "").strip()
    if sample:
        active_pats = patterns if patterns is not None else _FAILURE_PATTERNS
        for cat, pat in active_pats:
            if pat.search(sample):
                return cat
    return fallback


def _fixed_rung34_categories(sys_summary: dict[str, Any]) -> set[str]:
    fixed: set[str] = set()
    if not isinstance(sys_summary, dict):
        return fixed
    by_cat = sys_summary.get("categories")
    if isinstance(by_cat, dict):
        for cat, info in by_cat.items():
            if not isinstance(info, dict):
                continue
            max_rung = info.get("max_fix_rung") or info.get("highest_rung") or 0
            if isinstance(max_rung, (int, float)) and not isinstance(max_rung, bool) and max_rung >= 3:
                try:
                    fixed.add(normalize_category(str(cat)))
                except ValueError:
                    pass
    elif isinstance(sys_summary.get("open_repeat_offenders"), list):
        # Ledger summary provides `fixed_categories` in some versions.
        pass
    for key in ("fixed_categories", "completed_categories", "closed_categories"):
        seq = sys_summary.get(key)
        if isinstance(seq, (list, set, tuple)):
            for cat in seq:
                try:
                    fixed.add(normalize_category(str(cat)))
                except ValueError:
                    pass
    for key in ("recent_fixes", "fixes"):
        seq = sys_summary.get(key)
        if isinstance(seq, list):
            for rec in seq:
                if isinstance(rec, dict) and int(rec.get("rung") or 0) >= 3 and rec.get("category"):
                    try:
                        fixed.add(normalize_category(str(rec["category"])))
                    except ValueError:
                        pass
    return fixed


def _scan_scratch_patterns(
    cfg: FleetConfig,
    *,
    py_patterns: tuple[tuple[str, re.Pattern[str]], ...] | None = None,
    lean_patterns: tuple[tuple[str, re.Pattern[str]], ...] | None = None,
) -> list[dict[str, Any]]:
    workers_dir = cfg.paths.workers_dir
    if is_link_or_junction(workers_dir) or not workers_dir.is_dir():
        return []
    hits: dict[str, dict[str, Any]] = {}
    try:
        entries = sorted(workers_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    for wdir in entries:
        if not wdir.name.startswith("solver-") or is_link_or_junction(wdir) or not wdir.is_dir():
            continue
        sc_dir = wdir / "scratch"
        if is_link_or_junction(sc_dir) or not sc_dir.is_dir():
            continue
        try:
            files = sorted(sc_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        count = 0
        for fp in files:
            if count >= _MAX_SCRATCH_FILES_PER_WORKER:
                break
            if fp.suffix not in (".py", ".lean") or is_link_or_junction(fp):
                continue
            try:
                st = fp.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            count += 1
            try:
                with fp.open("rb") as fh:
                    txt = fh.read(_MAX_SCRATCH_READ_BYTES).decode("utf-8", errors="replace")
            except OSError:
                continue
            table = (
                (py_patterns if py_patterns else _PY_SCRATCH_PATTERNS)
                if fp.suffix == ".py"
                else (lean_patterns if lean_patterns else _LEAN_SCRATCH_PATTERNS)
            )
            lang = "python" if fp.suffix == ".py" else "lean"
            for name, pat in table:
                if pat.search(txt):
                    rec = hits.setdefault(
                        name,
                        {"pattern": name, "lang": lang, "files": 0, "workers": set(), "samples": []},
                    )
                    rec["files"] += 1
                    rec["workers"].add(wdir.name)
                    if len(rec["samples"]) < 3:
                        rec["samples"].append(f"{wdir.name}/{fp.name}")
    out: list[dict[str, Any]] = []
    for rec in hits.values():
        w_list = sorted(rec["workers"])
        if len(w_list) >= 2 or rec["files"] >= 3:
            out.append(
                {
                    "pattern": rec["pattern"],
                    "lang": rec["lang"],
                    "files": rec["files"],
                    "worker_count": len(w_list),
                    "workers": w_list,
                    "samples": rec["samples"],
                }
            )
    out.sort(key=lambda r: (-r["worker_count"], -r["files"], r["pattern"]))
    return out


def reap_fleet_telemetry(
    cfg: FleetConfig,
    *,
    write_weights: bool = True,
    max_lines: int = 20000,
) -> dict[str, Any]:
    """Mine fleet operational logs into family adjustments, failure clusters, and harvest candidates."""
    limit = max(100, int(max_lines))
    claims_dir = cfg.paths.claims_dir

    pack_rules = load_cargo_pack_failure_rules(cfg.paths.root)
    pack_priors = load_cargo_pack_discovery_priors(cfg.paths.root)
    active_failure_patterns = pack_rules["failure_patterns"] or _FAILURE_PATTERNS
    active_py_patterns = pack_rules["python_scratch_patterns"] or _PY_SCRATCH_PATTERNS
    active_lean_patterns = pack_rules["lean_scratch_patterns"] or _LEAN_SCRATCH_PATTERNS
    prior_defaults = pack_priors.get("defaults") or {}
    min_sample = int(prior_defaults.get("min_solve_rate_sample") or 5)
    bounds_raw = prior_defaults.get("adjustment_bounds")
    if isinstance(bounds_raw, (list, tuple)) and len(bounds_raw) == 2:
        adj_min, adj_max = float(bounds_raw[0]), float(bounds_raw[1])
    else:
        adj_min, adj_max = _ADJ_MIN, _ADJ_MAX

    events = _read_jsonl_tail(claims_dir / "events.jsonl", limit)
    skips = _read_jsonl_tail(cfg.paths.skip_file, limit)
    raced = _read_jsonl_tail(cfg.paths.raced_cache_file, limit)
    results = _read_jsonl_tail(cfg.paths.handoff_results, limit)

    ok_by_fam: collections.Counter[str] = collections.Counter()
    skip_by_fam: collections.Counter[str] = collections.Counter()
    raced_by_fam: collections.Counter[str] = collections.Counter()
    fail_by_fam: collections.Counter[str] = collections.Counter()
    verify_s_by_fam: dict[str, list[float]] = collections.defaultdict(list)
    cluster_counts: collections.Counter[str] = collections.Counter()
    cluster_samples: dict[str, list[str]] = collections.defaultdict(list)

    def _add_cluster(cat: str, sample: str) -> None:
        if not cat:
            return
        cluster_counts[cat] += 1
        s = (sample or "").strip()[:160]
        if s and len(cluster_samples[cat]) < 3 and s not in cluster_samples[cat]:
            cluster_samples[cat].append(s)

    seen_ok_ids: set[str] = set()
    for row in results:
        ev = str(row.get("event") or "")
        pid = str(row.get("problem") or row.get("failed_item") or "")
        fam = _root_family(pid) if pid else ""
        if ev in ("submit_ok", "atomic_bundle_ok"):
            if pid and pid not in seen_ok_ids:
                seen_ok_ids.add(pid)
                ok_by_fam[fam] += 1
            el = row.get("elapsed_s")
            if fam and isinstance(el, (int, float)) and not isinstance(el, bool) and math.isfinite(el) and el >= 0.0:
                verify_s_by_fam[fam].append(float(el))
        elif ev in ("submit_fail", "atomic_bundle_fail"):
            if fam:
                fail_by_fam[fam] += 1
            txt = str(row.get("tail") or row.get("error") or row.get("reason") or "")
            cat = _classify_failure(txt, fallback="submit_fail", patterns=active_failure_patterns)
            _add_cluster(cat, f"{pid}: {txt}" if pid else txt)
        elif ev == "send":
            out = str(row.get("output") or row.get("error") or "")
            rc = row.get("rc")
            if re.search(r"\b429\b|too many requests|rate limit", out, re.I):
                _add_cluster("rate_limit_429", out.splitlines()[0] if out.splitlines() else "HTTP 429")
            elif rc not in (0, None):
                cat = _classify_failure(out, fallback="submit_fail", patterns=active_failure_patterns)
                _add_cluster(cat, out.splitlines()[-1] if out.splitlines() else f"send rc={rc}")

    for row in skips:
        pid = str(row.get("problem") or "")
        reason = str(row.get("reason") or "")
        if pid:
            skip_by_fam[_root_family(pid)] += 1
        cat = _classify_failure(reason, fallback="", patterns=active_failure_patterns)
        if cat:
            _add_cluster(cat, f"{pid}: {reason}" if pid else reason)

    for row in raced:
        pid = str(row.get("problem") or "")
        reason = str(row.get("reason") or "")
        if pid:
            raced_by_fam[_root_family(pid)] += 1
        cat = _classify_failure(reason, fallback="", patterns=active_failure_patterns)
        if cat:
            _add_cluster(cat, f"{pid}: {reason}" if pid else reason)

    for row in events:
        ev = str(row.get("kind") or row.get("event") or row.get("type") or "")
        pid = str(row.get("problem") or row.get("file") or "")
        if ev == "compile":
            if row.get("rc") not in (0, None):
                err = str(row.get("diagnostics") or row.get("error") or row.get("reason") or "")
                cat = _classify_failure(err, fallback="compile_fail", patterns=active_failure_patterns)
                _add_cluster(cat, f"{pid}: {err}" if pid else (err or "compile_fail"))
        elif ev in ("compile_fail", "compile_lint_fail"):
            err = str(row.get("error") or row.get("reason") or row.get("diagnostics") or "")
            cat = _classify_failure(err, fallback="compile_fail", patterns=active_failure_patterns)
            _add_cluster(cat, f"{pid}: {err}" if pid else (err or "compile_fail"))
        elif ev in ("submit_fail", "submit_fail_no_transfer", "atomic_bundle_fail"):
            err = str(row.get("error") or row.get("reason") or "")
            cat = _classify_failure(err, fallback="submit_fail", patterns=active_failure_patterns)
            _add_cluster(cat, f"{pid}: {err}" if pid else (err or "submit_fail"))
        elif ev == "raced_mid_flight" and pid:
            raced_by_fam[_root_family(pid)] += 1
        elif ev == "pre_send_upstream_conflict":
            for raw_d in row.get("dropped_ids") or ():
                dp = str(raw_d or "").strip()
                if dp:
                    raced_by_fam[_root_family(dp)] += 1
        elif ev == "handoff_ok" and pid and pid not in seen_ok_ids:
            # Count handoff_ok only if submitter results haven't recorded submit_ok yet.
            pass

    all_fams = sorted(set(ok_by_fam) | set(skip_by_fam) | set(raced_by_fam) | set(fail_by_fam))
    family_stats: dict[str, dict[str, Any]] = {}
    family_adjustments: dict[str, float] = {}
    for fam in all_fams:
        ok_n = int(ok_by_fam[fam])
        skip_n = int(skip_by_fam[fam])
        raced_n = int(raced_by_fam[fam])
        fail_n = int(fail_by_fam[fam])
        smoothed = (ok_n + 3.0) / (ok_n + skip_n + 6.0)
        adj = (
            round(max(adj_min, min(adj_max, (smoothed - 0.50) * 24.0)), 2)
            if (ok_n + skip_n) >= min_sample
            else 0.0
        )
        els = sorted(verify_s_by_fam.get(fam, ()))
        med_s = round(els[len(els) // 2], 1) if els else None
        family_stats[fam] = {
            "ok": ok_n,
            "skip": skip_n,
            "raced": raced_n,
            "submit_fail": fail_n,
            "smoothed_solve_rate": round(smoothed, 4),
            "median_verify_s": med_s,
            "adjustment": adj,
        }
        if adj != 0.0:
            family_adjustments[fam] = adj

    try:
        sys_summary = summarize_ledger(cfg)
    except Exception:
        sys_summary = {}
    fixed_cats = _fixed_rung34_categories(sys_summary)

    failure_clusters: list[dict[str, Any]] = []
    systematization_candidates: list[dict[str, Any]] = []
    for cat, cnt in cluster_counts.most_common():
        entry = {
            "category": cat,
            "count": int(cnt),
            "samples": cluster_samples.get(cat, []),
        }
        failure_clusters.append(entry)
        norm_cat = normalize_category(cat)
        if cnt >= 3 and norm_cat not in fixed_cats:
            systematization_candidates.append(entry)

    scratch_harvest_candidates = _scan_scratch_patterns(
        cfg,
        py_patterns=active_py_patterns,
        lean_patterns=active_lean_patterns,
    )

    totals = {
        "events_scanned": len(events),
        "skips_scanned": len(skips),
        "raced_scanned": len(raced),
        "results_scanned": len(results),
        "submit_ok": sum(ok_by_fam.values()),
        "skips": sum(skip_by_fam.values()),
        "raced": sum(raced_by_fam.values()),
        "submit_fail": sum(fail_by_fam.values()),
    }

    report: dict[str, Any] = {
        "updated_utc": utc_now_iso(),
        "rules_source": pack_rules["source"],
        "pack_version": pack_rules["pack_version"],
        "totals": totals,
        "family_adjustments": family_adjustments,
        "family_stats": family_stats,
        "failure_clusters": failure_clusters,
        "systematization_candidates": systematization_candidates,
        "scratch_harvest_candidates": scratch_harvest_candidates,
    }

    if write_weights and not is_link_or_junction(claims_dir):
        weights_path = claims_dir / TELEMETRY_WEIGHTS_NAME
        if not is_link_or_junction(weights_path):
            try:
                claims_dir.mkdir(parents=True, exist_ok=True)
                payload = {
                    "updated_utc": report["updated_utc"],
                    "family_adjustments": family_adjustments,
                    "family_stats": family_stats,
                    "totals": totals,
                }
                atomic_write_text(
                    weights_path,
                    json.dumps(payload, indent=2, allow_nan=False) + "\n",
                )
            except (OSError, ValueError, TypeError):
                pass

    return report


def load_family_telemetry_adjustments(cfg: FleetConfig) -> dict[str, float]:
    """Fail-soft loader for per-family discovery score adjustments in `claims/telemetry_weights.json`."""
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return {}
    path = claims_dir / TELEMETRY_WEIGHTS_NAME
    if is_link_or_junction(path) or not path.is_file():
        return {}
    try:
        st = path.lstat()
    except OSError:
        return {}
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_WEIGHTS_BYTES:
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"), parse_constant=reject_json_constant)
    except (OSError, UnicodeDecodeError, ValueError, TypeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    adj_map = raw.get("family_adjustments")
    if not isinstance(adj_map, dict):
        return {}
    pack_priors = load_cargo_pack_discovery_priors(cfg.paths.root)
    bounds_raw = (pack_priors.get("defaults") or {}).get("adjustment_bounds")
    if isinstance(bounds_raw, (list, tuple)) and len(bounds_raw) == 2:
        adj_min, adj_max = float(bounds_raw[0]), float(bounds_raw[1])
    else:
        adj_min, adj_max = _ADJ_MIN, _ADJ_MAX
    out: dict[str, float] = {}
    for k, v in adj_map.items():
        if not isinstance(k, str) or not k.strip():
            continue
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            continue
        fv = float(v)
        if not math.isfinite(fv):
            continue
        out[k.strip().lower()] = round(max(adj_min, min(adj_max, fv)), 2)
    return out
