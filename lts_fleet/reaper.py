"""Closed-loop telemetry reaper: mines solves, skips, races, results, and scratch patterns."""
from __future__ import annotations

import collections
import json
import math
import os
import re
import stat
import threading
import time
from pathlib import Path
from typing import Any

from .config import (
    FleetConfig,
    atomic_write_text,
    is_link_or_junction,
    reject_json_constant,
)
from .events import _open_reg_nofollow_nonblock, read_jsonl_rotated, utc_now_iso
from .cargo_pack import load_cargo_pack_discovery_priors, load_cargo_pack_failure_rules
from .systematize import normalize_category, summarize_ledger

TELEMETRY_WEIGHTS_NAME = "telemetry_weights.json"
_MAX_READ_BYTES = 16 * 1024 * 1024
_MAX_WEIGHTS_BYTES = 2 * 1024 * 1024
_MAX_SCRATCH_FILES_PER_WORKER = 500
_MAX_SCRATCH_READ_BYTES = 32768
_ADJ_MIN = -12.0
_ADJ_MAX = 10.0
_EVENTS_BACKUP_COUNT = 3
_RESULTS_BACKUP_COUNT = 1
_REAP_CACHE_LOCK = threading.Lock()
_REAP_LOG_CACHE_MAX = 8
_REAP_LOG_CACHE: dict[str, tuple[tuple[Any, ...], dict[str, Any]]] = {}
_SCRATCH_FILE_CACHE_MAX = 4096
_SCRATCH_FILE_CACHE: dict[str, tuple[int, int, tuple[Any, ...], frozenset[str]]] = {}
_SCRATCH_SCAN_CACHE_MAX = 8
_SCRATCH_SCAN_CACHE: dict[str, tuple[tuple[Any, ...], list[dict[str, Any]]]] = {}
_ORIG_READ_JSONL_ROTATED = read_jsonl_rotated
_REPARSE_POINT_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

_FAILURE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "open_pr_duplicate",
        re.compile(
            r"\bopen\s+(?:github\s+)?pr\b|\bcompeting\s+(?:root\s+)?pr\b|\bduplicate\s+(?:pr|submission)\b",
            re.I,
        ),
    ),
    (
        "rate_limit_429",
        re.compile(r"\b429\b|too\s+many\s+requests|rate[\s_-]*limit", re.I),
    ),
    (
        "sorryAx_or_tainted",
        re.compile(
            r"\bsorryax\b|\btainted\b|\b(?:disallowed|custom|uses|contains|banned)\s+axiom\b|\baxiom\s+violation\b",
            re.I,
        ),
    ),
    (
        "oom_or_memory",
        re.compile(
            r"\boom\b|\bmemory\b|\bram\b|\brss\b|excessive\s+memory|\bheartbeats?\b|\btimeout\b|\bwhnf\b|\bblowup\b",
            re.I,
        ),
    ),
    (
        "false_or_misstated",
        re.compile(
            r"(?<!\bno\s)(?<!\bnot\s)(?<!\bwithout\s)(?:\bcounterexample\b|\bcex\b)|\bmis-?stated\b|\bunfaithful\b|"
            r"\btypo\b|\bbroken\s+statement\b|\b(?:trivially|statement\s+is|claim\s+is|goal\s+is|root\s+is|proved)\s+false\b|\bdisproved\b",
            re.I,
        ),
    ),
    (
        "unregistered_4th",
        re.compile(r"\bunregistered\b|4th\+", re.I),
    ),
    (
        "reported_elsewhere",
        re.compile(
            r"\breported\s+(?:solved\s+)?elsewhere\b|\breported\b|\bflagged\b|\brefuted\b|"
            r"\bstatement_under_review\b|\bdesk\s+withheld\b",
            re.I,
        ),
    ),
    (
        "size_or_cert_budget",
        re.compile(
            r"\bkib\b|\b(?:512|1850)\b|\btoo\s+large\b|\btable\b|\bcertificate\b|\bexponential\b|\bcombinatorial\b",
            re.I,
        ),
    ),
    (
        "approach_barrier",
        re.compile(
            r"\bbreaks_at\b|\bapproach\s+failed\b|\bbarrier\b|\bneeds\s+new\b|"
            r"\bopen\s+(?:problem|conjecture|core|question|case|branch)\b|\bremains\s+open\b|"
            r"\bleaves?\s+(?!no\b|0\b|zero\b|none\b)[^\n]{0,40}\bopen\b|\bstill\s+open\b|(?<![a-z0-9])research[\s_-]*core(?![a-z0-9])",
            re.I,
        ),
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
    if max_lines <= 0 or is_link_or_junction(path.parent) or is_link_or_junction(path) or not path.is_file():
        return []
    raw = b""
    for attempt in range(4):
        try:
            with _open_reg_nofollow_nonblock(path) as fh:
                st = os.fstat(fh.fileno())
                if not stat.S_ISREG(st.st_mode):
                    return []
                if st.st_size > _MAX_READ_BYTES:
                    fh.seek(st.st_size - _MAX_READ_BYTES)
                    fh.readline()
                raw = fh.read(_MAX_READ_BYTES)
            break
        except FileNotFoundError:
            return []
        except PermissionError:
            if attempt >= 3:
                return []
            time.sleep(0.02 * (attempt + 1))
        except OSError as exc:
            if getattr(exc, "winerror", None) in (5, 32, 33) and attempt < 3:
                time.sleep(0.02 * (attempt + 1))
                continue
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
        except (ValueError, TypeError, RecursionError):
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _single_stat_sig(path: Path) -> tuple[bool, int, int, int]:
    if is_link_or_junction(path.parent) or is_link_or_junction(path):
        return (True, -1, -1, -1)
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            return (False, -1, -1, -1)
        return (False, st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        return (False, 0, 0, 0)


def _rotated_stat_sigs(path: Path, max_archives: int) -> tuple[tuple[bool, int, int, int], ...]:
    sigs = [_single_stat_sig(path)]
    for idx in range(1, max_archives + 1):
        sigs.append(_single_stat_sig(path.with_name(f"{path.name}.{idx}")))
    return tuple(sigs)


def _patterns_sig(patterns: tuple[tuple[str, re.Pattern[str]], ...]) -> tuple[tuple[str, str, int], ...]:
    return tuple((name, pat.pattern, pat.flags) for name, pat in patterns)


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
    seq = sys_summary.get("fixed_categories")
    if isinstance(seq, (list, set, tuple)):
        for cat in seq:
            try:
                fixed.add(normalize_category(str(cat)))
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
    active_py = py_patterns if py_patterns else _PY_SCRATCH_PATTERNS
    active_lean = lean_patterns if lean_patterns else _LEAN_SCRATCH_PATTERNS
    py_sig = _patterns_sig(active_py)
    lean_sig = _patterns_sig(active_lean)

    try:
        with os.scandir(workers_dir) as it:
            worker_names = sorted(
                e.name
                for e in it
                if e.name.startswith("solver-") and not e.is_symlink() and e.is_dir(follow_symlinks=False)
            )
    except OSError:
        return []

    dir_snapshot: list[tuple[str, tuple[tuple[str, int, int], ...]]] = []
    worker_files: list[tuple[str, list[tuple[str, Path, int, int]]]] = []
    for wname in worker_names:
        wdir = workers_dir / wname
        if is_link_or_junction(wdir):
            continue
        sc_dir = wdir / "scratch"
        if is_link_or_junction(sc_dir) or not sc_dir.is_dir():
            continue
        entries: list[tuple[str, Path, int, int]] = []
        try:
            with os.scandir(sc_dir) as it:
                for entry in it:
                    name = entry.name
                    if not name.endswith((".py", ".lean")):
                        continue
                    try:
                        if entry.is_symlink():
                            continue
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    if getattr(st, "st_file_attributes", 0) & _REPARSE_POINT_ATTR:
                        continue
                    entries.append((name, Path(entry.path), st.st_mtime_ns, st.st_size))
        except OSError:
            continue
        entries.sort(key=lambda row: row[0])
        if len(entries) > _MAX_SCRATCH_FILES_PER_WORKER:
            entries = entries[:_MAX_SCRATCH_FILES_PER_WORKER]
        dir_snapshot.append((wname, tuple((name, mt, sz) for name, _, mt, sz in entries)))
        worker_files.append((wname, entries))

    scan_key = os.path.normcase(str(workers_dir))
    scan_sig = (tuple(dir_snapshot), py_sig, lean_sig)
    with _REAP_CACHE_LOCK:
        cached_scan = _SCRATCH_SCAN_CACHE.get(scan_key)
        if cached_scan is not None and cached_scan[0] == scan_sig:
            return [
                {
                    "pattern": r["pattern"],
                    "lang": r["lang"],
                    "files": r["files"],
                    "worker_count": r["worker_count"],
                    "workers": list(r["workers"]),
                    "samples": list(r["samples"]),
                }
                for r in cached_scan[1]
            ]

    hits: dict[str, dict[str, Any]] = {}
    for wname, entries in worker_files:
        for fname, fp, mtime_ns, size in entries:
            is_py = fname.endswith(".py")
            lang = "python" if is_py else "lean"
            psig = py_sig if is_py else lean_sig
            fkey = os.path.normcase(str(fp))
            matched: frozenset[str] | None = None
            with _REAP_CACHE_LOCK:
                fc = _SCRATCH_FILE_CACHE.get(fkey)
                if fc is not None and fc[0] == mtime_ns and fc[1] == size and fc[2] == psig:
                    matched = fc[3]
            if matched is None:
                if is_link_or_junction(fp):
                    continue
                try:
                    with _open_reg_nofollow_nonblock(fp) as fh:
                        txt = fh.read(_MAX_SCRATCH_READ_BYTES).decode("utf-8", errors="replace")
                except OSError:
                    continue
                table = active_py if is_py else active_lean
                matched = frozenset(name for name, pat in table if pat.search(txt))
                with _REAP_CACHE_LOCK:
                    if len(_SCRATCH_FILE_CACHE) >= _SCRATCH_FILE_CACHE_MAX and fkey not in _SCRATCH_FILE_CACHE:
                        _SCRATCH_FILE_CACHE.pop(next(iter(_SCRATCH_FILE_CACHE)))
                    _SCRATCH_FILE_CACHE[fkey] = (mtime_ns, size, psig, matched)
            for name in matched:
                rec = hits.setdefault(
                    name,
                    {"pattern": name, "lang": lang, "files": 0, "workers": set(), "samples": []},
                )
                rec["files"] += 1
                rec["workers"].add(wname)
                if len(rec["samples"]) < 3:
                    rec["samples"].append(f"{wname}/{fname}")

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
    with _REAP_CACHE_LOCK:
        if len(_SCRATCH_SCAN_CACHE) >= _SCRATCH_SCAN_CACHE_MAX and scan_key not in _SCRATCH_SCAN_CACHE:
            _SCRATCH_SCAN_CACHE.pop(next(iter(_SCRATCH_SCAN_CACHE)))
        _SCRATCH_SCAN_CACHE[scan_key] = (
            scan_sig,
            [
                {
                    "pattern": r["pattern"],
                    "lang": r["lang"],
                    "files": r["files"],
                    "worker_count": r["worker_count"],
                    "workers": list(r["workers"]),
                    "samples": list(r["samples"]),
                }
                for r in out
            ],
        )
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
    min_sample = int(prior_defaults.get("min_solve_rate_sample") or 3)
    bounds_raw = prior_defaults.get("adjustment_bounds")
    if isinstance(bounds_raw, (list, tuple)) and len(bounds_raw) == 2:
        adj_min, adj_max = float(bounds_raw[0]), float(bounds_raw[1])
    else:
        adj_min, adj_max = _ADJ_MIN, _ADJ_MAX

    events_path = claims_dir / "events.jsonl"
    results_path = cfg.paths.handoff_results
    claims_link = is_link_or_junction(claims_dir)
    log_sig = (
        claims_link,
        _rotated_stat_sigs(events_path, _EVENTS_BACKUP_COUNT),
        _rotated_stat_sigs(results_path, _RESULTS_BACKUP_COUNT),
        _single_stat_sig(cfg.paths.skip_file),
        _single_stat_sig(cfg.paths.raced_cache_file),
        pack_rules["source"],
        pack_rules["pack_version"],
        _patterns_sig(active_failure_patterns),
        min_sample,
        adj_min,
        adj_max,
        limit,
    )
    cache_key = os.path.normcase(str(cfg.paths.root))
    mined: dict[str, Any] | None = None
    if read_jsonl_rotated is _ORIG_READ_JSONL_ROTATED:
        with _REAP_CACHE_LOCK:
            cached = _REAP_LOG_CACHE.get(cache_key)
            if cached is not None and cached[0] == log_sig:
                mined = cached[1]

    if mined is None:
        if claims_link:
            events: list[dict[str, Any]] = []
            skips: list[dict[str, Any]] = []
            raced: list[dict[str, Any]] = []
        else:
            events = read_jsonl_rotated(events_path, max_lines=limit, max_archives=_EVENTS_BACKUP_COUNT)
            skips = _read_jsonl_tail(cfg.paths.skip_file, limit)
            raced = _read_jsonl_tail(cfg.paths.raced_cache_file, limit)
        results = read_jsonl_rotated(results_path, max_lines=limit, max_archives=_RESULTS_BACKUP_COUNT)

        ok_by_fam: collections.Counter[str] = collections.Counter()
        skip_by_fam: collections.Counter[str] = collections.Counter()
        raced_by_fam: collections.Counter[str] = collections.Counter()
        fail_by_fam: collections.Counter[str] = collections.Counter()
        verify_s_by_fam: dict[str, list[float]] = collections.defaultdict(list)
        cluster_counts: collections.Counter[str] = collections.Counter()
        cluster_samples: dict[str, list[str]] = collections.defaultdict(list)
        remaining_result_fails: collections.Counter[str] = collections.Counter()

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
            pid = str(row.get("problem") or row.get("failed_item") or "").strip()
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
                remaining_result_fails[pid] += 1
                txt = str(row.get("tail") or row.get("error") or row.get("reason") or "")
                cat = _classify_failure(txt, fallback="submit_fail", patterns=active_failure_patterns)
                _add_cluster(cat, f"{pid}: {txt}" if pid else txt)
            elif ev == "send":
                rc = row.get("rc")
                if rc not in (0, None):
                    out = str(row.get("output") or row.get("error") or "")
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
            pid = str(row.get("problem") or row.get("file") or "").strip()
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
                # Avoid double-counting submit failures already logged in handoff_results.
                if remaining_result_fails[pid] > 0:
                    remaining_result_fails[pid] -= 1
                    continue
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

        failure_clusters = [
            {
                "category": cat,
                "count": int(cnt),
                "samples": list(cluster_samples.get(cat, ())),
            }
            for cat, cnt in cluster_counts.most_common()
        ]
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
        mined = {
            "family_adjustments": family_adjustments,
            "family_stats": family_stats,
            "failure_clusters": failure_clusters,
            "totals": totals,
        }
        post_sig = (
            is_link_or_junction(claims_dir),
            _rotated_stat_sigs(events_path, _EVENTS_BACKUP_COUNT),
            _rotated_stat_sigs(results_path, _RESULTS_BACKUP_COUNT),
            _single_stat_sig(cfg.paths.skip_file),
            _single_stat_sig(cfg.paths.raced_cache_file),
            pack_rules["source"],
            pack_rules["pack_version"],
            _patterns_sig(active_failure_patterns),
            min_sample,
            adj_min,
            adj_max,
            limit,
        )
        if read_jsonl_rotated is _ORIG_READ_JSONL_ROTATED and post_sig == log_sig:
            with _REAP_CACHE_LOCK:
                if len(_REAP_LOG_CACHE) >= _REAP_LOG_CACHE_MAX and cache_key not in _REAP_LOG_CACHE:
                    _REAP_LOG_CACHE.pop(next(iter(_REAP_LOG_CACHE)))
                _REAP_LOG_CACHE[cache_key] = (post_sig, mined)

    family_adjustments = dict(mined["family_adjustments"])
    family_stats = {k: dict(v) for k, v in mined["family_stats"].items()}
    failure_clusters = [
        {"category": c["category"], "count": c["count"], "samples": list(c["samples"])}
        for c in mined["failure_clusters"]
    ]
    totals = dict(mined["totals"])

    try:
        sys_summary = summarize_ledger(cfg)
    except Exception:
        sys_summary = {}
    fixed_cats = _fixed_rung34_categories(sys_summary)

    systematization_candidates: list[dict[str, Any]] = []
    for entry in failure_clusters:
        norm_cat = normalize_category(entry["category"])
        if entry["count"] >= 3 and norm_cat not in fixed_cats:
            systematization_candidates.append(
                {"category": entry["category"], "count": entry["count"], "samples": list(entry["samples"])}
            )

    scratch_harvest_candidates = _scan_scratch_patterns(
        cfg,
        py_patterns=active_py_patterns,
        lean_patterns=active_lean_patterns,
    )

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
                existing_data: dict[str, Any] | None = None
                if weights_path.is_file():
                    try:
                        parsed = json.loads(
                            weights_path.read_text(encoding="utf-8"),
                            parse_constant=reject_json_constant,
                        )
                        if isinstance(parsed, dict):
                            existing_data = parsed
                    except (OSError, UnicodeDecodeError, ValueError, TypeError, RecursionError):
                        existing_data = None
                unchanged = (
                    existing_data is not None
                    and existing_data.get("family_adjustments") == family_adjustments
                    and existing_data.get("family_stats") == family_stats
                    and existing_data.get("totals") == totals
                )
                if not unchanged:
                    claims_dir.mkdir(parents=True, exist_ok=True)
                    payload = {
                        "updated_utc": report["updated_utc"],
                        "family_adjustments": family_adjustments,
                        "family_stats": family_stats,
                        "totals": totals,
                    }
                    atomic_write_text(
                        weights_path,
                        json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n",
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
