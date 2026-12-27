"""Atomic cross-platform claim locks, unified lineage/twins/batch dedup, skip/raced registries, and live race checks."""
from __future__ import annotations

import json
import math
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import FleetConfig, atomic_write_text, is_valid_github_handle, normalize_worker_id
from .events import append_jsonl, log_event, surface_unread_notices, utc_now_iso
from .http_util import (
    fetch_problem_meta,
    query_desk_taken,
    query_pending_earliest_status,
    release_desk_lease,
)

FAMOUS_OPEN_KEYWORDS: tuple[str, ...] = (
    "collatz",
    "riemannzeta",
    "riemannhypothesis",
    "eulerbrick",
    "transcendental.",
    "pellnumbers",
    "cohenlenstra",
    "disjointnppairs",
    "weakbsd",
    "goldbach",
    "p_ne_np",
    "bealconjecture",
    "hodgeconjecture",
    "birchswinnertondyer",
    "twinprime",
    "abc_conjecture",
    "bunyakovsky",
    "schanuel",
    "poincareconjecture",
    "millennium",
    "fermatlast",
)

NON_MATH_KEYWORDS: tuple[str, ...] = (
    "physics",
    "quantum_gravity",
    "navier_stokes_cfd",
    "yang_mills_lattice",
)

# Exit codes (stable contract for agent prompts & automation)
RC_OK = 0
RC_ALREADY_CLAIMED = 2
RC_SIBLING_DUPLICATE = 3
RC_ALREADY_TAKEN_REMOTE = 4
RC_TIER3_BLOCKED = 5
RC_SKIP_LISTED = 6
RC_DEEP_SPAM_BLOCKED = 7
RC_PARALLEL_SIBLING = 8
RC_PAUSED = 9
RC_MAX_CLAIMS = 10
RC_SKIP_TRANSIENT = 11

DEFAULT_TRANSIENT_SKIP_PATTERNS: tuple[str, ...] = (
    r"\brc\s*=\s*0\b",
    r"\bexit(?:[_\s]?code)?\s*=\s*0\b",
    r"\bhttp(?:/\d+(?:\.\d+)?)?\s*429\b",
    r"\brate[\s_-]*limit(?:ed|ing)?\b",
    r"\bdesk[\s_-]*lease[\s_-]*failed\b",
    r"\bdesk[\s_-]+refusal\b",
    r"\bdesk[\s_-]+rejected\b",
    r"\btoo[\s_-]+many[\s_-]+leases\b",
    r"\btimeout\b",
    r"\btimed[\s_-]+out\b",
    r"\bconnection[\s_-]+reset\b",
    r"\bconnection[\s_-]+refused\b",
    r"(?<![A-Za-z0-9_.-])502(?![A-Za-z0-9_.-])",
    r"(?<![A-Za-z0-9_.-])503(?![A-Za-z0-9_.-])",
    r"(?<![A-Za-z0-9_.-])504(?![A-Za-z0-9_.-])",
    r"\bin[\s_-]+maintenance\b",
    r"\bssh[\s_-]+tunnel\b",
    r"\breported_solved_elsewhere\b",
    r"\balready[\s_-]+leased\b",
)

_CONCRETE_MATH_SKIP_RE = re.compile(
    r"\b(?:"
    r"open|false|cex|counterexample|infeasible|too[\s_-]*hard|unprovable|"
    r"sorryax\w*|oom|zfc|independent|"
    r"dead\s+tree|open\s+core|open_research_core|unsolved\s+open|"
    r"mis-?stated|unfaithful"
    r")\b",
    re.I,
)
_DEAD_TREE_REASON_RE = re.compile(r"dead\s+tree|open\s+core|open_research_core|unsolved\s+open", re.I)
_REDUCTION_ID_RE = re.compile(r"\.R\d+$")
_VALID_POOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

_HANDOFF_NAME_RE = re.compile(r"^(?:.+?__)?\d+(?:_\d+_[0-9a-f]+)?_solver-[^_]+_(.+)\.json$")
_RACED_COMPACT_BYTES = 256 * 1024


@dataclass
class ClaimResult:
    ok: bool
    exit_code: int
    message: str
    lock_path: Path | None = None


def clean_problem_id(problem_id: str) -> str:
    return (problem_id or "").strip().removesuffix(".lean")


def reduction_depth(problem_id: str) -> int:
    return len(re.findall(r"\.R\d+", problem_id))


def is_reduction_id(pid: str) -> bool:
    """Return True if `pid` names a reduction file `P.Rm` (including nested reductions)."""
    return bool(_REDUCTION_ID_RE.search(clean_problem_id(pid)))


def reduction_prefix_of(pid: str) -> str | None:
    """Return reduction prefix `P.Rm` for `P.Rm` or `P.Rm.Hk` (including nested reductions), else None."""
    clean = clean_problem_id(pid)
    m = re.match(r"^(.+\.R\d+)(?:\.H\d+)?$", clean)
    return m.group(1) if m else None


def is_filtered_target_name(pid: str) -> bool:
    low = (pid or "").lower()
    return any(kw in low for kw in FAMOUS_OPEN_KEYWORDS) or any(kw in low for kw in NON_MATH_KEYWORDS)


def lease_target_id(problem_id: str) -> str:
    """Return the upstream desk lease target ID (for reduction `P.R<n>`, upstream leases `P`)."""
    pid = clean_problem_id(problem_id)
    m = re.match(r"^(.+)\.R\d+$", pid)
    return m.group(1) if m else pid


def ancestor_ids(problem_id: str) -> list[str]:
    """Return `[problem_id, immediate_target/parent, ..., root]` matching upstream `tools/lint.py:lineage()`.

    Handles depth >= 2 reductions like `P.R1.H2.R1` -> `['P.R1.H2.R1', 'P.R1.H2', 'P']`.
    """
    pid = clean_problem_id(problem_id)
    if not pid:
        return []
    ids = [pid]
    cur = pid
    # Strip trailing .R<n> first if this is a reduction ID
    mr = re.match(r"^(.+)\.R\d+$", cur)
    if mr:
        cur = mr.group(1)
        if cur not in ids:
            ids.append(cur)
    while True:
        m = re.match(r"^(.+)\.R\d+\.H\d+$", cur)
        if not m:
            break
        cur = m.group(1)
        if cur not in ids:
            ids.append(cur)
    root = re.sub(r"\.R\d+.*$", "", pid)
    if root and root not in ids:
        ids.append(root)
    return ids


def parent_and_branch(problem_id: str) -> tuple[str, str] | None:
    """If problem_id is `P.Rm.Hj` (or `P.Rm`), return `(P, 'Rm')`; else None."""
    pid = clean_problem_id(problem_id)
    m = re.match(r"^(.+)\.(R\d+)(?:\.H\d+)?$", pid)
    if m:
        return m.group(1), m.group(2)
    return None


def all_parent_branches(problem_id: str) -> list[tuple[str, str]]:
    """Return all `(ancestor, branch)` pairs along a target's reduction path (detects nested parallel branches)."""
    pid = clean_problem_id(problem_id)
    pairs: list[tuple[str, str]] = []
    cur = pid
    mr = re.match(r"^(.+)\.(R\d+)$", cur)
    if mr:
        pairs.append((mr.group(1), mr.group(2)))
        cur = mr.group(1)
    while True:
        m = re.match(r"^(.+)\.(R\d+)\.H\d+$", cur)
        if not m:
            break
        pairs.append((m.group(1), m.group(2)))
        cur = m.group(1)
    return pairs


def read_external_blocker(cfg: FleetConfig) -> str | None:
    """Read trimmed 1-line summary from `claims/BLOCKED_EXTERNAL.flag` if present, else None."""
    flag = cfg.paths.blocked_external_flag
    if not flag.is_file():
        return None
    try:
        raw = flag.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in raw.splitlines():
        s = line.strip()
        if s:
            return s
    return flag.name


def block_external(cfg: FleetConfig, reason: str, *, worker: str = "fleet") -> Path:
    """Atomically write a 1-line external blocker flag and log `block_external`."""
    summary = " ".join((reason or "").splitlines()).strip() or "external_blocker"
    flag = cfg.paths.blocked_external_flag
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(flag, f"{summary}\n")
    log_event(cfg, worker or "fleet", "block_external", touch_hb=False, flag=flag.name, reason=summary)
    return flag


def unblock_external(cfg: FleetConfig, *, worker: str = "fleet") -> bool:
    """Remove `claims/BLOCKED_EXTERNAL.flag` if present and log `unblock_external`."""
    flag = cfg.paths.blocked_external_flag
    if not flag.is_file():
        return False
    flag.unlink(missing_ok=True)
    log_event(cfg, worker or "fleet", "unblock_external", touch_hb=False, flag=flag.name)
    return True


def pause_reason(cfg: FleetConfig) -> str | None:
    """Return active pause flag reason (`PROJECT_PAUSED.flag` or `PAUSED.flag`), or None."""
    for flag in (cfg.paths.project_paused_flag, cfg.paths.paused_flag):
        if flag.is_file():
            reason = flag.read_text(encoding="utf-8", errors="replace").strip() or flag.name
            return f"{flag.name}: {reason}"
    return None


def is_paused(cfg: FleetConfig) -> str | None:
    """Return active halt reason if `PROJECT_PAUSED.flag`, `PAUSED.flag`, or `BLOCKED_EXTERNAL.flag` is active."""
    pr = pause_reason(cfg)
    if pr:
        return pr
    ext = read_external_blocker(cfg)
    if ext:
        return f"{cfg.paths.blocked_external_flag.name}: {ext}"
    return None


def halt_state(cfg: FleetConfig) -> dict[str, Any]:
    """Return structured fleet halt state distinguishing pause flags from external blockers."""
    p_reason = pause_reason(cfg) or ""
    ext_reason = read_external_blocker(cfg) or ""
    return {
        "paused": bool(p_reason),
        "pause_reason": p_reason,
        "blocked_external": bool(ext_reason),
        "blocked_reason": ext_reason,
        "project_paused": cfg.paths.project_paused_flag.is_file(),
    }


def load_twins_map(oma_root: Path) -> dict[str, set[str]]:
    twins_path = oma_root / "data" / "twins.json"
    out: dict[str, set[str]] = {}
    if not twins_path.is_file():
        return out
    try:
        obj = json.loads(twins_path.read_text(encoding="utf-8"))
        for pair in obj.get("pairs", []):
            if isinstance(pair, list) and len(pair) >= 2:
                a, b = str(pair[0]), str(pair[1])
                out.setdefault(a, set()).add(b)
                out.setdefault(b, set()).add(a)
    except Exception:
        pass
    return out


def expand_with_twins(ids: list[str], oma_root: Path, *, twins_map: dict[str, set[str]] | None = None) -> list[str]:
    twins = twins_map if twins_map is not None else load_twins_map(oma_root)
    expanded = list(dict.fromkeys(ids))
    for pid in list(expanded):
        for t in sorted(twins.get(pid, ())):
            if t not in expanded:
                expanded.append(t)
    return expanded


def lineage_ids(cfg: FleetConfig, problem_id: str, *, twins_map: dict[str, set[str]] | None = None) -> list[str]:
    """Return `[problem_id, ancestors..., twins...]` consistently across every module."""
    return expand_with_twins(ancestor_ids(problem_id), cfg.paths.oma_root, twins_map=twins_map)


def is_solved_by_ancestors(
    cfg: FleetConfig,
    problem_id: str,
    solved_ids: set[str],
    *,
    twins_map: dict[str, set[str]] | None = None,
) -> bool:
    """Return True if `problem_id` or a proof ancestor/twin is in `solved_ids`.

    A reduction `P.Rm` in `solved_ids` never marks `P`, `P.Rm`, or its open children `P.Rm.H*` solved.
    """
    pid = clean_problem_id(problem_id)
    if not pid or not solved_ids:
        return False
    for cid in lineage_ids(cfg, pid, twins_map=twins_map):
        if cid in solved_ids and not is_reduction_id(cid):
            return True
    return False


def resolve_newest_upstream_ref(oma_root: Path, git_bin: str = "git") -> str:
    """Resolve the newest upstream commit ref among oma.sh's refs/oma/*, upstream/main, and HEAD."""
    if not (oma_root / ".git").exists():
        return ""
    candidates = (
        "refs/oma/upstream/lefttosolve2/open-math-agents",
        "refs/remotes/upstream/main",
        "refs/oma/lint-main",
        "HEAD",
    )
    best_ref = ""
    best_ts = -1
    for ref in candidates:
        try:
            res = subprocess.run(
                [git_bin, "-C", str(oma_root), "log", "-1", "--format=%ct", ref],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip().isdigit():
                ts = int(res.stdout.strip())
                if ts > best_ts:
                    best_ts = ts
                    best_ref = ref
        except Exception:
            continue
    return best_ref


def resolve_upstream_sha(oma_root: Path, git_bin: str = "git") -> str:
    ref = resolve_newest_upstream_ref(oma_root, git_bin=git_bin)
    if not ref:
        return ""
    try:
        res = subprocess.run(
            [git_bin, "-C", str(oma_root), "rev-parse", ref],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
        sha = res.stdout.strip()
        if res.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", sha):
            return sha
    except Exception:
        pass
    return ""


# ---------- Bulk snapshot loaders (O(1) hot-path lookups for discover.py) ----------


def load_skip_index(cfg: FleetConfig) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Return `(exact_skip_map, propagated_prefix_map)` in one single file read.

    Propagated prefixes include:
      - `sorryAx_tainted` roots/nodes (propagating to `.R<n>` descendants)
      - dead-tree / open-core skips on `P.Rm` or `P.Rm.Hk` (propagating to reduction prefix `P.Rm`
        so all sibling leaves `P.Rm.H*` and descendants `P.Rm.*` are skipped).
    """
    exact: dict[str, dict[str, Any]] = {}
    propagated: dict[str, dict[str, Any]] = {}
    p = cfg.paths.skip_file
    if not p.is_file():
        return exact, propagated
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            prob = clean_problem_id(str(obj.get("problem", "")))
            if not prob:
                continue
            exact[prob] = obj
            reason = str(obj.get("reason", ""))
            if re.search(r"sorryAx_tainted|carries sorryAx|pulls sorryAx", reason):
                propagated[prob] = obj
            if _DEAD_TREE_REASON_RE.search(reason):
                red_prefix = reduction_prefix_of(prob)
                if red_prefix:
                    propagated[red_prefix] = obj
    except OSError:
        pass
    return exact, propagated


def find_fleet_skip(
    cfg: FleetConfig,
    problem_id: str,
    *,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
    twins_map: dict[str, set[str]] | None = None,
) -> dict[str, Any] | None:
    pid = clean_problem_id(problem_id)
    exact, propagated = skip_index if skip_index is not None else load_skip_index(cfg)
    if not exact and not propagated:
        return None
    for cid in expand_with_twins([pid], cfg.paths.oma_root, twins_map=twins_map):
        if cid in exact:
            return exact[cid]
    for prefix, obj in propagated.items():
        if _REDUCTION_ID_RE.search(prefix):
            if pid == prefix or pid.startswith(f"{prefix}."):
                return obj
        elif re.match(rf"^{re.escape(prefix)}\.R\d+(?:\.|$)", pid):
            return obj
    return None


def is_problem_skipped(
    cfg: FleetConfig,
    problem_id: str,
    *,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
    twins_map: dict[str, set[str]] | None = None,
) -> dict[str, Any] | None:
    """Return matching fleet skip entry (exact, twin, sorryAx-propagated, or dead-tree-propagated), else None."""
    return find_fleet_skip(cfg, problem_id, skip_index=skip_index, twins_map=twins_map)


def find_skipped_siblings(
    cfg: FleetConfig,
    problem_id: str,
    *,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
) -> list[dict[str, Any]]:
    """Return non-dead-tree skipped sibling leaves `P.Rm.Hk` (k != j) for leaf `P.Rm.Hj`."""
    pid = clean_problem_id(problem_id)
    m = re.match(r"^(.+\.R\d+)\.(H\d+)$", pid)
    if not m:
        return []
    prefix = m.group(1)
    exact, _ = skip_index if skip_index is not None else load_skip_index(cfg)
    hits: list[dict[str, Any]] = []
    for s_pid, s_obj in sorted(exact.items()):
        if s_pid == pid:
            continue
        sm = re.match(r"^(.+\.R\d+)\.(H\d+)$", s_pid)
        if not sm or sm.group(1) != prefix:
            continue
        if _DEAD_TREE_REASON_RE.search(str(s_obj.get("reason", ""))):
            continue
        hits.append(s_obj)
    return hits


def _warn_skipped_siblings(
    cfg: FleetConfig,
    problem_id: str,
    *,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
) -> None:
    sibs = find_skipped_siblings(cfg, problem_id, skip_index=skip_index)
    if not sibs:
        return
    sib_names = ", ".join(clean_problem_id(str(s.get("problem", ""))) for s in sibs)
    sib_reasons = "; ".join(
        f"{clean_problem_id(str(s.get('problem', '')))}: {str(s.get('reason', 'skipped')).strip()}"
        for s in sibs
    )
    print(
        f"WARN (SIBLING_SKIPPED): sibling(s) {sib_names} already skipped ({sib_reasons}) "
        "— root closure may require solving or replacing those siblings.",
        file=sys.stderr,
    )


def _transient_skip_patterns(cfg: FleetConfig) -> list[str]:
    patterns: list[str] = list(DEFAULT_TRANSIENT_SKIP_PATTERNS)
    ov = cfg.data.get("overseer")
    if isinstance(ov, dict):
        extra = ov.get("transient_skip_reason_patterns")
        if isinstance(extra, list):
            for item in extra:
                if isinstance(item, str) and item.strip():
                    patterns.append(item.strip())
    return patterns


def match_transient_skip_reason(cfg: FleetConfig, reason: str) -> str | None:
    """Return the matched transient pattern if `reason` is a transient infra/quota failure without a math blocker."""
    text = (reason or "").strip()
    if not text:
        return None
    if _CONCRETE_MATH_SKIP_RE.search(text):
        return None
    for pat in _transient_skip_patterns(cfg):
        try:
            if re.search(pat, text, re.I):
                return pat
        except re.error:
            continue
    return None


def add_fleet_skip(
    cfg: FleetConfig,
    problem_id: str,
    worker: str,
    reason: str,
    *,
    allow_transient: bool = False,
) -> bool:
    """Append problem_id to claims/skip_targets.jsonl, rejecting transient infra/quota/lease failures by default."""
    pid = clean_problem_id(problem_id)
    reason = (reason or "").strip()
    if not allow_transient:
        matched_pat = match_transient_skip_reason(cfg, reason)
        if matched_pat is not None:
            print(
                f"[guard] NOT adding {pid} to skip_targets.jsonl: reason matched transient error pattern "
                f"{matched_pat!r} without a concrete mathematical blocker. Retry after recovery, pass "
                "allow_transient=True, or supply a concrete mathematical reason.",
                file=sys.stderr,
            )
            return False

    existing = find_fleet_skip(cfg, pid)
    if existing:
        upgrade_to_dead_tree = bool(
            _DEAD_TREE_REASON_RE.search(reason)
            and not _DEAD_TREE_REASON_RE.search(str(existing.get("reason", "")))
        )
        if not upgrade_to_dead_tree:
            return False

    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    rec = {
        "problem": pid,
        "solver": normalize_worker_id(worker) or "unknown",
        "reason": reason or "marked skip",
        "ts": utc_now_iso(),
    }
    append_jsonl(cfg.paths.skip_file, rec)
    return True


def load_raced_index(cfg: FleetConfig, ttl_sec: int = 5400) -> dict[str, str]:
    """Return active `{problem_id: reason}` map in one single file read."""
    out: dict[str, str] = {}
    p = cfg.paths.raced_cache_file
    if not p.is_file():
        return out
    now = time.time()
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            prob = clean_problem_id(str(obj.get("problem", "")))
            if not prob:
                continue
            if obj.get("permanent") is True or (now - float(obj.get("ts_epoch", 0))) <= ttl_sec:
                out[prob] = str(obj.get("reason") or "raced")
    except OSError:
        pass
    return out


def compact_raced_cache(cfg: FleetConfig, ttl_sec: int = 5400) -> int:
    """Atomically compact raced_cache.jsonl, retaining only latest live/permanent entry per problem."""
    p = cfg.paths.raced_cache_file
    if not p.is_file():
        return 0
    now = time.time()
    latest: dict[str, dict[str, Any]] = {}
    total_lines = 0
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            total_lines += 1
            try:
                obj = json.loads(line)
            except Exception:
                continue
            prob = clean_problem_id(str(obj.get("problem", "")))
            if not prob:
                continue
            if obj.get("permanent") is True or (now - float(obj.get("ts_epoch", 0))) <= ttl_sec:
                prev = latest.get(prob)
                if prev is None or obj.get("permanent") is True or not prev.get("permanent"):
                    obj["problem"] = prob
                    latest[prob] = obj
    except OSError:
        return 0
    dropped = max(0, total_lines - len(latest))
    if dropped > 0:
        text = "".join(json.dumps(v, separators=(",", ":")) + "\n" for v in latest.values())
        try:
            atomic_write_text(p, text)
        except OSError:
            pass
    return dropped


def find_raced_cache(
    cfg: FleetConfig,
    problem_id: str,
    ttl_sec: int = 5400,
    *,
    raced_index: dict[str, str] | None = None,
    twins_map: dict[str, set[str]] | None = None,
) -> str | None:
    idx = raced_index if raced_index is not None else load_raced_index(cfg, ttl_sec=ttl_sec)
    if not idx:
        return None
    for cid in lineage_ids(cfg, problem_id, twins_map=twins_map):
        if cid in idx:
            return idx[cid]
    return None


def add_raced_cache(cfg: FleetConfig, problem_id: str, reason: str, permanent: bool | None = None) -> None:
    pid = clean_problem_id(problem_id)
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    is_perm = (
        permanent
        if permanent is not None
        else bool(re.search(r"already (?:solved|merged|refuted|settled|proved)|marked blocked", reason, re.I))
    )
    # Deduplicate against active entries to avoid unbounded append bloat
    existing = load_raced_index(cfg)
    if pid in existing and not is_perm:
        return
    rec = {
        "problem": pid,
        "reason": reason,
        "ts_epoch": int(time.time()),
        "permanent": is_perm,
    }
    append_jsonl(cfg.paths.raced_cache_file, rec)
    try:
        if cfg.paths.raced_cache_file.stat().st_size > _RACED_COMPACT_BYTES:
            compact_raced_cache(cfg)
    except OSError:
        pass


# ---------- Shared .oma/batch TSV & handoff parsers ----------


def parse_batch_tsv_entries(path: Path, *, is_site_tsv: bool = False) -> tuple[list[str], int]:
    """Parse `.oma/batch/{queue,sending,sent,site}.tsv` explicitly by tab columns.

    For `site.tsv`, only rows whose status column starts with `receipt ` count as accepted;
    rejected rows (e.g. `identical_to_a_queued_receipt`) are excluded from accepted paths and
    counted separately as `rejected_count`.
    Returns `(accepted_rel_paths, rejected_count)`.
    """
    accepted: list[str] = []
    rejected = 0
    if not path.is_file():
        return accepted, rejected
    try:
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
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
            if is_site_tsv:
                # Upstream site.tsv format: <ts>\t<sub>\t<path>\t<receipt N | reject reason>
                status = cols[3].strip() if len(cols) >= 4 else ""
                if status.startswith("receipt "):
                    if rel_path:
                        accepted.append(rel_path)
                else:
                    rejected += 1
            else:
                if rel_path:
                    accepted.append(rel_path)
    except OSError:
        pass
    return accepted, rejected


def extract_handoff_problem_ids(json_path: Path, *, include_reductions: bool = True) -> list[str]:
    """Read exact problem ID(s) from a handoff bundle JSON (supporting single and atomic_multi bundles)."""
    try:
        meta = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(meta, dict):
            if meta.get("bundle_type") == "atomic_multi" and isinstance(meta.get("items"), list):
                out: list[str] = []
                saw_item = False
                for it in meta["items"]:
                    if not isinstance(it, dict) or not it.get("problem"):
                        continue
                    saw_item = True
                    pid = clean_problem_id(str(it.get("problem", "")))
                    if not pid:
                        continue
                    if not include_reductions and (
                        str(it.get("kind", "")).strip().lower() == "reduction" or is_reduction_id(pid)
                    ):
                        continue
                    out.append(pid)
                if saw_item:
                    return out
            if meta.get("problem"):
                pid = clean_problem_id(str(meta["problem"]))
                if not include_reductions and (
                    str(meta.get("kind", "")).strip().lower() == "reduction" or is_reduction_id(pid)
                ):
                    return []
                return [pid] if pid else []
    except Exception:
        pass
    # Fallback structured filename parse (never suffix glob)
    m = _HANDOFF_NAME_RE.match(json_path.name)
    if not m:
        return []
    pid = m.group(1)
    if not include_reductions and is_reduction_id(pid):
        return []
    return [pid]


@dataclass
class SiblingBatchIndex:
    proof_hits: dict[str, str]          # problem_id -> source description
    inflight_reds: dict[str, tuple[str, str]]  # reduction_id (P.Rm) -> (parent P, source)
    handoff_hits: dict[str, str]        # problem_id -> handoff description


def load_sibling_batch_index(cfg: FleetConfig, *, active_only: bool = False) -> SiblingBatchIndex:
    """Build an O(1) snapshot across all `.oma/batch/*.tsv` and `handoff/` directories."""
    proof_hits: dict[str, str] = {}
    inflight_reds: dict[str, tuple[str, str]] = {}
    handoff_hits: dict[str, str] = {}

    batch_files = ("queue.tsv", "sending.tsv") if active_only else ("queue.tsv", "sending.tsv", "sent.tsv", "site.tsv")
    for oma_repo in cfg.paths.all_oma_repos():
        bdir = oma_repo / ".oma" / "batch"
        who = oma_repo.parent.name
        for bf in batch_files:
            fp = bdir / bf
            if not fp.is_file():
                continue
            rels, _ = parse_batch_tsv_entries(fp, is_site_tsv=(bf == "site.tsv"))
            for rp in rels:
                if rp.startswith("proofs/") and rp.endswith(".lean"):
                    pid = rp[len("proofs/") : -5]
                    proof_hits.setdefault(pid, f"{who} ({bf}: {rp})")
                elif rp.startswith("reductions/") and rp.endswith(".lean") and bf in ("queue.tsv", "sending.tsv"):
                    rid = rp[len("reductions/") : -5]
                    pb = parent_and_branch(rid)
                    if pb:
                        inflight_reds.setdefault(rid, (pb[0], f"{who} ({bf}: {rp})"))

    # Check compact done_index.txt if present (O(1) scale for multi-week fleets)
    if not active_only and cfg.paths.handoff_done_index.is_file():
        try:
            for line in cfg.paths.handoff_done_index.read_text(encoding="utf-8", errors="replace").splitlines():
                pid = clean_problem_id(line)
                if pid:
                    handoff_hits.setdefault(pid, "submitter (handoff/done_index)")
        except OSError:
            pass

    hdirs = (
        [("pending", cfg.paths.handoff_pending), ("processing", cfg.paths.handoff_processing)]
        if active_only
        else [
            ("pending", cfg.paths.handoff_pending),
            ("processing", cfg.paths.handoff_processing),
            ("done", cfg.paths.handoff_done),
        ]
    )
    for sub_name, hdir in hdirs:
        if not hdir.is_dir():
            continue
        for jf in hdir.glob("*.json"):
            src_desc = f"submitter (handoff/{sub_name}: {jf.name})"
            for pid in extract_handoff_problem_ids(jf):
                if not pid:
                    continue
                handoff_hits.setdefault(pid, src_desc)
                if sub_name in ("pending", "processing") and is_reduction_id(pid):
                    pb = parent_and_branch(pid)
                    if pb:
                        inflight_reds.setdefault(pid, (pb[0], src_desc))

    return SiblingBatchIndex(proof_hits=proof_hits, inflight_reds=inflight_reds, handoff_hits=handoff_hits)


def find_sibling_batch_hit(
    cfg: FleetConfig,
    problem_id: str,
    *,
    batch_index: SiblingBatchIndex | None = None,
    twins_map: dict[str, set[str]] | None = None,
    active_only: bool = False,
) -> str | None:
    """Check sibling `.oma/batch/*.tsv` and submitter handoff queues with twin/ancestor awareness.

    Crucially: a queued/sent reduction `P.R1` blocks claiming `P` or competing branch `P.R2.H1`,
    but NEVER blocks claiming its own child leaves `P.R1.H1..H4`!
    """
    pid = clean_problem_id(problem_id)
    idx = batch_index if batch_index is not None else load_sibling_batch_index(cfg, active_only=active_only)
    check_ids = lineage_ids(cfg, pid, twins_map=twins_map)
    my_branches = dict(all_parent_branches(pid))

    for cid in check_ids:
        if cid in idx.proof_hits:
            return idx.proof_hits[cid]
        if cid in idx.handoff_hits:
            if cid == pid:
                return idx.handoff_hits[cid]
            if not is_reduction_id(cid):
                return f"{idx.handoff_hits[cid]} (ancestor/twin {cid})"

    # In-flight reduction collision: block exact reduction duplicate, direct root `P`, or competing branch `P.Rm` (m != my_branch)
    for rid, (r_parent, src_desc) in idx.inflight_reds.items():
        if rid == pid:
            return src_desc
        if r_parent == pid:
            return f"{src_desc} (in-flight reduction of {pid})"
        if r_parent in my_branches:
            r_pb = parent_and_branch(rid)
            if r_pb and r_pb[1] != my_branches[r_parent]:
                return f"{src_desc} (competing reduction branch {r_pb[1]} of {r_parent})"
    return None


# ---------- Claim lock reading, wall-clock age, pruning, and atomic claiming ----------


def read_lock_meta(lock_path: Path) -> dict[str, Any]:
    raw = lock_path.read_text(encoding="utf-8", errors="replace").strip()
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    out: dict[str, Any] = {}
    for tok in raw.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def _parse_iso_epoch(ts_str: str) -> float | None:
    s = (ts_str or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).astimezone(timezone.utc).timestamp()
    except Exception:
        return None


def list_active_locks(cfg: FleetConfig) -> list[dict[str, Any]]:
    if not cfg.paths.claims_dir.is_dir():
        return []
    now = time.time()
    out: list[dict[str, Any]] = []
    for lp in sorted(cfg.paths.claims_dir.glob("*.lock")):
        if lp.name in ("send.lock", ".prune.lock"):
            continue
        try:
            st = lp.stat()
            meta = read_lock_meta(lp)
            raw_solver = str(meta.get("solver", "")).strip()
            try:
                solver = normalize_worker_id(raw_solver) if raw_solver else ""
            except ValueError:
                solver = ""
            claimed_utc = str(meta.get("claimed_utc", ""))
            claimed_epoch = _parse_iso_epoch(claimed_utc) or st.st_mtime
            wall_age_min = round(max(0.0, (now - claimed_epoch) / 60.0), 1)
            hb_age_min = round(max(0.0, (now - st.st_mtime) / 60.0), 1)
            out.append(
                {
                    "problem": lp.name[:-5],
                    "solver": solver,
                    "claimed_utc": claimed_utc,
                    "pid": meta.get("pid", 0),
                    "age_min": wall_age_min,
                    "heartbeat_age_min": hb_age_min,
                    "mtime_ns": st.st_mtime_ns,
                    "lock_path": lp,
                }
            )
        except OSError:
            continue
    return out


def _acquire_short_lock(lock_file: Path, stale_sec: float = 15.0) -> bool:
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    if lock_file.is_file():
        try:
            if (time.time() - lock_file.stat().st_mtime) > stale_sec:
                lock_file.unlink(missing_ok=True)
        except OSError:
            pass
    try:
        fd = os.open(str(lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            os.write(fd, f"{os.getpid()}\n".encode("utf-8"))
        finally:
            os.close(fd)
        return True
    except FileExistsError:
        return False


def prune_stale(cfg: FleetConfig, stale_minutes: int | None = None) -> tuple[int, int]:
    """Prune heartbeat-stale, 0-byte/ownerless (>15s), or already-handed-off claim locks & expired leases safely."""
    mins = int(
        stale_minutes
        if stale_minutes is not None
        else cfg.data.get("overseer", {}).get("claim_stale_minutes", 60)
    )
    now = time.time()
    cutoff = now - mins * 60.0
    pruned_locks = 0
    if cfg.paths.claims_dir.is_dir():
        prune_lock = cfg.paths.claims_dir / ".prune.lock"
        have_lock = _acquire_short_lock(prune_lock)
        try:
            batch_idx = load_sibling_batch_index(cfg)
            twins = load_twins_map(cfg.paths.oma_root)
            for lp in list(cfg.paths.claims_dir.glob("*.lock")):
                if lp.name in ("send.lock", ".prune.lock"):
                    continue
                try:
                    st = lp.stat()
                    pid_name = lp.name[:-5]
                    meta = read_lock_meta(lp)
                    owner = str(meta.get("solver", "")).strip()
                    is_stale = st.st_mtime < cutoff
                    is_empty_orphan = (st.st_size == 0 or not owner) and (now - st.st_mtime) > 15.0
                    is_already_submitted = bool(find_sibling_batch_hit(cfg, pid_name, batch_index=batch_idx, twins_map=twins))
                    if is_stale or is_empty_orphan or is_already_submitted:
                        # Re-stat right before unlink to avoid racing with concurrent heartbeat/re-acquisition
                        st2 = lp.stat()
                        if st2.st_mtime_ns == st.st_mtime_ns:
                            lp.unlink(missing_ok=True)
                            pruned_locks += 1
                except OSError:
                    pass
        finally:
            if have_lock:
                prune_lock.unlink(missing_ok=True)

    lease_cutoff = now - 3600.0
    pruned_leases = 0
    for oma_repo in cfg.paths.all_oma_repos():
        ldir = oma_repo / ".oma" / "leases"
        if not ldir.is_dir():
            continue
        for lf in ldir.iterdir():
            if not lf.is_file():
                continue
            try:
                if lf.stat().st_mtime < lease_cutoff:
                    lf.unlink(missing_ok=True)
                    pruned_leases += 1
            except OSError:
                pass
    return pruned_locks, pruned_leases


def check_local_upstream_merged(
    cfg: FleetConfig,
    problem_id: str,
    *,
    twins_map: dict[str, set[str]] | None = None,
) -> str | None:
    """Instant (0.05s, zero-network) check against newest local upstream ref (`refs/oma/*` or `upstream/main`)."""
    oma_root = cfg.paths.oma_root
    if not (oma_root / ".git").exists():
        return None
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    ref = resolve_newest_upstream_ref(oma_root, git_bin=git_bin)
    if not ref:
        return None
    pid = clean_problem_id(problem_id)
    check_ids = lineage_ids(cfg, pid, twins_map=twins_map)
    paths = [f"proofs/{cid}.lean" for cid in check_ids]
    try:
        res = subprocess.run(
            [git_bin, "-C", str(oma_root), "ls-tree", "--name-only", ref, "--", *paths],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if res.returncode == 0:
            hits = [line.strip() for line in res.stdout.splitlines() if line.strip()]
            if hits:
                first = hits[0]
                if first == f"proofs/{pid}.lean":
                    return f"already merged on local {ref} ({first})"
                return f"ancestor/twin already merged on local {ref} ({first})"
    except Exception:
        pass
    return None


def _is_external_author(who_raw: str, own_handle: str) -> bool:
    """True if `who_raw` represents another agent (avoiding self-race bugs when handle or `by` is empty)."""
    who = (who_raw or "").strip().lower()
    own = (own_handle or "").strip().lower()
    if own and who and who == own:
        return False
    # If own handle is unset/empty, we cannot safely assume an authorless or own hit is external;
    # still flag explicit non-empty rival handles when own is empty, and flag empty-by hits when own is set.
    if not own and not who:
        return False
    return True


def check_live_race_status(
    cfg: FleetConfig,
    problem_ids: list[str],
    *,
    timeout: int = 8,
    include_desk_taken: bool = True,
    update_cache: bool = True,
    use_cache: bool = True,
) -> tuple[dict[str, str], bool, str]:
    """Shared live race checker expanding ancestors & twins across `/api/pending` and `/api/desk/taken`.

    Returns `({problem_id: reason}, api_ok, error_msg)`.
    """
    twins = load_twins_map(cfg.paths.oma_root)
    handle = cfg.github_handle
    clean_pids = [clean_problem_id(p) for p in problem_ids if clean_problem_id(p)]
    if not clean_pids:
        return {}, True, ""

    pid_to_check_ids: dict[str, list[str]] = {}
    all_rel_paths: list[str] = []
    all_ids: list[str] = []
    for pid in clean_pids:
        cids = lineage_ids(cfg, pid, twins_map=twins)
        pid_to_check_ids[pid] = cids
        for c in cids:
            all_ids.append(c)
            all_rel_paths.append(f"proofs/{c}.lean")
            if re.search(r"\.R\d+$", c):
                all_rel_paths.append(f"reductions/{c}.lean")

    earliest, ok_pend, err_pend = query_pending_earliest_status(
        all_rel_paths,
        github_handle=handle,
        timeout=timeout,
        cfg=cfg,
        use_cache=use_cache,
    )

    taken_map: dict[str, dict[str, Any]] = {}
    ok_taken = True
    err_taken = ""
    if include_desk_taken:
        taken_map, ok_taken, err_taken = query_desk_taken(
            all_ids,
            github_handle=handle,
            timeout=timeout,
            cfg=cfg,
        )

    raced: dict[str, str] = {}
    for pid in clean_pids:
        cids = pid_to_check_ids[pid]
        reason = ""
        for cid in cids:
            for rp in (f"proofs/{cid}.lean", f"reductions/{cid}.lean"):
                hit = earliest.get(rp)
                if isinstance(hit, dict):
                    who_raw = str(hit.get("by") or "")
                    if not _is_external_author(who_raw, handle):
                        continue
                    who = who_raw or "another agent"
                    pr = f"PR #{hit['pr']}" if hit.get("pr") else "pending site/batch queue"
                    reason = f"@{who} already has {rp} pending ({pr})"
                    if update_cache:
                        add_raced_cache(cfg, pid, reason, permanent=False)
                    break
            if reason:
                break
            thit = taken_map.get(cid)
            if isinstance(thit, dict):
                who_raw = str(thit.get("by") or thit.get("handle") or "")
                kind = str(thit.get("kind") or thit.get("status") or "taken")
                if kind == "on_main":
                    reason = f"{cid} already on main (desk/taken)"
                    if update_cache:
                        add_raced_cache(cfg, pid, reason, permanent=True)
                    break
                if _is_external_author(who_raw, handle):
                    who = who_raw or "another agent"
                    reason = f"@{who} holds {cid} ({kind} via /api/desk/taken)"
                    if update_cache:
                        add_raced_cache(cfg, pid, reason, permanent=False)
                    break
        if reason:
            raced[pid] = reason

    api_ok = ok_pend or (include_desk_taken and ok_taken)
    err_msg = "; ".join(e for e in (err_pend, err_taken) if e)
    return raced, api_ok, err_msg


def check_remote_taken(cfg: FleetConfig, problem_id: str) -> str | None:
    """Check local upstream ref, raced cache, live /api/pending + /api/desk/taken, and /api/problems (with twins)."""
    pid = clean_problem_id(problem_id)
    twins = load_twins_map(cfg.paths.oma_root)
    local_hit = check_local_upstream_merged(cfg, pid, twins_map=twins)
    if local_hit:
        return local_hit

    cached = find_raced_cache(cfg, pid, twins_map=twins)
    if cached:
        return f"cached race ({cached})"

    raced, _, _ = check_live_race_status(cfg, [pid], timeout=8, include_desk_taken=True, update_cache=True)
    if pid in raced:
        return raced[pid]

    # Check /api/problems for target + root + twins
    meta_ids = list(dict.fromkeys([pid, *expand_with_twins([ancestor_ids(pid)[-1]], cfg.paths.oma_root, twins_map=twins)]))
    for mid in meta_ids[:4]:
        meta = fetch_problem_meta(mid, timeout=6, cfg=cfg)
        if meta:
            if meta.get("solved") is True:
                reason = f"{mid} already solved on lefttosolve.com"
                add_raced_cache(cfg, pid, reason, permanent=True)
                return reason
            if meta.get("refuted") is True:
                reason = f"{mid} already refuted on lefttosolve.com"
                add_raced_cache(cfg, pid, reason, permanent=True)
                return reason
            if meta.get("blocked") is True:
                reason = f"{mid} marked blocked on lefttosolve.com"
                add_raced_cache(cfg, pid, reason, permanent=True)
                return reason
    return None


def _release_worker_desk_lease(cfg: FleetConfig, worker: str, problem_id: str, reason: str = "") -> None:
    w_oma = cfg.paths.worker_oma(worker)
    target = lease_target_id(problem_id)
    lease_path = w_oma / ".oma" / "leases" / target
    if not lease_path.is_file():
        return
    tok = lease_path.read_text(encoding="utf-8", errors="replace").strip()
    if not tok:
        lease_path.unlink(missing_ok=True)
        return
    if find_sibling_batch_hit(cfg, problem_id):
        return
    oma_reason = "other"
    if re.search(r"false|cex|counterexample|mis-?stated|sorryAx", reason, re.I):
        oma_reason = "statement_seems_false"
    elif re.search(r"time|budget|timeout|oom|infeasible|too_hard|open", reason, re.I):
        oma_reason = "too_hard"
    # Always attempt server release (oma.sh beat keeps >20m leases alive!); unlink ONLY when confirmed
    if release_desk_lease(tok, reason=oma_reason, cfg=cfg):
        lease_path.unlink(missing_ok=True)


def _check_active_lock_conflicts(
    cfg: FleetConfig,
    w: str,
    pid: str,
    active: list[dict[str, Any]],
    *,
    allow_overlap: bool,
    twins_map: dict[str, set[str]],
    self_mtime_ns: int | None = None,
) -> ClaimResult | None:
    """Validate max-claims, ancestor/descendant overlap, twin overlap, and nested parallel branches."""
    my_locks = [a for a in active if a["solver"] == w and a["problem"] != pid]
    max_claims = 2 if allow_overlap else 1
    if len(my_locks) >= max_claims:
        held = ", ".join(a["problem"] for a in my_locks)
        return ClaimResult(
            False,
            RC_MAX_CLAIMS,
            f"MAX_CLAIMS: worker '{w}' already holds {held}. Release it first or pass --allow-overlap.",
        )

    my_lineage = set(lineage_ids(cfg, pid, twins_map=twins_map))
    my_branches = dict(all_parent_branches(pid))

    for a in active:
        other_pid = a["problem"]
        if other_pid == pid:
            continue
        if a["solver"] == w:
            continue
        # Deterministic tie-breaker during post-lock TOCTOU checks: earlier (mtime_ns, problem) wins
        if self_mtime_ns is not None and (a["mtime_ns"], other_pid) > (self_mtime_ns, pid):
            continue

        other_lineage = set(lineage_ids(cfg, other_pid, twins_map=twins_map))
        if pid in other_lineage or other_pid in my_lineage or (my_lineage & other_lineage and (pid in other_lineage or other_pid in my_lineage)):
            return ClaimResult(
                False,
                RC_ALREADY_CLAIMED,
                f"ALREADY_CLAIMED: worker '{a['solver']}' holds overlapping ancestor/descendant/twin {other_pid}.",
            )
        # Check direct twin overlap on roots or steps
        my_twins = set(expand_with_twins([pid], cfg.paths.oma_root, twins_map=twins_map)) - {pid}
        if other_pid in my_twins:
            return ClaimResult(
                False,
                RC_ALREADY_CLAIMED,
                f"ALREADY_CLAIMED: worker '{a['solver']}' holds twin problem {other_pid} of {pid}.",
            )
        # Nested parallel-branch competition check across all ancestor prefixes
        for o_parent, o_branch in all_parent_branches(other_pid):
            if o_parent in my_branches and my_branches[o_parent] != o_branch:
                return ClaimResult(
                    False,
                    RC_PARALLEL_SIBLING,
                    f"PARALLEL_SIBLING_CLAIM: worker '{a['solver']}' already holds {other_pid} "
                    f"on parallel branch {o_branch} of {o_parent}. Collaborate on {o_branch} instead of competing!",
                )
    return None


def claim_problem(
    cfg: FleetConfig,
    worker: str,
    problem_id: str,
    *,
    allow_overlap: bool = False,
    allow_tier3: bool = False,
    allow_deep: bool = False,
    force_skip: bool = False,
    skip_remote_check: bool = False,
) -> ClaimResult:
    """Atomically acquire a workspace-wide claim lock with full pre- and post-lock safety guards."""
    cfg.paths.ensure_runtime_dirs()
    w = normalize_worker_id(worker, allow_empty=False)
    pid = clean_problem_id(problem_id)
    surface_unread_notices(cfg, w)

    # 1. Pause & external blocker flag checks
    p_reason = pause_reason(cfg)
    if p_reason:
        return ClaimResult(False, RC_PAUSED, f"PAUSED: {p_reason}. Do not claim new work while paused.")
    ext_blocker = read_external_blocker(cfg)
    if ext_blocker:
        return ClaimResult(
            False,
            RC_PAUSED,
            f"BLOCKED_EXTERNAL: {ext_blocker}. Do not claim new work while external blocker is active.",
        )

    prune_stale(cfg)
    twins = load_twins_map(cfg.paths.oma_root)
    skip_index = load_skip_index(cfg)

    # 2. Fleet skip list
    if not force_skip:
        skip_hit = find_fleet_skip(cfg, pid, skip_index=skip_index, twins_map=twins)
        if skip_hit:
            src_prob = clean_problem_id(str(skip_hit.get("problem", "")))
            via = f" (propagated from {src_prob})" if src_prob and src_prob != pid else ""
            return ClaimResult(
                False,
                RC_SKIP_LISTED,
                f"SKIP_LISTED: {pid}{via} was marked infeasible/skipped by {skip_hit.get('solver')}: {skip_hit.get('reason')} "
                "(pass --force-skip only with a concrete new approach).",
            )

    # 3. Depth spam & famous unsolved / unsupported non-math gates
    block_depth = int(cfg.data.get("discovery", {}).get("block_depth_gte", 4))
    depth = reduction_depth(pid)
    if depth >= block_depth and not allow_deep:
        return ClaimResult(
            False,
            RC_DEEP_SPAM_BLOCKED,
            f"DEEP_SPAM_BLOCK: {pid} has reduction depth={depth} (>= {block_depth}). "
            "Peeling easy leaves off deep chains earns 0 realized points unless the entire root closes "
            "(pass --allow-deep only when closing the remaining tree).",
        )

    low_pid = pid.lower()
    if not allow_tier3 and any(kw in low_pid for kw in FAMOUS_OPEN_KEYWORDS):
        return ClaimResult(
            False,
            RC_TIER3_BLOCKED,
            f"TIER3_BLOCK: {pid} matches famous unsolved conjecture list (pass --allow-tier3 to override).",
        )
    if not allow_tier3 and any(kw in low_pid for kw in NON_MATH_KEYWORDS):
        return ClaimResult(
            False,
            RC_TIER3_BLOCKED,
            f"TIER3_BLOCK: {pid} matches non-math filter list (pass --allow-tier3 to override).",
        )

    # 4. Pre-lock active-lock collision checks
    active = list_active_locks(cfg)
    conflict = _check_active_lock_conflicts(cfg, w, pid, active, allow_overlap=allow_overlap, twins_map=twins)
    if conflict is not None:
        return conflict

    # 5. Pre-lock sibling batch/handoff check
    sib_hit = find_sibling_batch_hit(cfg, pid, twins_map=twins)
    if sib_hit:
        return ClaimResult(False, RC_SIBLING_DUPLICATE, f"SIBLING_DUPLICATE: {pid} already in {sib_hit}.")

    # 6. Remote / local upstream check
    if not skip_remote_check:
        taken = check_remote_taken(cfg, pid)
        if taken:
            return ClaimResult(False, RC_ALREADY_TAKEN_REMOTE, f"ALREADY_TAKEN: {pid} — {taken}.")

    # 7. Atomic OS-level O_CREAT | O_EXCL lock acquisition with fsync
    lock_path = cfg.paths.claims_dir / f"{pid}.lock"
    payload = (
        json.dumps(
            {
                "problem": pid,
                "solver": w,
                "claimed_utc": utc_now_iso(),
                "pid": os.getpid(),
            },
            separators=(",", ":"),
        )
        + "\n"
    )

    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            os.write(fd, payload.encode("utf-8"))
            try:
                os.fsync(fd)
            except OSError:
                pass
        finally:
            os.close(fd)
    except FileExistsError:
        meta = read_lock_meta(lock_path) if lock_path.is_file() else {}
        owner = normalize_worker_id(str(meta.get("solver", ""))) if meta.get("solver") else ""
        if owner == w:
            os.utime(lock_path, None)
            log_event(cfg, w, "claim_renew", problem=pid)
            _warn_skipped_siblings(cfg, pid, skip_index=skip_index)
            return ClaimResult(True, RC_OK, f"RENEWED: {pid} (already held by worker '{w}')", lock_path)
        return ClaimResult(
            False,
            RC_ALREADY_CLAIMED,
            f"ALREADY_CLAIMED: {pid} is locked by worker '{owner or 'unknown'}'. Pick another target.",
        )

    # 8. Post-lock TOCTOU validation against concurrent active locks and sibling batches
    try:
        my_mtime_ns = lock_path.stat().st_mtime_ns
    except OSError:
        my_mtime_ns = None
    post_conflict = _check_active_lock_conflicts(
        cfg,
        w,
        pid,
        list_active_locks(cfg),
        allow_overlap=allow_overlap,
        twins_map=twins,
        self_mtime_ns=my_mtime_ns,
    )
    if post_conflict is not None:
        lock_path.unlink(missing_ok=True)
        return post_conflict

    sib_after = find_sibling_batch_hit(cfg, pid, twins_map=twins, active_only=True)
    if sib_after:
        lock_path.unlink(missing_ok=True)
        return ClaimResult(False, RC_SIBLING_DUPLICATE, f"SIBLING_DUPLICATE (TOCTOU guard): {pid} in {sib_after}.")

    log_event(cfg, w, "claim", problem=pid, depth=depth)
    _warn_skipped_siblings(cfg, pid, skip_index=skip_index)
    return ClaimResult(True, RC_OK, f"CLAIMED: {pid} by worker '{w}' (depth={depth})", lock_path)


def renew_problem(cfg: FleetConfig, worker: str, problem_id: str, *, force: bool = False) -> ClaimResult:
    w = normalize_worker_id(worker, allow_empty=False)
    pid = clean_problem_id(problem_id)
    surface_unread_notices(cfg, w)
    lock_path = cfg.paths.claims_dir / f"{pid}.lock"
    if not lock_path.is_file():
        return ClaimResult(False, 1, f"NOT_FOUND: no active lock for {pid}")
    meta = read_lock_meta(lock_path)
    owner = normalize_worker_id(str(meta.get("solver", ""))) if meta.get("solver") else ""
    if owner and owner != w and not force and w != "overseer":
        return ClaimResult(
            False,
            RC_ALREADY_CLAIMED,
            f"OWNERSHIP_ERROR: {pid} is owned by worker '{owner}', not '{w}' (pass --force to override).",
        )
    os.utime(lock_path, None)
    log_event(cfg, w, "claim_renew", problem=pid)
    return ClaimResult(True, RC_OK, f"RENEWED: {pid} by worker '{w}'", lock_path)


def heartbeat_worker_locks(cfg: FleetConfig, worker: str) -> int:
    """Refresh mtime on every active lock held by `worker` (preserving immutable claimed_utc for age_min)."""
    w = normalize_worker_id(worker, allow_empty=False)
    touched = 0
    for item in list_active_locks(cfg):
        if item["solver"] == w:
            try:
                os.utime(item["lock_path"], None)
                touched += 1
            except OSError:
                pass
    return touched


def release_problem(
    cfg: FleetConfig,
    worker: str,
    problem_id: str,
    reason: str = "",
    *,
    force: bool = False,
) -> ClaimResult:
    w = normalize_worker_id(worker, allow_empty=False)
    pid = clean_problem_id(problem_id)
    surface_unread_notices(cfg, w)
    lock_path = cfg.paths.claims_dir / f"{pid}.lock"

    # Verify lock ownership before unlinking another worker's active lock
    if lock_path.is_file():
        meta = read_lock_meta(lock_path)
        owner = normalize_worker_id(str(meta.get("solver", ""))) if meta.get("solver") else ""
        if owner and owner != w and not force and w != "overseer":
            return ClaimResult(
                False,
                RC_ALREADY_CLAIMED,
                f"OWNERSHIP_ERROR: refusing to release {pid} owned by worker '{owner}' (caller='{w}'; pass --force to override).",
            )

    # Persist skip reason BEFORE unlinking lock or running network lease release (crash-safe!)
    skip_added = False
    skip_transient_pat: str | None = None
    if reason:
        skip_transient_pat = match_transient_skip_reason(cfg, reason)
        skip_added = add_fleet_skip(cfg, pid, w, reason)

    removed = False
    if lock_path.is_file():
        lock_path.unlink(missing_ok=True)
        removed = True

    _release_worker_desk_lease(cfg, w, pid, reason=reason)
    log_event(cfg, w, "claim_release", problem=pid, reason=reason)
    msg = f"RELEASED: {pid} (worker '{w}')" if removed else f"RELEASED (no lock existed): {pid}"
    if reason:
        if skip_added:
            msg += f" [logged skip: {reason}]"
        elif skip_transient_pat is not None:
            msg += f" [transient reason not added to skip list: {reason}]"
    return ClaimResult(True, RC_OK, msg)


# ---------- Worker & pool quota cooldown helpers ----------


def _normalize_pool_name(pool: str) -> str:
    p = (pool or "").strip().lower()
    if not p or ".." in p or "/" in p or "\\" in p or not _VALID_POOL_NAME_RE.fullmatch(p):
        raise ValueError(f"Invalid pool name {pool!r}: must match ^[a-z0-9][a-z0-9_-]{{0,63}}$.")
    return p


def _read_cooldown_record(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    until_raw = obj.get("until_epoch")
    until_epoch: float | None = None
    if isinstance(until_raw, (int, float)) and not isinstance(until_raw, bool) and math.isfinite(float(until_raw)):
        until_epoch = float(until_raw)
    if until_epoch is None:
        until_epoch = _parse_iso_epoch(str(obj.get("until_utc", "")))
    if until_epoch is None or not math.isfinite(until_epoch):
        return None
    obj["until_epoch"] = until_epoch
    return obj


def set_worker_cooldown(
    cfg: FleetConfig,
    *,
    worker: str = "",
    pool: str = "",
    seconds: int = 3600,
    until_utc: str = "",
    reason: str = "quota",
    release_locks: bool = True,
) -> dict[str, Any]:
    """Write a neutral worker or pool quota cooldown record and optionally release active claim locks."""
    has_w = bool((worker or "").strip())
    has_p = bool((pool or "").strip())
    if has_w == has_p:
        raise ValueError("Specify exactly one of `worker` or `pool` for set_worker_cooldown.")

    w = normalize_worker_id(worker, allow_empty=False) if has_w else ""
    p = _normalize_pool_name(pool) if has_p else ""
    now = time.time()

    if (until_utc or "").strip():
        parsed = _parse_iso_epoch(until_utc)
        if parsed is None or not math.isfinite(parsed):
            raise ValueError(f"Invalid until_utc ISO-8601 timestamp: {until_utc!r}")
        until_epoch = round(parsed, 2)
    else:
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(float(seconds)):
            raise ValueError(f"Invalid cooldown seconds: {seconds!r}")
        until_epoch = round(now + float(seconds), 2)

    until_iso = datetime.fromtimestamp(until_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    set_iso = utc_now_iso()
    clean_reason = (reason or "quota").strip() or "quota"

    cfg.paths.cooldowns_dir.mkdir(parents=True, exist_ok=True)
    scope = "worker" if w else "pool"
    target = w or p
    cd_path = cfg.paths.cooldowns_dir / (f"worker_{w}.json" if w else f"pool_{p}.json")

    rec: dict[str, Any] = {
        "scope": scope,
        "target": target,
        "worker": w,
        "pool": p,
        "until_epoch": until_epoch,
        "until_utc": until_iso,
        "reason": clean_reason,
        "set_utc": set_iso,
    }
    atomic_write_text(cd_path, json.dumps(rec, indent=2, allow_nan=False) + "\n")

    affected_workers: list[str] = []
    if w:
        affected_workers = [w]
    else:
        for pool_cfg in cfg.pools:
            if str(pool_cfg.get("name", "")).strip().lower() == p:
                for wn in pool_cfg.get("worker_names", []):
                    affected_workers.append(normalize_worker_id(str(wn), allow_empty=False))
                break

    released_locks: list[str] = []
    if release_locks and affected_workers:
        affected_set = set(affected_workers)
        for item in list_active_locks(cfg):
            lock_solver = item.get("solver", "")
            if lock_solver not in affected_set:
                continue
            lock_pid = str(item.get("problem", ""))
            lock_path = item.get("lock_path")
            if isinstance(lock_path, Path):
                lock_path.unlink(missing_ok=True)
            try:
                _release_worker_desk_lease(cfg, lock_solver, lock_pid, reason="too_hard")
            except Exception:
                pass
            log_event(
                cfg,
                lock_solver,
                "claim_release",
                touch_hb=False,
                problem=lock_pid,
                reason=f"cooldown:{clean_reason}",
            )
            released_locks.append(lock_pid)

    owning_pool = p or (str((cfg.worker_pool(w) or {}).get("name", "")) if w else "")
    log_event(
        cfg,
        w or "fleet",
        "pool_cooldown",
        touch_hb=False,
        scope=scope,
        target=target,
        target_worker=w,
        pool=owning_pool,
        until_epoch=until_epoch,
        until_utc=until_iso,
        reason=clean_reason,
        released_locks=released_locks,
    )
    return {
        **rec,
        "affected_workers": affected_workers,
        "released_locks": released_locks,
        "path": str(cd_path),
    }


def clear_worker_cooldown(cfg: FleetConfig, *, worker: str = "", pool: str = "") -> int:
    """Unlink matching worker/pool cooldown record(s) and log `pool_cooldown_expired`."""
    cdir = cfg.paths.cooldowns_dir
    if not cdir.is_dir():
        return 0

    targets: list[tuple[Path, str, str, str]] = []  # (path, scope, target, log_worker)
    has_w = bool((worker or "").strip())
    has_p = bool((pool or "").strip())

    if has_w:
        w = normalize_worker_id(worker, allow_empty=False)
        targets.append((cdir / f"worker_{w}.json", "worker", w, w))
    if has_p:
        p = _normalize_pool_name(pool)
        targets.append((cdir / f"pool_{p}.json", "pool", p, "fleet"))
    if not has_w and not has_p:
        for fp in sorted(cdir.glob("worker_*.json")):
            raw_w = fp.stem[len("worker_") :]
            try:
                log_w = normalize_worker_id(raw_w, allow_empty=False)
            except ValueError:
                log_w = "fleet"
            targets.append((fp, "worker", raw_w, log_w))
        for fp in sorted(cdir.glob("pool_*.json")):
            p = fp.stem[len("pool_") :]
            targets.append((fp, "pool", p, "fleet"))

    cleared = 0
    for fp, scope, target, log_w in targets:
        if not fp.is_file():
            continue
        fp.unlink(missing_ok=True)
        cleared += 1
        log_event(
            cfg,
            log_w,
            "pool_cooldown_expired",
            touch_hb=False,
            scope=scope,
            target=target,
            cleared_manually=True,
        )
    return cleared


def get_active_cooldowns(cfg: FleetConfig, *, prune_expired: bool = False) -> dict[str, Any]:
    """Return active worker and pool cooldowns, sorted cooling worker IDs, and optional expired prune count."""
    workers: dict[str, dict[str, Any]] = {}
    pools: dict[str, dict[str, Any]] = {}
    cooling_set: set[str] = set()
    expired_cleared = 0

    cdir = cfg.paths.cooldowns_dir
    if not cdir.is_dir():
        return {
            "workers": workers,
            "pools": pools,
            "cooling_worker_ids": [],
            "expired_cleared": 0,
        }

    now = time.time()
    for fp in sorted(cdir.glob("*.json")):
        name = fp.stem
        if name.startswith("worker_"):
            scope = "worker"
            raw_target = name[len("worker_") :]
        elif name.startswith("pool_"):
            scope = "pool"
            raw_target = name[len("pool_") :]
        else:
            continue

        rec = _read_cooldown_record(fp)
        if rec is None:
            continue
        until_epoch = float(rec["until_epoch"])

        if until_epoch <= now:
            if prune_expired:
                fp.unlink(missing_ok=True)
                expired_cleared += 1
                target = str(rec.get("target") or raw_target)
                try:
                    log_w = normalize_worker_id(target, allow_empty=False) if scope == "worker" else "fleet"
                except ValueError:
                    log_w = "fleet"
                log_event(
                    cfg,
                    log_w,
                    "pool_cooldown_expired",
                    touch_hb=False,
                    scope=scope,
                    target=target,
                    reason=str(rec.get("reason", "")),
                )
            continue

        entry = dict(rec)
        entry["remaining_sec"] = round(max(0.0, until_epoch - now), 1)
        if scope == "worker":
            try:
                w_id = normalize_worker_id(str(rec.get("worker") or raw_target), allow_empty=False)
            except ValueError:
                continue
            workers[w_id] = entry
            cooling_set.add(w_id)
        else:
            p_name = str(rec.get("pool") or raw_target).strip().lower()
            pools[p_name] = entry
            for pool_cfg in cfg.pools:
                if str(pool_cfg.get("name", "")).strip().lower() == p_name:
                    for wn in pool_cfg.get("worker_names", []):
                        try:
                            cooling_set.add(normalize_worker_id(str(wn), allow_empty=False))
                        except ValueError:
                            continue
                    break

    return {
        "workers": workers,
        "pools": pools,
        "cooling_worker_ids": sorted(cooling_set),
        "expired_cleared": expired_cleared,
    }


def is_worker_cooling_down(cfg: FleetConfig, worker: str) -> dict[str, Any] | None:
    """Return active cooldown record for `worker` (direct worker cooldown or owning pool cooldown), else None."""
    if not (worker or "").strip():
        return None
    try:
        w = normalize_worker_id(worker, allow_empty=False)
    except ValueError:
        return None
    cdir = cfg.paths.cooldowns_dir
    if not cdir.is_dir():
        return None

    now = time.time()
    best: dict[str, Any] | None = None

    candidates: list[Path] = [cdir / f"worker_{w}.json"]
    pool_cfg = cfg.worker_pool(w)
    if pool_cfg:
        p_name = str(pool_cfg.get("name", "")).strip().lower()
        if p_name:
            candidates.append(cdir / f"pool_{p_name}.json")

    for fp in candidates:
        rec = _read_cooldown_record(fp)
        if rec is None:
            continue
        until_epoch = float(rec["until_epoch"])
        if until_epoch <= now:
            continue
        entry = dict(rec)
        entry["remaining_sec"] = round(max(0.0, until_epoch - now), 1)
        if best is None or float(entry["until_epoch"]) > float(best["until_epoch"]):
            best = entry
    return best
