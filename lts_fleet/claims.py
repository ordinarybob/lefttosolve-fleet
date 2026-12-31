"""Atomic cross-platform claim locks, unified lineage/twins/batch dedup, skip/raced registries, and live race checks."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import math
import os
import re
import secrets
import stat
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import (
    FleetConfig,
    acquire_reapable_lock,
    atomic_write_text,
    ensure_contained_path,
    file_lock,
    is_link_or_junction,
    is_non_claim_lock_name,
    is_valid_github_handle,
    normalize_worker_id,
    redact_text_secrets,
    reject_json_constant,
    release_reapable_lock,
    validate_problem_id,
)
from .resources import (
    hidden_subprocess_kwargs,
    host_boot_id,
    lock_owner_is_alive,
    process_start_id,
)
from .events import log_event, surface_unread_notices, utc_now_iso
from .http_util import (
    RAW_BASE,
    SITE_BASE,
    _read_api_backoff_until,
    check_reported_solved_elsewhere,
    download_file,
    fetch_problem_meta,
    probe_raw_file_exists,
    query_desk_taken,
    query_pending_earliest_status,
    release_desk_lease,
)
from .lean_syntax import mask_lean_string_literals, strip_lean_comments

# Subjective "famous open conjecture" blacklists are intentionally empty:
# problems are solved or unsolved, never excluded based on perceived difficulty/fame.
FAMOUS_OPEN_KEYWORDS: tuple[str, ...] = ()

# Subjective physics/CS/crypto exclusions are intentionally removed.
# `mo-104444` is kept ONLY as a known AI-provider `[cyber]` safety-filter crash trigger
# (its docstring references the "number field sieve"); override with `--allow-tier3`.
NON_MATH_KEYWORDS: tuple[str, ...] = (
    "mo-104444",
)

_TIER3_CONJECTURE_RE = re.compile(
    r"riemann[-_]?hypothesis|twin[-_]?prime|p[-_](?:vs|ne|eq)[-_](?:np|bpp|pspace)|"
    r"strong[-_]?bsd|rational[-_]?distance|yang[-_]?mills|navier[-_]?stokes|"
    r"np[-_](?:ne|eq)[-_]conp|complexitytheory\.p_|perfectnumbers|goormaghtigh|"
    r"chowla|firoozbakht|balancedprimes|hyperperfectnumber|hilbert10|hilbert5|"
    r"green14\.w_3_",
    re.I,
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
    r"\bsteps[\s_-]*paused\b",
    r"\bsteps?\s+are\s+paused\b",
    r"\bsolved[\s_-]*steps?\s+renewal\b",
    r"\bnot[\s_-]*handed[\s_-]*out\b",
)

_NON_MATH_OPEN_PHRASE_RE = re.compile(
    r"\b(?:(?:H\d+|leaf|leaves|step|steps|root|roots)\s+(?:is\s+|are\s+)?open|"
    r"open\s+(?:PR|PRs|leaf|leaves|step|steps)|"
    r"(?:roots?|targets?)\s+are\s+open)\b",
    re.I,
)

_ALWAYS_OBJECTIVE_DEFECT_RE = re.compile(
    r"\bsorryax\w*|"
    r"\b(?:mis-?stat\w*|unfaithful|wrong\s+def\w*|untypable|statement\s+bug)\b|"
    r"\bindependent\s+of\s+(?:the\s+axioms\s+of\s+)?zfc\b|"
    r"\bzfc[-\s]+independent\b|\bundecidable\b|\bunprovable\s+in\s+zfc\b|"
    r"\b(?:oom|out\s+of\s+memory|kernel\s+infeasible|exceeds\s+16\s*g)\b|"
    r"\balready\s+(?:merged|solved\s+(?:by|on|in|upstream)|proved\s+on\s+main|on\s+main|refuted)\b",
    re.I,
)
_VERDICT_FALSE_RE = re.compile(
    r"(?:^|[.;:!]\s*)(?:(?:statement|step|leaf|hypothesis|claim|target|side|lie\s+side)\s+(?:is\s+)?)?"
    r"(?:trivially\s+|provably\s+|proved\s+|shown\s+)?false\b|"
    r"\b(?:is|are|proved|shown|verified)\s+(?:trivially\s+)?false\b|"
    r"\bfalse\s+(?:at|for|by|on|when|witness|statement|counterexample|cex)\b|"
    r"(?<!not\s)(?<!never\s)(?<!un)\bdisproved\b",
    re.I,
)
_POS_CEX_RE = re.compile(
    r"(?:^|[.;:!]\s*)(?:concrete\s+|explicit\s+|valid\s+)?(?:counterexample|cex)\b|"
    r"\b(?:has|found|gives|yields|exhibits|disproved\s+by|explicit|concrete)\s+(?:a\s+)?(?:counterexample|cex)\b|"
    r"\b(?:counterexample|cex)\s*(?:at|for|:|=)",
    re.I,
)
_NEG_CEX_PREFIX_RE = re.compile(
    r"\b(?:no|without|any|needs?|must|would|if|searching|check(?:ed|ing)?|zero|for\s+a)\b",
    re.I,
)
_DEAD_TREE_WORD_RE = re.compile(r"\bdead\s+tree\b", re.I)
_OPEN_PR_RACED_RE = re.compile(
    r"\b(?:existing\s+open\b.*\bpr\b|confirmed\s+open\s+pr|open\s+(?:github\s+)?(?:pr|pull)\b)",
    re.I,
)
_DEAD_TREE_REASON_RE = re.compile(
    r"dead\s+tree[\s\S]{0,120}(?:\bsorryax\w*|\b(?:false|disprov\w*|counterexample|cex|mis-?stat\w*|unfaithful|undecidable|oom|out\s+of\s+memory|kernel\s+infeasible|zfc[-\s]+independent)\b)"
    r"|(?:\bsorryax\w*|\b(?:false|disprov\w*|counterexample|cex|mis-?stat\w*|unfaithful|undecidable|oom|out\s+of\s+memory|kernel\s+infeasible|zfc[-\s]+independent)\b)[\s\S]{0,80}dead\s+tree",
    re.I,
)
ATTEMPT_COOLDOWN_TIERS_SEC: tuple[float, ...] = (7200.0, 21600.0, 86400.0)
_SORRY_AX_REASON_RE = re.compile(
    r"(?:sorryAx_tainted|(?:carries|pulls|depends\s+on|contains)\s+sorryAx)",
    re.I,
)
_REDUCTION_ID_RE = re.compile(r"\.R\d+$")
_REDUCTION_DEPTH_RE = re.compile(r"\.R\d+")
_REDUCTION_PREFIX_RE = re.compile(r"^(.+\.R\d+)(?:\.H\d+)?$")
_LEAF_ID_RE = re.compile(r"^(.+\.R\d+)\.(H\d+)$")
_ANCESTOR_LEAF_RE = re.compile(r"^(.+)\.R\d+\.H\d+$")
_STRIP_REDUCTION_SUFFIX_RE = re.compile(r"\.R\d+.*$")
_PARENT_BRANCH_RE = re.compile(r"^(.+)\.(R\d+)(?:\.H\d+)?$")
_ALL_BRANCH_RED_RE = re.compile(r"^(.+)\.(R\d+)$")
_ALL_BRANCH_LEAF_RE = re.compile(r"^(.+)\.(R\d+)\.H\d+$")
_PERMANENT_RACED_REASON_RE = re.compile(
    r"already (?:solved|merged|refuted|settled|proved)|marked blocked|unregistered",
    re.I,
)
_SOLVED_RESCUE_REASON_RE = re.compile(r"already (?:solved|merged|proved)|on main", re.I)
_LEASE_FALSE_RE = re.compile(r"false|cex|counterexample|mis-?stated|sorryAx", re.I)
_LEASE_HARD_RE = re.compile(r"time|budget|timeout|oom|infeasible|too_hard|open", re.I)
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_VALID_POOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

_HANDOFF_NAME_RE = re.compile(r"^(?:.+?__)?\d+(?:_\d+_[0-9a-f]+)?_solver-[^_]+_(.+)\.json$")
_SKELETON_DRAFT_RE = re.compile(
    rb"import \S+\r?\nimport Mathlib\r?\n\r?\ntheorem OMA\.solution : type_of% @\S+ := by\r?\n  sorry\r?\n"
)
_SOLUTION_OR_DISPROOF_BYTES_RE = re.compile(rb"OMA\.(solution|disproof)\b")
_RACED_COMPACT_BYTES = 256 * 1024
_MAX_EXTERNAL_BLOCKER_BYTES = 512
_CLAIM_PRUNE_THROTTLE_SEC = 20.0
_HYGIENE_FRESH_SEC = 120.0
_UPSTREAM_REF_CACHE_TTL_SEC = 10.0
_UPSTREAM_REF_NON_HEAD_CANDIDATES: tuple[str, ...] = (
    "refs/oma/upstream/lefttosolve2/open-math-agents",
    "refs/remotes/upstream/main",
    "refs/oma/lint-main",
)
_UPSTREAM_REF_CANDIDATES: tuple[str, ...] = (*_UPSTREAM_REF_NON_HEAD_CANDIDATES, "HEAD")
_UPSTREAM_REF_CACHE_LOCK = threading.Lock()
_UPSTREAM_REF_CACHE: dict[tuple[str, str, Any], tuple[float, str, str]] = {}
_RACED_META_LOCK = threading.Lock()
_RACED_LAST_COMPACT_BYTES: dict[str, int] = {}
_CLAIM_PRUNE_LOCK = threading.Lock()
_LAST_CLAIM_PRUNE_MONO: dict[str, float] = {}


def _safe_finite_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool) or not isinstance(val, (int, float, str)):
        return None
    try:
        fv = float(val)
    except (OverflowError, ValueError, TypeError):
        return None
    return fv if math.isfinite(fv) else None


def _append_jsonl_unlocked(path: Path, records: list[dict[str, Any]]) -> None:
    """Append strict UTF-8 JSON lines while caller already holds the sidecar `.lock`."""
    if not records:
        return
    if is_link_or_junction(path):
        raise ValueError(f"Refusing to append to symlink/junction: {path}")
    payload = "".join(
        json.dumps(rec, separators=(",", ":"), allow_nan=False) + "\n"
        for rec in records
    ).encode("utf-8")
    with path.open("a+b") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        prefix = b""
        if size > 0:
            f.seek(size - 1, os.SEEK_SET)
            if f.read(1) != b"\n":
                prefix = b"\n"
            f.seek(0, os.SEEK_END)
        f.write(prefix + payload)
        f.flush()


def _try_resolve_rescue(
    cfg: FleetConfig,
    problem_id: str,
    *,
    status: str = "abandoned",
    worker: str = "",
) -> None:
    """Best-effort auto-resolution for a matching rescue bundle (swallows missing/unmatched bundles)."""
    try:
        clean = clean_problem_id(problem_id)
        if not clean:
            return
        from .rescue import resolve_rescue_bundle

        resolve_rescue_bundle(cfg, clean, status=status, worker=worker)
    except Exception:
        pass


@dataclass
class ClaimResult:
    ok: bool
    exit_code: int
    message: str
    lock_path: Path | None = None


def clean_problem_id(problem_id: str) -> str:
    return (problem_id or "").strip().removesuffix(".lean")


def _claim_lock_path(cfg: FleetConfig, problem_id: str) -> tuple[str, Path]:
    """Validate `problem_id` and return `(pid, contained_lock_path)` strictly inside `claims_dir`."""
    pid = validate_problem_id(problem_id)
    lock_path = ensure_contained_path(
        cfg.paths.claims_dir / f"{pid}.lock",
        cfg.paths.claims_dir,
        allow_missing=True,
    )
    return pid, lock_path


def reduction_depth(problem_id: str) -> int:
    return len(_REDUCTION_DEPTH_RE.findall(problem_id))


def is_reduction_id(pid: str) -> bool:
    """Return True if `pid` names a reduction file `P.Rm` (including nested reductions)."""
    return bool(_REDUCTION_ID_RE.search(clean_problem_id(pid)))


def reduction_prefix_of(pid: str) -> str | None:
    """Return reduction prefix `P.Rm` for `P.Rm` or `P.Rm.Hk` (including nested reductions), else None."""
    clean = clean_problem_id(pid)
    m = _REDUCTION_PREFIX_RE.match(clean)
    return m.group(1) if m else None


def _kw_matches(kw: str, low: str, compact: str) -> bool:
    if "-" in kw or "." in kw:
        return kw in low
    return kw in low or kw.replace("_", "") in compact


def is_filtered_target_name(pid: str) -> bool:
    low = (pid or "").lower()
    compact = low.replace("-", "").replace("_", "")
    return any(_kw_matches(kw, low, compact) for kw in NON_MATH_KEYWORDS)


def is_objective_permanent_skip_reason(reason: str) -> bool:
    """Return True only when `reason` reports an objective logical, soundness, or feasibility defect."""
    txt = (reason or "").strip()
    if not txt:
        return False
    if _ALWAYS_OBJECTIVE_DEFECT_RE.search(txt):
        return True
    if _VERDICT_FALSE_RE.search(txt):
        return True
    for m in _POS_CEX_RE.finditer(txt):
        prefix = txt[max(0, m.start() - 32) : m.start()]
        if not _NEG_CEX_PREFIX_RE.search(prefix):
            return True
    return False


def _is_dead_tree_reason(reason: str) -> bool:
    txt = reason or ""
    return bool(_DEAD_TREE_WORD_RE.search(txt) and is_objective_permanent_skip_reason(txt))


def lease_target_id(problem_id: str) -> str:
    """Return the upstream desk lease target ID (for reduction `P.R<n>`, upstream leases `P`)."""
    pid = validate_problem_id(problem_id)
    m = _ALL_BRANCH_RED_RE.match(pid)
    target = m.group(1) if m else pid
    return validate_problem_id(target)


def ancestor_ids(problem_id: str) -> list[str]:
    """Return `[problem_id, immediate_target/parent, ..., root]` matching upstream `tools/lint.py:lineage()`.

    Handles depth >= 2 reductions like `P.R1.H2.R1` -> `['P.R1.H2.R1', 'P.R1.H2', 'P']`.
    """
    pid = clean_problem_id(problem_id)
    if not pid:
        return []
    ids = [pid]
    cur = pid
    mr = _ALL_BRANCH_RED_RE.match(cur)
    if mr:
        cur = mr.group(1)
        if cur not in ids:
            ids.append(cur)
    while True:
        m = _ANCESTOR_LEAF_RE.match(cur)
        if not m:
            break
        cur = m.group(1)
        if cur not in ids:
            ids.append(cur)
    root = _STRIP_REDUCTION_SUFFIX_RE.sub("", pid)
    if root and root not in ids:
        ids.append(root)
    return ids


def parent_and_branch(problem_id: str) -> tuple[str, str] | None:
    """If problem_id is `P.Rm.Hj` (or `P.Rm`), return `(P, 'Rm')`; else None."""
    pid = clean_problem_id(problem_id)
    m = _PARENT_BRANCH_RE.match(pid)
    if m:
        return m.group(1), m.group(2)
    return None


def all_parent_branches(problem_id: str) -> list[tuple[str, str]]:
    """Return all `(ancestor, branch)` pairs along a target's reduction path (detects nested parallel branches)."""
    pid = clean_problem_id(problem_id)
    pairs: list[tuple[str, str]] = []
    cur = pid
    mr = _ALL_BRANCH_RED_RE.match(cur)
    if mr:
        pairs.append((mr.group(1), mr.group(2)))
        cur = mr.group(1)
    while True:
        m = _ALL_BRANCH_LEAF_RE.match(cur)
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
    """Atomically write a redacted, bounded 1-line external blocker flag and log `block_external`."""
    flag = cfg.paths.blocked_external_flag
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(flag):
        raise ValueError(f"Refusing symlink/junction for {flag}")
    raw_summary = " ".join((reason or "").splitlines()).strip() or "external_blocker"
    redacted = " ".join(redact_text_secrets(raw_summary).splitlines()).strip()
    enc = redacted.encode("utf-8", errors="replace")
    if len(enc) > _MAX_EXTERNAL_BLOCKER_BYTES:
        redacted = enc[:_MAX_EXTERNAL_BLOCKER_BYTES].decode("utf-8", errors="ignore").rstrip()
    summary = redacted or "external_blocker"
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(flag):
        raise ValueError(f"Refusing symlink/junction for {flag}")
    atomic_write_text(flag, f"{summary}\n")
    log_event(cfg, worker or "fleet", "block_external", touch_hb=False, flag=flag.name, reason=summary)
    return flag


def unblock_external(cfg: FleetConfig, *, worker: str = "fleet") -> bool:
    """Remove `claims/BLOCKED_EXTERNAL.flag` if present and log `unblock_external`."""
    flag = cfg.paths.blocked_external_flag
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(flag):
        raise ValueError(f"Refusing symlink/junction for {flag}")
    if not flag.is_file():
        return False
    flag.unlink(missing_ok=True)
    log_event(cfg, worker or "fleet", "unblock_external", touch_hb=False, flag=flag.name)
    return True


def pause_reason(cfg: FleetConfig) -> str | None:
    """Return active pause flag reason (`PROJECT_PAUSED.flag` or `PAUSED.flag`), or None."""
    for flag in (cfg.paths.project_paused_flag, cfg.paths.paused_flag):
        try:
            if not flag.is_file():
                continue
            reason = flag.read_text(encoding="utf-8", errors="replace").strip() or flag.name
        except FileNotFoundError:
            continue
        except OSError:
            reason = flag.name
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
        obj = json.loads(twins_path.read_text(encoding="utf-8"), parse_constant=reject_json_constant)
        if not isinstance(obj, dict):
            return out
        pairs = obj.get("pairs", [])
        if not isinstance(pairs, list):
            return out
        for pair in pairs:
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
    if not twins:
        return expanded
    seen = set(expanded)
    idx = 0
    while idx < len(expanded):
        pid = expanded[idx]
        idx += 1
        for t in sorted(twins.get(pid, ())):
            if t not in seen:
                seen.add(t)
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


def _stat_sig_or_none(path: Path) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
        return st.st_mtime_ns, st.st_size
    except OSError:
        return None


def _upstream_ref_stat_sig(oma_root: Path) -> tuple[str, tuple[Any, ...]] | None:
    git_entry = oma_root / ".git"
    if not git_entry.exists():
        return None
    if git_entry.is_file():
        return "", ("gitfile", _stat_sig_or_none(git_entry))
    head_path = git_entry / "HEAD"
    head_sym_ref = ""
    try:
        head_txt = head_path.read_text(encoding="utf-8", errors="replace").strip()
        if head_txt.startswith("ref:"):
            cand = head_txt[4:].strip()
            if cand.startswith("refs/") and ".." not in cand and not any(ch.isspace() for ch in cand):
                head_sym_ref = cand
    except OSError:
        head_sym_ref = ""
    stats: list[Any] = [
        _stat_sig_or_none(head_path),
        _stat_sig_or_none(git_entry / "packed-refs"),
        *(_stat_sig_or_none(git_entry / ref) for ref in _UPSTREAM_REF_NON_HEAD_CANDIDATES),
    ]
    if head_sym_ref:
        stats.append(_stat_sig_or_none(git_entry / head_sym_ref))
    return head_sym_ref, tuple(stats)


def resolve_upstream_ref_and_sha(oma_root: Path, git_bin: str = "git") -> tuple[str, str]:
    """Resolve `(ref, sha)` for the newest upstream commit with short-TTL stat-keyed caching."""
    sig_info = _upstream_ref_stat_sig(oma_root)
    if sig_info is None:
        return "", ""
    head_sym_ref, stat_sig = sig_info
    try:
        root_key = str(oma_root.resolve())
    except OSError:
        root_key = str(oma_root)
    git_key = Path(git_bin).stem.lower() if git_bin else "git"
    cache_key = (root_key, git_key, (head_sym_ref, stat_sig))
    now_mono = time.monotonic()
    with _UPSTREAM_REF_CACHE_LOCK:
        cached = _UPSTREAM_REF_CACHE.get(cache_key)
        if cached is not None and (now_mono - cached[0]) < _UPSTREAM_REF_CACHE_TTL_SEC:
            return cached[1], cached[2]

    refs_to_query: list[str] = list(_UPSTREAM_REF_NON_HEAD_CANDIDATES)
    if head_sym_ref and head_sym_ref not in refs_to_query:
        refs_to_query.append(head_sym_ref)

    found: dict[str, tuple[int, str]] = {}
    try:
        res = subprocess.run(
            [
                git_bin,
                "-C",
                str(oma_root),
                "for-each-ref",
                "--format=%(committerdate:unix) %(refname) %(objectname)",
                *refs_to_query,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                parts = line.strip().split()
                if len(parts) != 3 or not parts[0].isascii() or not parts[0].isdigit():
                    continue
                ts = int(parts[0])
                refname, sha = parts[1], parts[2]
                if _SHA40_RE.fullmatch(sha):
                    if refname in _UPSTREAM_REF_NON_HEAD_CANDIDATES:
                        found[refname] = (ts, sha)
                    if head_sym_ref and refname == head_sym_ref:
                        found["HEAD"] = (ts, sha)
    except Exception:
        pass

    if "HEAD" not in found:
        try:
            res_head = subprocess.run(
                [git_bin, "-C", str(oma_root), "log", "-1", "--format=%ct %H", "HEAD"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            if res_head.returncode == 0:
                parts = res_head.stdout.strip().split()
                if len(parts) == 2 and parts[0].isascii() and parts[0].isdigit() and _SHA40_RE.fullmatch(parts[1]):
                    found["HEAD"] = (int(parts[0]), parts[1])
        except Exception:
            pass

    best_ref = ""
    best_sha = ""
    best_ts = -1
    for ref in _UPSTREAM_REF_CANDIDATES:
        entry = found.get(ref)
        if entry is None:
            continue
        ts, sha = entry
        if ts > best_ts:
            best_ts = ts
            best_ref = ref
            best_sha = sha

    if best_ref:
        with _UPSTREAM_REF_CACHE_LOCK:
            if len(_UPSTREAM_REF_CACHE) >= 64:
                expired = [k for k, (cts, _, _) in _UPSTREAM_REF_CACHE.items() if (now_mono - cts) >= _UPSTREAM_REF_CACHE_TTL_SEC]
                for ek in expired:
                    _UPSTREAM_REF_CACHE.pop(ek, None)
                if len(_UPSTREAM_REF_CACHE) >= 64:
                    _UPSTREAM_REF_CACHE.clear()
            _UPSTREAM_REF_CACHE[cache_key] = (now_mono, best_ref, best_sha)
    return best_ref, best_sha


def resolve_newest_upstream_ref(oma_root: Path, git_bin: str = "git") -> str:
    """Resolve the newest upstream commit ref among oma.sh's refs/oma/*, upstream/main, and HEAD."""
    ref, _ = resolve_upstream_ref_and_sha(oma_root, git_bin=git_bin)
    return ref


def resolve_upstream_sha(oma_root: Path, git_bin: str = "git") -> str:
    _, sha = resolve_upstream_ref_and_sha(oma_root, git_bin=git_bin)
    return sha


# ---------- Bulk snapshot loaders (O(1) hot-path lookups for discover.py) ----------


class _SkipIndexTuple(tuple):
    """2-tuple `(exact, propagated)` carrying a pre-indexed `by_red_prefix` lookup map."""

    by_red_prefix: dict[str, dict[str, dict[str, Any]]]

    def __new__(
        cls,
        exact: dict[str, dict[str, Any]],
        propagated: dict[str, dict[str, Any]],
        by_red_prefix: dict[str, dict[str, dict[str, Any]]],
    ) -> _SkipIndexTuple:
        inst = super().__new__(cls, (exact, propagated))
        inst.by_red_prefix = by_red_prefix
        return inst


def load_skip_index(cfg: FleetConfig) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Return `(exact_skip_map, propagated_prefix_map)` in one single file read.

    Propagated prefixes include:
      - `sorryAx_tainted` roots/nodes (propagating to `.R<n>` descendants)
      - dead-tree / open-core skips on `P.Rm` or `P.Rm.Hk` (propagating to reduction prefix `P.Rm`
        so all sibling leaves `P.Rm.H*` and descendants `P.Rm.*` are skipped).
    """
    exact: dict[str, dict[str, Any]] = {}
    propagated: dict[str, dict[str, Any]] = {}
    by_red_prefix: dict[str, dict[str, dict[str, Any]]] = {}
    p = cfg.paths.skip_file
    if not p.is_file():
        return _SkipIndexTuple(exact, propagated, by_red_prefix)
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line, parse_constant=reject_json_constant)
            except (ValueError, TypeError):
                continue
            if not isinstance(obj, dict):
                continue
            raw_prob = obj.get("problem")
            if not isinstance(raw_prob, str):
                continue
            prob = clean_problem_id(raw_prob)
            if not prob:
                continue
            raw_reason = obj.get("reason")
            reason = raw_reason if isinstance(raw_reason, str) else ("" if raw_reason is None else str(raw_reason))
            exact[prob] = obj
            lm = _LEAF_ID_RE.match(prob)
            if lm:
                prefix_map = by_red_prefix.setdefault(lm.group(1), {})
                if _is_dead_tree_reason(reason):
                    prefix_map.pop(prob, None)
                else:
                    prefix_map[prob] = obj
            if _SORRY_AX_REASON_RE.search(reason):
                propagated[prob] = obj
            if _is_dead_tree_reason(reason):
                red_prefix = reduction_prefix_of(prob)
                if red_prefix:
                    propagated[red_prefix] = obj
    except OSError:
        pass
    return _SkipIndexTuple(exact, propagated, by_red_prefix)


def find_fleet_skip(
    cfg: FleetConfig,
    problem_id: str,
    *,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
    twins_map: dict[str, set[str]] | None = None,
) -> dict[str, Any] | None:
    pid = clean_problem_id(problem_id)
    if not pid:
        return None
    exact, propagated = skip_index if skip_index is not None else load_skip_index(cfg)
    if not exact and not propagated:
        return None
    lin = lineage_ids(cfg, pid, twins_map=twins_map)
    for cid in lin:
        if cid in exact and (cid == pid or not is_reduction_id(cid)):
            return exact[cid]
    if propagated:
        for cid in lin:
            if cid in propagated:
                return propagated[cid]
        for anc, br in all_parent_branches(pid):
            red_key = f"{anc}.{br}"
            if red_key in propagated:
                return propagated[red_key]
    return None


def is_problem_skipped(
    cfg: FleetConfig,
    problem_id: str,
    *,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
    twins_map: dict[str, set[str]] | None = None,
) -> dict[str, Any] | None:
    """Return matching fleet skip entry (exact, twin, ancestor, sorryAx-propagated, or dead-tree-propagated), else None."""
    return find_fleet_skip(cfg, problem_id, skip_index=skip_index, twins_map=twins_map)


def find_skipped_siblings(
    cfg: FleetConfig,
    problem_id: str,
    *,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
) -> list[dict[str, Any]]:
    """Return non-dead-tree skipped sibling leaves `P.Rm.Hk` (k != j) for leaf `P.Rm.Hj`."""
    pid = clean_problem_id(problem_id)
    m = _LEAF_ID_RE.match(pid)
    if not m:
        return []
    prefix = m.group(1)
    idx = skip_index if skip_index is not None else load_skip_index(cfg)
    by_red = getattr(idx, "by_red_prefix", None)
    if isinstance(by_red, dict):
        bucket = by_red.get(prefix)
        if not bucket:
            return []
        return [bucket[s_pid] for s_pid in sorted(bucket) if s_pid != pid]

    exact, _ = idx
    hits: list[dict[str, Any]] = []
    for s_pid in sorted(exact):
        if s_pid == pid:
            continue
        sm = _LEAF_ID_RE.match(s_pid)
        if not sm or sm.group(1) != prefix:
            continue
        s_obj = exact[s_pid]
        if _is_dead_tree_reason(str(s_obj.get("reason", ""))):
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
    math_check_text = _NON_MATH_OPEN_PHRASE_RE.sub(" ", text)
    if is_objective_permanent_skip_reason(math_check_text):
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
    """Append problem_id to claims/skip_targets.jsonl under lock, supporting dead-tree and sorryAx_tainted upgrades."""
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

    skip_path = cfg.paths.skip_file
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(skip_path):
        return False
    lock_path = skip_path.with_name(skip_path.name + ".lock")
    if is_link_or_junction(lock_path):
        return False

    norm_worker = normalize_worker_id(worker) or "unknown"
    is_dead_tree = _is_dead_tree_reason(reason)
    is_sorry_ax = bool(_SORRY_AX_REASON_RE.search(reason))
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    wrote = False
    try:
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock or is_link_or_junction(skip_path):
                return False
            existing = find_fleet_skip(cfg, pid)
            if existing:
                existing_reason = str(existing.get("reason", ""))
                upgrade_to_dead_tree = bool(is_dead_tree and not _is_dead_tree_reason(existing_reason))
                upgrade_to_sorry_ax = bool(is_sorry_ax and not _SORRY_AX_REASON_RE.search(existing_reason))
                if not (upgrade_to_dead_tree or upgrade_to_sorry_ax):
                    return False
            rec = {
                "problem": pid,
                "solver": norm_worker,
                "reason": reason or "marked skip",
                "ts": utc_now_iso(),
            }
            _append_jsonl_unlocked(skip_path, [rec])
            wrote = True
    except (OSError, ValueError):
        return False

    if wrote and (is_dead_tree or is_sorry_ax):
        _try_resolve_rescue(cfg, pid, status="abandoned", worker=norm_worker)
    return wrote


def _has_open_helper_rescue(cfg: FleetConfig, problem_id: str) -> bool:
    """Return True if `problem_id` has an open rescue bundle with >= 1 verified helper lemma."""
    pid = clean_problem_id(problem_id)
    if not pid:
        return False
    rdir = cfg.paths.rescue_dir
    if is_link_or_junction(rdir) or not rdir.is_dir():
        return False
    try:
        meta_p = ensure_contained_path(rdir / f"{pid}.json", rdir, allow_missing=True)
    except ValueError:
        return False
    if is_link_or_junction(meta_p) or not meta_p.is_file():
        return False
    try:
        obj = json.loads(meta_p.read_text(encoding="utf-8", errors="replace"), parse_constant=reject_json_constant)
    except (OSError, ValueError, TypeError):
        return False
    if not isinstance(obj, dict) or obj.get("status") != "open":
        return False
    analysis = obj.get("analysis") if isinstance(obj.get("analysis"), dict) else {}
    helpers = analysis.get("proven_helper_count")
    return isinstance(helpers, int) and not isinstance(helpers, bool) and helpers >= 1


def _append_attempt_notes_locked(
    cfg: FleetConfig,
    records: list[dict[str, Any]],
    *,
    dedup_by_pid_note: bool = False,
) -> int:
    if not records:
        return 0
    notes_path = cfg.paths.attempt_notes_file
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(notes_path):
        return 0
    lock_path = notes_path.with_name(notes_path.name + ".lock")
    if is_link_or_junction(lock_path):
        return 0
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    try:
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock or is_link_or_junction(notes_path):
                return 0
            to_write = records
            if dedup_by_pid_note and notes_path.is_file():
                seen: set[tuple[str, str]] = set()
                for ln in notes_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not ln.strip():
                        continue
                    try:
                        obj = json.loads(ln, parse_constant=reject_json_constant)
                    except (ValueError, TypeError):
                        continue
                    if isinstance(obj, dict):
                        seen.add((clean_problem_id(str(obj.get("problem") or "")), str(obj.get("note") or "").strip()))
                filtered: list[dict[str, Any]] = []
                for rec in records:
                    key = (clean_problem_id(str(rec.get("problem") or "")), str(rec.get("note") or "").strip())
                    if key in seen:
                        continue
                    seen.add(key)
                    filtered.append(rec)
                to_write = filtered
            if not to_write:
                return 0
            _append_jsonl_unlocked(notes_path, to_write)
            return len(to_write)
    except (OSError, ValueError):
        return 0


def add_attempt_note(
    cfg: FleetConfig,
    problem_id: str,
    worker: str,
    note: str,
    *,
    cooldown_sec: float | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Record a non-defect attempt/barrier note with a progressive cooldown (never a permanent ban)."""
    pid = clean_problem_id(problem_id)
    cleaned_note = (note or "").strip()
    if not pid or not cleaned_note:
        return {"ok": False, "attempt": 0, "cooldown_sec": 0.0, "cooldown_until_epoch": 0.0}
    notes_path = cfg.paths.attempt_notes_file
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(notes_path):
        return {"ok": False, "attempt": 0, "cooldown_sec": 0.0, "cooldown_until_epoch": 0.0}
    lock_path = notes_path.with_name(notes_path.name + ".lock")
    if is_link_or_junction(lock_path):
        return {"ok": False, "attempt": 0, "cooldown_sec": 0.0, "cooldown_until_epoch": 0.0}
    cur_now = time.time() if now is None else float(now)
    norm_worker = normalize_worker_id(worker) or "unknown"
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    try:
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock or is_link_or_junction(notes_path):
                return {"ok": False, "attempt": 0, "cooldown_sec": 0.0, "cooldown_until_epoch": 0.0}
            prior = 0
            if notes_path.is_file():
                for ln in notes_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not ln.strip():
                        continue
                    try:
                        obj = json.loads(ln, parse_constant=reject_json_constant)
                    except (ValueError, TypeError):
                        continue
                    if isinstance(obj, dict) and clean_problem_id(str(obj.get("problem") or "")) == pid:
                        prior += 1
            attempt = prior + 1
            if cooldown_sec is None:
                tier_idx = min(len(ATTEMPT_COOLDOWN_TIERS_SEC) - 1, max(0, attempt - 1))
                eff_cd = float(ATTEMPT_COOLDOWN_TIERS_SEC[tier_idx])
            else:
                eff_cd = max(0.0, float(cooldown_sec))
            cd_until = round(cur_now + eff_cd, 2) if eff_cd > 0.0 else 0.0
            rec = {
                "problem": pid,
                "solver": norm_worker,
                "note": cleaned_note,
                "ts": utc_now_iso(),
                "ts_epoch": round(cur_now, 2),
                "attempt": attempt,
                "cooldown_until_epoch": cd_until,
            }
            _append_jsonl_unlocked(notes_path, [rec])
            return {
                "ok": True,
                "attempt": attempt,
                "cooldown_sec": eff_cd,
                "cooldown_until_epoch": cd_until,
                "record": rec,
            }
    except (OSError, ValueError):
        return {"ok": False, "attempt": 0, "cooldown_sec": 0.0, "cooldown_until_epoch": 0.0}


def load_attempt_notes_index(
    cfg: FleetConfig,
    *,
    now: float | None = None,
) -> dict[str, dict[str, Any]]:
    """Load `{problem_id: {attempts, cooldown_until_epoch, active_cooldown, notes}}` in one file read."""
    out: dict[str, dict[str, Any]] = {}
    p = cfg.paths.attempt_notes_file
    if is_link_or_junction(p) or not p.is_file():
        return out
    cur_now = time.time() if now is None else float(now)
    try:
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                obj = json.loads(ln, parse_constant=reject_json_constant)
            except (ValueError, TypeError):
                continue
            if not isinstance(obj, dict):
                continue
            pid = clean_problem_id(str(obj.get("problem") or ""))
            if not pid:
                continue
            ent = out.get(pid)
            if ent is None:
                ent = {"attempts": 0, "cooldown_until_epoch": 0.0, "active_cooldown": False, "notes": []}
                out[pid] = ent
            ent["attempts"] += 1
            cd_val = _safe_finite_float(obj.get("cooldown_until_epoch")) or 0.0
            if cd_val > ent["cooldown_until_epoch"]:
                ent["cooldown_until_epoch"] = cd_val
            ent["notes"].append(obj)
            if len(ent["notes"]) > 5:
                ent["notes"] = ent["notes"][-5:]
    except OSError:
        return out
    for ent in out.values():
        ent["active_cooldown"] = bool(ent["cooldown_until_epoch"] > cur_now)
    return out


def get_problem_attempt_notes(
    cfg: FleetConfig,
    problem_id: str,
    *,
    attempt_index: dict[str, dict[str, Any]] | None = None,
    max_notes: int = 5,
) -> list[dict[str, Any]]:
    """Collect recent attempt notes for `problem_id` and its ancestors, newest first."""
    pid = clean_problem_id(problem_id)
    if not pid or max_notes <= 0:
        return []
    idx = attempt_index if attempt_index is not None else load_attempt_notes_index(cfg)
    if not idx:
        return []
    collected: list[dict[str, Any]] = []
    for aid in ancestor_ids(pid):
        ent = idx.get(aid)
        if not ent:
            continue
        for rec in ent.get("notes") or ():
            if isinstance(rec, dict):
                collected.append(rec)
    collected.sort(
        key=lambda r: (
            _safe_finite_float(r.get("ts_epoch")) or 0.0,
            str(r.get("ts") or ""),
        ),
        reverse=True,
    )
    return collected[:max_notes]


def compact_attempt_notes(
    cfg: FleetConfig,
    *,
    max_per_problem: int = 5,
    max_total_lines: int = 10000,
) -> dict[str, int]:
    """Keep the newest `max_per_problem` notes per problem and cap total lines atomically."""
    p = cfg.paths.attempt_notes_file
    empty = {"before": 0, "after": 0, "dropped": 0}
    if is_link_or_junction(p) or not p.is_file():
        return empty
    lock_path = p.with_name(p.name + ".lock")
    if is_link_or_junction(lock_path):
        return empty
    eff_per = max(1, int(max_per_problem))
    eff_total = max(1, int(max_total_lines))
    try:
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock or is_link_or_junction(p) or not p.is_file():
                return empty
            non_empty = [ln for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
            n_before = len(non_empty)
            per_pid: dict[str, list[tuple[int, str]]] = {}
            passthrough: list[tuple[int, str]] = []
            for idx_i, ln in enumerate(non_empty):
                try:
                    obj = json.loads(ln, parse_constant=reject_json_constant)
                except (ValueError, TypeError):
                    passthrough.append((idx_i, ln))
                    continue
                if not isinstance(obj, dict):
                    passthrough.append((idx_i, ln))
                    continue
                pid = clean_problem_id(str(obj.get("problem") or ""))
                if not pid:
                    passthrough.append((idx_i, ln))
                    continue
                bucket = per_pid.setdefault(pid, [])
                bucket.append((idx_i, ln))
                if len(bucket) > eff_per:
                    del bucket[:-eff_per]
            combined = list(passthrough)
            for bucket in per_pid.values():
                combined.extend(bucket)
            combined.sort(key=lambda pair: pair[0])
            if len(combined) > eff_total:
                combined = combined[-eff_total:]
            kept = [ln for _, ln in combined]
            n_after = len(kept)
            if n_after < n_before:
                atomic_write_text(p, ("\n".join(kept) + "\n") if kept else "")
            return {"before": n_before, "after": n_after, "dropped": n_before - n_after}
    except (OSError, ValueError):
        return empty


def migrate_subjective_skips_to_attempt_notes(cfg: FleetConfig) -> dict[str, int]:
    """Split `skip_targets.jsonl` into objective skips, TTL open-PR raced cache entries, and attempt notes."""
    skip_path = cfg.paths.skip_file
    empty = {
        "before": 0,
        "kept_objective": 0,
        "migrated_open_pr": 0,
        "migrated_attempt_notes": 0,
        "passthrough": 0,
    }
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(skip_path) or not skip_path.is_file():
        return empty
    lock_path = skip_path.with_name(skip_path.name + ".lock")
    if is_link_or_junction(lock_path):
        return empty
    try:
        with file_lock(lock_path, timeout_sec=15.0) as have_lock:
            if not have_lock or is_link_or_junction(skip_path) or not skip_path.is_file():
                return empty
            non_empty = [ln for ln in skip_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
            n_before = len(non_empty)
            kept_lines: list[str] = []
            open_pr_entries: list[tuple[str, str, bool | None]] = []
            note_records: list[dict[str, Any]] = []
            passthrough = 0
            kept_obj = 0
            now_ep = time.time()
            for ln in non_empty:
                try:
                    obj = json.loads(ln, parse_constant=reject_json_constant)
                except (ValueError, TypeError):
                    kept_lines.append(ln)
                    passthrough += 1
                    continue
                if not isinstance(obj, dict):
                    kept_lines.append(ln)
                    passthrough += 1
                    continue
                pid = clean_problem_id(str(obj.get("problem") or ""))
                reason = str(obj.get("reason") or "").strip()
                solver = str(obj.get("solver") or "fleet").strip() or "fleet"
                ts_str = str(obj.get("ts") or "") or utc_now_iso()
                ts_ep = _parse_iso_epoch(ts_str) or now_ep
                if not pid:
                    kept_lines.append(ln)
                    passthrough += 1
                    continue
                if is_objective_permanent_skip_reason(reason) or obj.get("permanent") is True:
                    kept_lines.append(ln)
                    kept_obj += 1
                elif _OPEN_PR_RACED_RE.search(reason):
                    open_pr_entries.append((pid, reason, False))
                else:
                    note_records.append(
                        {
                            "problem": pid,
                            "solver": solver,
                            "note": reason or "migrated prior attempt note",
                            "ts": ts_str,
                            "ts_epoch": round(ts_ep, 2),
                            "attempt": 1,
                            "cooldown_until_epoch": 0.0,
                        }
                    )
            if open_pr_entries:
                add_raced_cache_batch(cfg, open_pr_entries)
            if note_records:
                _append_attempt_notes_locked(cfg, note_records, dedup_by_pid_note=True)
            if len(kept_lines) < n_before:
                atomic_write_text(skip_path, ("\n".join(kept_lines) + "\n") if kept_lines else "")
            return {
                "before": n_before,
                "kept_objective": kept_obj,
                "migrated_open_pr": len(open_pr_entries),
                "migrated_attempt_notes": len(note_records),
                "passthrough": passthrough,
            }
    except (OSError, ValueError):
        return empty


def _load_raced_entries(cfg: FleetConfig, ttl_sec: int = 5400) -> dict[str, tuple[str, bool]]:
    """Return active `{problem_id: (reason, is_permanent)}` map in one single file read."""
    out: dict[str, tuple[str, bool]] = {}
    p = cfg.paths.raced_cache_file
    if not p.is_file():
        return out
    now = time.time()
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line, parse_constant=reject_json_constant)
            except (ValueError, TypeError):
                continue
            if not isinstance(obj, dict):
                continue
            raw_prob = obj.get("problem")
            if not isinstance(raw_prob, str):
                continue
            prob = clean_problem_id(raw_prob)
            if not prob:
                continue
            is_perm = obj.get("permanent") is True
            ts_val = _safe_finite_float(obj.get("ts_epoch"))
            if is_perm or (ts_val is not None and (now - ts_val) <= ttl_sec):
                raw_reason = obj.get("reason")
                reason = (
                    raw_reason
                    if isinstance(raw_reason, str) and raw_reason
                    else (str(raw_reason) if raw_reason not in (None, "") else "raced")
                )
                prev = out.get(prob)
                if prev is None or is_perm or not prev[1]:
                    out[prob] = (reason, is_perm or (prev[1] if prev is not None else False))
    except OSError:
        pass
    return out


def load_raced_index(cfg: FleetConfig, ttl_sec: int = 5400) -> dict[str, str]:
    """Return active `{problem_id: reason}` map in one single file read."""
    return {prob: reason for prob, (reason, _) in _load_raced_entries(cfg, ttl_sec=ttl_sec).items()}


def append_done_index_ids(
    cfg: FleetConfig,
    problem_ids: list[str],
    *,
    timeout_sec: float = 10.0,
) -> tuple[bool, int]:
    """Atomically append deduplicated problem IDs to `handoff/done_index.txt` under one canonical lock."""
    unique_new: list[str] = []
    seen_in: set[str] = set()
    for raw in problem_ids:
        s = str(raw or "").strip()
        if not s or "\n" in s or "\r" in s:
            continue
        cid = clean_problem_id(s)
        if cid and cid not in seen_in:
            seen_in.add(cid)
            unique_new.append(cid)
    if not unique_new:
        return True, 0
    idx_path = cfg.paths.handoff_done_index
    if (
        (cfg.paths.handoff_dir.exists() and is_link_or_junction(cfg.paths.handoff_dir))
        or is_link_or_junction(idx_path)
    ):
        return False, 0
    lock_path = idx_path.with_name(idx_path.name + ".lock")
    if is_link_or_junction(lock_path):
        return False, 0
    try:
        idx_path.parent.mkdir(parents=True, exist_ok=True)
        if is_link_or_junction(idx_path.parent) or is_link_or_junction(lock_path):
            return False, 0
        with file_lock(lock_path, timeout_sec=timeout_sec) as have_lock:
            if not have_lock or is_link_or_junction(idx_path):
                return False, 0
            existing: set[str] = set()
            lines: list[str] = []
            if idx_path.is_file():
                for ln in idx_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    cid = clean_problem_id(ln)
                    if cid and cid not in existing:
                        existing.add(cid)
                        lines.append(cid)
            added = 0
            for cid in unique_new:
                if cid not in existing:
                    existing.add(cid)
                    lines.append(cid)
                    added += 1
            if added or not idx_path.is_file():
                atomic_write_text(idx_path, ("\n".join(lines) + "\n") if lines else "")
            return True, added
    except OSError:
        return False, 0


def _raced_meta_path(raced_path: Path) -> Path:
    return raced_path.parent / ".raced_cache_meta.json"


def _load_raced_last_compact_bytes(raced_path: Path) -> int:
    key = str(raced_path)
    with _RACED_META_LOCK:
        mem = _RACED_LAST_COMPACT_BYTES.get(key)
    if mem is not None and mem > 0:
        return mem
    meta_path = _raced_meta_path(raced_path)
    if is_link_or_junction(meta_path) or not meta_path.is_file():
        return 0
    try:
        obj = json.loads(meta_path.read_text(encoding="utf-8"), parse_constant=reject_json_constant)
        if isinstance(obj, dict):
            raw = obj.get("last_compacted_bytes")
            if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
                with _RACED_META_LOCK:
                    _RACED_LAST_COMPACT_BYTES[key] = raw
                return raw
    except (OSError, ValueError, TypeError):
        pass
    return 0


def _save_raced_last_compact_bytes(raced_path: Path, nbytes: int) -> None:
    if nbytes <= 0:
        return
    key = str(raced_path)
    with _RACED_META_LOCK:
        _RACED_LAST_COMPACT_BYTES[key] = nbytes
    meta_path = _raced_meta_path(raced_path)
    if is_link_or_junction(meta_path):
        return
    try:
        atomic_write_text(
            meta_path,
            json.dumps({"last_compacted_bytes": int(nbytes)}, separators=(",", ":"), allow_nan=False) + "\n",
        )
    except OSError:
        pass


def _compact_raced_cache_locked(cfg: FleetConfig, ttl_sec: int = 5400) -> int:
    """Compact raced_cache.jsonl while caller already holds `raced_cache.jsonl.lock`."""
    p = cfg.paths.raced_cache_file
    if is_link_or_junction(p) or not p.is_file():
        return 0
    now = time.time()
    latest: dict[str, dict[str, Any]] = {}
    total_lines = 0
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        total_lines += 1
        try:
            obj = json.loads(line, parse_constant=reject_json_constant)
        except (ValueError, TypeError):
            continue
        if not isinstance(obj, dict):
            continue
        raw_prob = obj.get("problem")
        if not isinstance(raw_prob, str):
            continue
        prob = clean_problem_id(raw_prob)
        if not prob:
            continue
        is_perm = obj.get("permanent") is True
        ts_val = _safe_finite_float(obj.get("ts_epoch"))
        if is_perm or (ts_val is not None and (now - ts_val) <= ttl_sec):
            prev = latest.get(prob)
            if prev is None or is_perm or not prev.get("permanent"):
                clean_obj = dict(obj)
                clean_obj["problem"] = prob
                clean_obj["permanent"] = is_perm
                if ts_val is not None:
                    clean_obj["ts_epoch"] = ts_val
                else:
                    clean_obj["ts_epoch"] = round(now, 3)
                latest[prob] = clean_obj
    dropped = max(0, total_lines - len(latest))
    if dropped > 0:
        text = "".join(json.dumps(v, separators=(",", ":"), allow_nan=False) + "\n" for v in latest.values())
        atomic_write_text(p, text)
        new_size = len(text.encode("utf-8"))
        _save_raced_last_compact_bytes(p, new_size)
    else:
        try:
            cur_size = p.stat().st_size
            if cur_size > _RACED_COMPACT_BYTES:
                _save_raced_last_compact_bytes(p, cur_size)
        except OSError:
            pass
    return dropped


def compact_raced_cache(cfg: FleetConfig, ttl_sec: int = 5400) -> int:
    """Atomically compact raced_cache.jsonl, retaining only latest live/permanent entry per problem."""
    p = cfg.paths.raced_cache_file
    if is_link_or_junction(p) or not p.is_file():
        return 0
    lock_path = p.with_name(p.name + ".lock")
    if is_link_or_junction(lock_path):
        return 0
    try:
        with file_lock(lock_path, timeout_sec=5.0) as have_lock:
            if not have_lock or is_link_or_junction(p) or not p.is_file():
                return 0
            return _compact_raced_cache_locked(cfg, ttl_sec=ttl_sec)
    except (OSError, ValueError):
        return 0


def compact_skip_targets(cfg: FleetConfig) -> dict[str, int]:
    """Deduplicate skip_targets.jsonl and drop non-permanent transient rows atomically."""
    p = cfg.paths.skip_file
    empty = {"before": 0, "after": 0, "dropped_transient": 0, "dropped_dups": 0}
    if is_link_or_junction(p) or not p.is_file():
        return empty
    lock_path = p.with_name(p.name + ".lock")
    if is_link_or_junction(lock_path):
        return empty
    try:
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock or is_link_or_junction(p) or not p.is_file():
                return empty
            raw_lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            non_empty = [ln for ln in raw_lines if ln.strip()]
            n_before = len(non_empty)
            dropped_transient = 0
            dropped_dups = 0
            best_by_pid: dict[str, tuple[int, str, str]] = {}
            passthrough: list[str] = []

            def _strength(reason: str) -> int:
                if _SORRY_AX_REASON_RE.search(reason):
                    return 3
                if _is_dead_tree_reason(reason):
                    return 2
                return 1

            for ln in non_empty:
                try:
                    obj = json.loads(ln)
                except ValueError:
                    passthrough.append(ln)
                    continue
                if not isinstance(obj, dict):
                    passthrough.append(ln)
                    continue
                pid = clean_problem_id(str(obj.get("problem") or ""))
                reason = str(obj.get("reason") or "")
                if not pid:
                    passthrough.append(ln)
                    continue
                is_perm = bool(obj.get("allow_transient") or obj.get("permanent"))
                if not is_perm and match_transient_skip_reason(cfg, reason) is not None:
                    dropped_transient += 1
                    continue
                rank = _strength(reason)
                ts_str = str(obj.get("ts") or "")
                prev = best_by_pid.get(pid)
                if prev is None:
                    best_by_pid[pid] = (rank, ts_str, ln)
                else:
                    dropped_dups += 1
                    if rank > prev[0] or (rank == prev[0] and ts_str >= prev[1]):
                        best_by_pid[pid] = (rank, ts_str, ln)

            kept = passthrough + [entry[2] for entry in best_by_pid.values()]
            n_after = len(kept)
            if n_after < n_before:
                atomic_write_text(p, ("\n".join(kept) + "\n") if kept else "")
            return {
                "before": n_before,
                "after": n_after,
                "dropped_transient": dropped_transient,
                "dropped_dups": dropped_dups,
            }
    except (OSError, ValueError):
        return empty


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


def add_raced_cache_batch(
    cfg: FleetConfig,
    entries: list[tuple[str, str, bool | None]],
    *,
    ttl_sec: int = 5400,
) -> int:
    """Atomically deduplicate and append raced_cache.jsonl entries under one lock acquisition."""
    if not entries:
        return 0
    p = cfg.paths.raced_cache_file
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(p):
        return 0
    lock_path = p.with_name(p.name + ".lock")
    if is_link_or_junction(lock_path):
        return 0

    dedup: dict[str, tuple[str, bool]] = {}
    for raw_pid, raw_reason, perm_opt in entries:
        pid = clean_problem_id(raw_pid)
        if not pid:
            continue
        reason = str(raw_reason or "raced")
        is_perm = perm_opt if perm_opt is not None else bool(_PERMANENT_RACED_REASON_RE.search(reason))
        prev = dedup.get(pid)
        if prev is None or (is_perm and not prev[1]):
            dedup[pid] = (reason, bool(is_perm))
    if not dedup:
        return 0

    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    to_append: list[dict[str, Any]] = []
    perm_added: list[tuple[str, str]] = []
    try:
        with file_lock(lock_path, timeout_sec=5.0) as have_lock:
            if not have_lock or is_link_or_junction(p):
                return 0
            existing = _load_raced_entries(cfg, ttl_sec=ttl_sec)
            ts_now = round(time.time(), 3)
            for pid, (reason, is_perm) in dedup.items():
                prev_ent = existing.get(pid)
                if prev_ent is not None:
                    _, prev_perm = prev_ent
                    if prev_perm or not is_perm:
                        continue
                to_append.append(
                    {
                        "problem": pid,
                        "reason": reason,
                        "ts_epoch": ts_now,
                        "permanent": is_perm,
                    }
                )
                existing[pid] = (reason, is_perm)
                if is_perm:
                    perm_added.append((pid, reason))
            if to_append:
                _append_jsonl_unlocked(p, to_append)
                try:
                    cur_size = p.stat().st_size
                    last_bytes = _load_raced_last_compact_bytes(p)
                    if cur_size > max(_RACED_COMPACT_BYTES, 2 * last_bytes):
                        _compact_raced_cache_locked(cfg, ttl_sec=ttl_sec)
                except OSError:
                    pass
    except (OSError, ValueError):
        return 0

    for pid, reason in perm_added:
        r_status = "solved" if _SOLVED_RESCUE_REASON_RE.search(reason) else "abandoned"
        _try_resolve_rescue(cfg, pid, status=r_status)
    return len(to_append)


def add_raced_cache(cfg: FleetConfig, problem_id: str, reason: str, permanent: bool | None = None) -> None:
    add_raced_cache_batch(cfg, [(problem_id, reason, permanent)])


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
        meta = json.loads(json_path.read_text(encoding="utf-8", errors="replace"), parse_constant=reject_json_constant)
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
    inflight_reds_by_parent: dict[str, list[tuple[str, str]]] = field(default_factory=dict)


def load_sibling_batch_index(
    cfg: FleetConfig,
    *,
    active_only: bool = False,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
    twins_map: dict[str, set[str]] | None = None,
) -> SiblingBatchIndex:
    """Build an O(1) snapshot across all `.oma/batch/*.tsv` and `handoff/` directories."""
    proof_hits: dict[str, str] = {}
    inflight_reds: dict[str, tuple[str, str]] = {}
    inflight_reds_by_parent: dict[str, list[tuple[str, str]]] = {}
    handoff_hits: dict[str, str] = {}

    eff_skip_idx = skip_index
    skip_loaded = skip_index is not None
    eff_twins = twins_map

    def _add_reduction(rid: str, src_desc: str, *, allow_dead_tree_skip: bool) -> None:
        nonlocal eff_skip_idx, skip_loaded, eff_twins
        pb = parent_and_branch(rid)
        if not pb:
            return
        if rid in inflight_reds:
            return
        if allow_dead_tree_skip:
            if not skip_loaded:
                eff_skip_idx = load_skip_index(cfg)
                skip_loaded = True
            if eff_twins is None:
                eff_twins = load_twins_map(cfg.paths.oma_root)
            hit = find_fleet_skip(cfg, rid, skip_index=eff_skip_idx, twins_map=eff_twins)
            if hit and _is_dead_tree_reason(str(hit.get("reason", ""))):
                return
        inflight_reds[rid] = (pb[0], src_desc)
        inflight_reds_by_parent.setdefault(pb[0], []).append((rid, src_desc))

    batch_files = ("queue.tsv", "sending.tsv") if active_only else ("queue.tsv", "sending.tsv", "sent.tsv", "site.tsv")
    for oma_repo in cfg.paths.all_oma_repos():
        bdir = oma_repo / ".oma" / "batch"
        who = oma_repo.parent.name
        for bf in batch_files:
            fp = bdir / bf
            if not fp.is_file():
                continue
            rels, _ = parse_batch_tsv_entries(fp, is_site_tsv=(bf == "site.tsv"))
            is_completed_batch = bf in ("sent.tsv", "site.tsv")
            for rp in rels:
                if rp.startswith("proofs/") and rp.endswith(".lean"):
                    pid = rp[len("proofs/") : -5]
                    proof_hits.setdefault(pid, f"{who} ({bf}: {rp})")
                elif rp.startswith("reductions/") and rp.endswith(".lean"):
                    rid = rp[len("reductions/") : -5]
                    _add_reduction(rid, f"{who} ({bf}: {rp})", allow_dead_tree_skip=is_completed_batch)

    # Trust compact done_index.txt only when non-empty (or explicitly seeded empty) with sibling marker,
    # so 0-byte or unseeded legacy handoff/done/*.json is backfilled once while steady-state stays O(1).
    done_idx_path = cfg.paths.handoff_done_index
    seeded_marker = done_idx_path.with_name(".done_index_seeded")
    idx_read_ok = False
    idx_has_entries = False
    trust_done_index = False
    if (
        (not active_only)
        and not is_link_or_junction(cfg.paths.handoff_dir)
        and not is_link_or_junction(done_idx_path)
    ):
        idx_read_ok = True
        if done_idx_path.is_file():
            try:
                for line in done_idx_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    pid = clean_problem_id(line)
                    if not pid:
                        continue
                    idx_has_entries = True
                    src_desc = "submitter (handoff/done_index)"
                    handoff_hits.setdefault(pid, src_desc)
                    if is_reduction_id(pid):
                        _add_reduction(pid, src_desc, allow_dead_tree_skip=True)
            except OSError:
                idx_read_ok = False
        has_seeded_marker = seeded_marker.is_file() and not is_link_or_junction(seeded_marker)
        marker_is_empty_seed = False
        if has_seeded_marker:
            try:
                marker_is_empty_seed = (
                    seeded_marker.read_text(encoding="utf-8", errors="replace").strip() == "empty"
                )
            except OSError:
                has_seeded_marker = False
        trust_done_index = idx_read_ok and has_seeded_marker and (idx_has_entries or marker_is_empty_seed)

    if active_only or trust_done_index:
        hdirs = [("pending", cfg.paths.handoff_pending), ("processing", cfg.paths.handoff_processing)]
    else:
        hdirs = [
            ("pending", cfg.paths.handoff_pending),
            ("processing", cfg.paths.handoff_processing),
            ("done", cfg.paths.handoff_done),
        ]
    backfill_done_ids: list[str] = []
    seen_backfill_ids: set[str] = set()
    done_scan_ok = False
    for sub_name, hdir in hdirs:
        if not hdir.is_dir():
            if sub_name == "done":
                done_scan_ok = True
            continue
        is_done_dir = sub_name == "done"
        if is_done_dir and is_link_or_junction(hdir):
            continue
        if is_done_dir:
            done_scan_ok = True
        for jf in hdir.glob("*.json"):
            src_desc = f"submitter (handoff/{sub_name}: {jf.name})"
            for pid in extract_handoff_problem_ids(jf):
                if not pid:
                    continue
                handoff_hits.setdefault(pid, src_desc)
                if is_reduction_id(pid):
                    _add_reduction(pid, src_desc, allow_dead_tree_skip=is_done_dir)
                if is_done_dir and pid not in seen_backfill_ids:
                    seen_backfill_ids.add(pid)
                    backfill_done_ids.append(pid)

    if (
        (not active_only)
        and (not trust_done_index)
        and idx_read_ok
        and done_scan_ok
        and cfg.paths.handoff_dir.is_dir()
        and not is_link_or_junction(cfg.paths.handoff_dir)
        and not is_link_or_junction(done_idx_path)
        and not is_link_or_junction(seeded_marker)
    ):
        marker_val = ""
        if backfill_done_ids:
            backfill_ok, _ = append_done_index_ids(cfg, backfill_done_ids, timeout_sec=10.0)
            if backfill_ok:
                marker_val = "seeded\n"
        elif idx_has_entries:
            marker_val = "seeded\n"
        else:
            marker_val = "empty\n"
        if marker_val:
            try:
                atomic_write_text(seeded_marker, marker_val)
            except OSError:
                pass

    return SiblingBatchIndex(
        proof_hits=proof_hits,
        inflight_reds=inflight_reds,
        handoff_hits=handoff_hits,
        inflight_reds_by_parent=inflight_reds_by_parent,
    )


def find_sibling_batch_hit(
    cfg: FleetConfig,
    problem_id: str,
    *,
    batch_index: SiblingBatchIndex | None = None,
    twins_map: dict[str, set[str]] | None = None,
    active_only: bool = False,
    exact_or_proof_only: bool = False,
) -> str | None:
    """Check sibling `.oma/batch/*.tsv` and submitter handoff queues with twin/ancestor awareness.

    Crucially: a queued/sent/done reduction `P.R1` blocks claiming `P`, twin roots/branches,
    or competing branch `P.R2.H1`, but NEVER blocks claiming its own child leaves `P.R1.H1..H4`!
    When `exact_or_proof_only=True`, only exact matches and ancestor/twin proofs match;
    in-flight child reductions and competing reduction branches are ignored.
    """
    pid = clean_problem_id(problem_id)
    idx = batch_index if batch_index is not None else load_sibling_batch_index(cfg, active_only=active_only)
    twins = twins_map if twins_map is not None else load_twins_map(cfg.paths.oma_root)
    check_ids = lineage_ids(cfg, pid, twins_map=twins)
    my_branches = dict(all_parent_branches(pid))

    for cid in check_ids:
        if cid in idx.proof_hits:
            return idx.proof_hits[cid]
        if cid in idx.handoff_hits:
            if cid == pid:
                return idx.handoff_hits[cid]
            if not is_reduction_id(cid):
                return f"{idx.handoff_hits[cid]} (ancestor/twin {cid})"

    if pid in idx.inflight_reds:
        return idx.inflight_reds[pid][1]
    if exact_or_proof_only or not idx.inflight_reds:
        return None

    by_parent = idx.inflight_reds_by_parent
    if not by_parent:
        grouped: dict[str, list[tuple[str, str]]] = {}
        for rid, (r_parent, src_desc) in idx.inflight_reds.items():
            grouped.setdefault(r_parent, []).append((rid, src_desc))
        by_parent = grouped

    for cid in expand_with_twins([pid], cfg.paths.oma_root, twins_map=twins):
        entries = by_parent.get(cid)
        if entries:
            rid, src_desc = entries[0]
            if cid == pid:
                return f"{src_desc} (in-flight reduction of {pid})"
            return f"{src_desc} (in-flight reduction {rid} of twin {cid})"

    for mp, mb in my_branches.items():
        entries = by_parent.get(mp)
        if entries:
            for rid, src_desc in entries:
                r_pb = parent_and_branch(rid)
                if r_pb and r_pb[1] != mb:
                    return f"{src_desc} (competing reduction branch {r_pb[1]} of {mp})"
        for tp in expand_with_twins([mp], cfg.paths.oma_root, twins_map=twins):
            if tp == mp:
                continue
            t_entries = by_parent.get(tp)
            if t_entries:
                rid, src_desc = t_entries[0]
                return f"{src_desc} (in-flight twin reduction {rid} of {tp})"
    return None


# ---------- Claim lock reading, wall-clock age, pruning, and atomic claiming ----------


def read_lock_meta(lock_path: Path) -> dict[str, Any]:
    raw = lock_path.read_text(encoding="utf-8", errors="replace").strip()
    if raw.startswith("{"):
        try:
            obj = json.loads(raw, parse_constant=reject_json_constant)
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


def _safe_read_lock_owner(lock_path: Path) -> tuple[str, str, str]:
    """Read lock owner safely, returning `(status, normalized_owner, raw_owner)`.

    `status` is one of `"ok"`, `"ownerless"`, `"corrupt"`, `"missing"`, or `"unreadable"`.
    """
    try:
        meta = read_lock_meta(lock_path)
    except FileNotFoundError:
        return "missing", "", ""
    except OSError:
        return "unreadable", "", ""
    raw_val = meta.get("solver", "")
    if raw_val is None:
        return "ownerless", "", ""
    owner_raw = str(raw_val).strip()
    if not owner_raw:
        return "ownerless", "", ""
    try:
        owner = normalize_worker_id(owner_raw)
    except ValueError:
        return "corrupt", "", owner_raw
    if not owner:
        return "ownerless", "", ""
    return "ok", owner, owner_raw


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


def _parse_claimed_ns(meta: dict[str, Any], claimed_utc: str, fallback_mtime_ns: int) -> int:
    raw = meta.get("claimed_ns")
    if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if s.isascii() and s.isdigit():
            val = int(s)
            if val > 0:
                return val
    parsed_utc = _parse_iso_epoch(claimed_utc)
    if parsed_utc is not None:
        return int(parsed_utc * 1_000_000_000)
    return fallback_mtime_ns


def _fsync_dir_posix(directory: Path) -> None:
    if sys.platform == "win32":
        return
    dir_fd: int | None = None
    try:
        dir_fd = os.open(str(directory), os.O_RDONLY)
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("Short write (0 bytes written) to lock file.")
        written += n


def list_active_locks(cfg: FleetConfig) -> list[dict[str, Any]]:
    if not cfg.paths.claims_dir.is_dir():
        return []
    now = time.time()
    out: list[dict[str, Any]] = []
    for lp in sorted(cfg.paths.claims_dir.glob("*.lock")):
        if is_non_claim_lock_name(lp.name) or is_link_or_junction(lp):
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
            claimed_ns = _parse_claimed_ns(meta, claimed_utc, st.st_mtime_ns)
            wall_age_min = round(max(0.0, (now - claimed_epoch) / 60.0), 1)
            hb_age_min = round(max(0.0, (now - st.st_mtime) / 60.0), 1)
            out.append(
                {
                    "problem": lp.name[:-5],
                    "solver": solver,
                    "claimed_utc": claimed_utc,
                    "claimed_ns": claimed_ns,
                    "nonce": str(meta.get("nonce") or ""),
                    "pid": meta.get("pid", 0),
                    "ino": st.st_ino,
                    "age_min": wall_age_min,
                    "heartbeat_age_min": hb_age_min,
                    "mtime_ns": st.st_mtime_ns,
                    "lock_path": lp,
                }
            )
        except OSError:
            continue
    return out


def _probe_kernel_lock_held(lock_file: Path) -> bool:
    """Return True if another open file descriptor currently holds an advisory lock on `lock_file`."""
    flags = os.O_RDWR
    if sys.platform != "win32":
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
    else:
        flags |= getattr(os, "O_BINARY", 0)
    try:
        st = os.lstat(lock_file)
        if sys.platform == "win32" and st.st_size == 0:
            return False
        fd = os.open(str(lock_file), flags)
    except OSError:
        return True
    try:
        try:
            if sys.platform == "win32":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
            return False
        except OSError:
            return True
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _is_short_lock_stale(lock_file: Path, stale_sec: float) -> bool:
    try:
        st = os.lstat(lock_file)
    except OSError:
        return False
    if (time.time() - st.st_mtime) <= stale_sec:
        return False
    if _probe_kernel_lock_held(lock_file):
        return False
    if st.st_size == 0:
        return True
    try:
        meta = read_lock_meta(lock_file)
    except OSError:
        return False
    if meta.get("pid") is not None:
        if lock_owner_is_alive(meta):
            return False
    else:
        try:
            raw = lock_file.read_text(encoding="utf-8", errors="replace").strip()
            if raw.isascii() and raw.isdigit() and int(raw) > 0:
                if lock_owner_is_alive({"pid": int(raw)}):
                    return False
        except OSError:
            return False
    return True


def _try_acquire_short_lock_handle(
    lock_file: Path,
    stale_sec: float = 15.0,
) -> tuple[str, int | None] | None:
    """Acquire a short-lived reapable lock safely under `.guard`, returning `(token, ino)` or `None`."""
    token = secrets.token_hex(12)
    payload_obj: dict[str, Any] = {
        "pid": os.getpid(),
        "token": token,
        "ts_epoch": time.time(),
    }
    boot_id = host_boot_id()
    if boot_id:
        payload_obj["boot_id"] = boot_id
    proc_start = process_start_id(os.getpid())
    if proc_start:
        payload_obj["proc_start"] = proc_start
    payload = json.dumps(payload_obj, separators=(",", ":")) + "\n"
    try:
        fd = acquire_reapable_lock(
            lock_file,
            payload=payload,
            is_stale_fn=lambda lp: _is_short_lock_stale(lp, stale_sec),
            timeout_sec=0.0,
        )
    except (OSError, ValueError):
        return None
    if fd is None:
        return None
    try:
        try:
            ino: int | None = os.fstat(fd).st_ino
        except OSError:
            ino = None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return token, ino


def _acquire_short_lock(lock_file: Path, stale_sec: float = 15.0) -> bool:
    return _try_acquire_short_lock_handle(lock_file, stale_sec=stale_sec) is not None


def _add_protected_lease_target(protected: set[str], raw_id: str) -> None:
    clean = clean_problem_id(raw_id)
    if not clean:
        return
    protected.add(clean)
    try:
        protected.add(lease_target_id(clean))
    except ValueError:
        pass
    for anc in ancestor_ids(clean):
        protected.add(anc)


def _prune_stale_inner(
    cfg: FleetConfig,
    mins: int,
    now: float,
    *,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
) -> tuple[int, int, dict[str, set[str]] | None, SiblingBatchIndex | None, list[dict[str, Any]] | None]:
    paused_why = is_paused(cfg)
    cutoff = now - mins * 60.0
    pruned_locks = 0
    twins: dict[str, set[str]] | None = None
    batch_idx: SiblingBatchIndex | None = None
    surviving_locks: list[dict[str, Any]] | None = None
    if cfg.paths.claims_dir.is_dir():
        twins = load_twins_map(cfg.paths.oma_root)
        batch_idx = load_sibling_batch_index(cfg, skip_index=skip_index, twins_map=twins)
        for lp in list(cfg.paths.claims_dir.glob("*.lock")):
            if is_non_claim_lock_name(lp.name) or is_link_or_junction(lp):
                continue
            try:
                st = os.lstat(lp)
                pid_name = lp.name[:-5]
                meta = read_lock_meta(lp)
                owner = str(meta.get("solver", "")).strip()
                is_stale = (not paused_why) and (st.st_mtime < cutoff)
                is_empty_orphan = (st.st_size == 0 or not owner) and (now - st.st_mtime) > 15.0
                is_already_submitted = bool(
                    find_sibling_batch_hit(
                        cfg,
                        pid_name,
                        batch_index=batch_idx,
                        twins_map=twins,
                        exact_or_proof_only=True,
                    )
                )
                if is_stale or is_empty_orphan or is_already_submitted:
                    # Re-stat inode, mtime_ns, and size right before unlink to avoid racing with heartbeat/re-acquisition
                    st2 = os.lstat(lp)
                    if (
                        not is_link_or_junction(lp)
                        and st2.st_ino == st.st_ino
                        and st2.st_mtime_ns == st.st_mtime_ns
                        and st2.st_size == st.st_size
                    ):
                        lp.unlink(missing_ok=True)
                        pruned_locks += 1
            except OSError:
                pass

    if paused_why:
        return pruned_locks, 0, twins, batch_idx, None

    protected_targets: set[str] = set()
    surviving_locks = list_active_locks(cfg)
    for item in surviving_locks:
        _add_protected_lease_target(protected_targets, str(item.get("problem") or ""))

    active_batch_idx = load_sibling_batch_index(cfg, active_only=True)
    for h_pid in active_batch_idx.handoff_hits:
        _add_protected_lease_target(protected_targets, h_pid)

    oma_repos = cfg.paths.all_oma_repos()
    for oma_repo in oma_repos:
        bdir = oma_repo / ".oma" / "batch"
        for bf in ("queue.tsv", "sending.tsv"):
            rels, _ = parse_batch_tsv_entries(bdir / bf, is_site_tsv=False)
            for rp in rels:
                if rp.endswith(".lean"):
                    raw_id = rp.split("/", 1)[1][:-5] if "/" in rp else rp[:-5]
                    _add_protected_lease_target(protected_targets, raw_id)

    lease_cutoff = now - max(3600.0, mins * 60.0)
    pruned_leases = 0
    for oma_repo in oma_repos:
        ldir = oma_repo / ".oma" / "leases"
        if not ldir.is_dir():
            continue
        for lf in ldir.iterdir():
            if not lf.is_file() or is_link_or_junction(lf):
                continue
            try:
                if lf.name in protected_targets or clean_problem_id(lf.name) in protected_targets:
                    continue
                st = os.lstat(lf)
                if st.st_mtime >= lease_cutoff:
                    continue
                tok = lf.read_text(encoding="utf-8", errors="replace").strip()
                if tok and not release_desk_lease(tok, reason="other", cfg=cfg):
                    continue
                st2 = os.lstat(lf)
                if (
                    not is_link_or_junction(lf)
                    and st2.st_ino == st.st_ino
                    and st2.st_mtime_ns == st.st_mtime_ns
                    and st2.st_size == st.st_size
                ):
                    lf.unlink(missing_ok=True)
                    pruned_leases += 1
            except OSError:
                pass
    return pruned_locks, pruned_leases, twins, batch_idx, surviving_locks


def _prune_stale_with_snapshots(
    cfg: FleetConfig,
    stale_minutes: int | None = None,
    *,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
) -> tuple[int, int, dict[str, set[str]] | None, SiblingBatchIndex | None, list[dict[str, Any]] | None]:
    mins = int(
        stale_minutes
        if stale_minutes is not None
        else cfg.data.get("overseer", {}).get("claim_stale_minutes", 60)
    )
    now = time.time()
    if cfg.paths.claims_dir.is_dir():
        prune_lock = cfg.paths.claims_dir / ".prune.lock"
        lock_handle = _try_acquire_short_lock_handle(prune_lock)
        if lock_handle is None:
            return 0, 0, None, None, None
        tok, ino = lock_handle
        try:
            return _prune_stale_inner(cfg, mins, now, skip_index=skip_index)
        finally:
            release_reapable_lock(
                prune_lock,
                expected_token=tok,
                expected_ino=ino,
                owner_pid=os.getpid(),
            )
    return _prune_stale_inner(cfg, mins, now, skip_index=skip_index)


def prune_stale(cfg: FleetConfig, stale_minutes: int | None = None) -> tuple[int, int]:
    """Prune heartbeat-stale, 0-byte/ownerless (>15s), or already-handed-off claim locks & expired leases safely."""
    pruned_locks, pruned_leases, _, _, _ = _prune_stale_with_snapshots(cfg, stale_minutes=stale_minutes)
    return pruned_locks, pruned_leases


def _hygiene_heartbeat_is_fresh(cfg: FleetConfig) -> bool:
    state_p = cfg.paths.claims_dir / ".hygiene_state.json"
    try:
        st = os.stat(state_p)
        return (time.time() - st.st_mtime) < _HYGIENE_FRESH_SEC
    except OSError:
        return False


def check_local_upstream_merged_many(
    cfg: FleetConfig,
    problem_ids: list[str],
    *,
    ref: str = "",
    twins_map: dict[str, set[str]] | None = None,
) -> dict[str, str]:
    """Batched zero-network check against newest local upstream ref using chunked `git ls-tree`."""
    oma_root = cfg.paths.oma_root
    if not (oma_root / ".git").exists():
        return {}
    clean_pids = list(dict.fromkeys(clean_problem_id(p) for p in problem_ids if clean_problem_id(p)))
    if not clean_pids:
        return {}
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    resolved_ref = ref or resolve_newest_upstream_ref(oma_root, git_bin=git_bin)
    if not resolved_ref:
        return {}
    twins = twins_map if twins_map is not None else load_twins_map(oma_root)
    pid_to_check_ids: dict[str, list[str]] = {}
    all_paths_set: set[str] = set()
    for pid in clean_pids:
        cids = lineage_ids(cfg, pid, twins_map=twins)
        pid_to_check_ids[pid] = cids
        for cid in cids:
            all_paths_set.add(f"proofs/{cid}.lean")
            if is_reduction_id(cid):
                all_paths_set.add(f"reductions/{cid}.lean")

    all_paths = sorted(all_paths_set)
    present_paths: set[str] = set()
    chunk_size = 200
    for i in range(0, len(all_paths), chunk_size):
        chunk = all_paths[i : i + chunk_size]
        try:
            res = subprocess.run(
                [git_bin, "-C", str(oma_root), "ls-tree", "--name-only", resolved_ref, "--", *chunk],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    hit = line.strip()
                    if hit:
                        present_paths.add(hit)
        except Exception:
            continue

    if not present_paths:
        return {}
    out: dict[str, str] = {}
    for pid in clean_pids:
        for cid in pid_to_check_ids[pid]:
            cands = (f"proofs/{cid}.lean", f"reductions/{cid}.lean") if is_reduction_id(cid) else (f"proofs/{cid}.lean",)
            found = next((rp for rp in cands if rp in present_paths), "")
            if found:
                if found in (f"proofs/{pid}.lean", f"reductions/{pid}.lean"):
                    out[pid] = f"already merged on local {resolved_ref} ({found})"
                else:
                    out[pid] = f"ancestor/twin already merged on local {resolved_ref} ({found})"
                break
    return out


def check_local_upstream_merged(
    cfg: FleetConfig,
    problem_id: str,
    *,
    twins_map: dict[str, set[str]] | None = None,
) -> str | None:
    """Instant (zero-network) check against newest local upstream ref (`refs/oma/*` or `upstream/main`)."""
    pid = clean_problem_id(problem_id)
    if not pid:
        return None
    return check_local_upstream_merged_many(cfg, [pid], twins_map=twins_map).get(pid)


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
    twins_map: dict[str, set[str]] | None = None,
) -> tuple[dict[str, str], bool, str]:
    """Shared live race checker expanding ancestors & twins across `/api/pending` and `/api/desk/taken`.

    Returns `({problem_id: reason}, api_ok, error_msg)`.
    """
    twins = twins_map if twins_map is not None else load_twins_map(cfg.paths.oma_root)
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
            if is_reduction_id(c):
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
            use_cache=use_cache,
        )

    raced: dict[str, str] = {}
    cache_updates: list[tuple[str, str, bool | None]] = []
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
                        cache_updates.append((pid, reason, False))
                    break
            if reason:
                break
            thit = taken_map.get(cid)
            if isinstance(thit, dict):
                who_raw = str(thit.get("by") or thit.get("handle") or "")
                kind = str(thit.get("kind") or thit.get("status") or thit.get("state") or "taken")
                is_on_main = any(
                    str(thit.get(k) or "").strip().lower() == "on_main"
                    for k in ("kind", "status", "state")
                )
                if is_on_main:
                    reason = f"{cid} already on main (desk/taken)"
                    if update_cache:
                        cache_updates.append((cid, reason, True))
                        if pid != cid:
                            cache_updates.append((pid, reason, True))
                    break
                if _is_external_author(who_raw, handle):
                    who = who_raw or "another agent"
                    reason = f"@{who} holds {cid} ({kind} via /api/desk/taken)"
                    if update_cache:
                        cache_updates.append((pid, reason, False))
                    break
        if reason:
            raced[pid] = reason

    if update_cache and cache_updates:
        add_raced_cache_batch(cfg, cache_updates)

    api_ok = bool(ok_pend and (not include_desk_taken or ok_taken))
    err_msg = "; ".join(e for e in (err_pend, err_taken) if e)
    return raced, api_ok, err_msg


_CLAIM_HYP_DEF_RE = re.compile(
    r"^[ \t]*(?:@\[[^\]]*\]\s*)*"
    r"(?:(?:private|protected|noncomputable|local|scoped)\s+)*"
    r"(?:def|abbrev)\s+(H[1-9]\d*)\s*:\s*Prop\s*:=",
    re.M,
)


def _extract_claim_hyp_names(path: Path) -> list[str]:
    if not path.is_file() or is_link_or_junction(path):
        return []
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    stripped = mask_lean_string_literals(strip_lean_comments(raw.replace("\r\n", "\n").replace("\r", "\n")))
    return sorted({m.group(1) for m in _CLAIM_HYP_DEF_RE.finditer(stripped)}, key=lambda h: int(h[1:]))


def _check_transitive_parallel_closure(
    cfg: FleetConfig,
    problem_id: str,
    *,
    twins_map: dict[str, set[str]] | None = None,
) -> str | None:
    """Two-phase optimistic transitive parallel-reduction closure guard at claim time."""
    pid = clean_problem_id(problem_id)
    if not pid:
        return None
    ancs = ancestor_ids(pid)
    if not ancs:
        return None
    root_id = ancs[-1]
    ancestors_above = [a for a in ancs if a != pid]
    if not ancestors_above and reduction_depth(pid) == 0:
        return None

    oma_root = cfg.paths.oma_root
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    ref = resolve_newest_upstream_ref(oma_root, git_bin=git_bin)
    root_prefix_dot = f"{root_id}."

    root_reds: set[str] = set()
    solved_nodes: set[str] = set()

    if ref:
        try:
            proc = subprocess.run(
                [git_bin, "-C", str(oma_root), "ls-tree", "-r", "--name-only", ref, "proofs", "reductions"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                **hidden_subprocess_kwargs(),
            )
            if proc.returncode == 0:
                for ln in proc.stdout.splitlines():
                    s = ln.strip()
                    if s.startswith("proofs/") and s.endswith(".lean"):
                        stem = s[len("proofs/") : -5]
                        if stem == root_id or stem.startswith(root_prefix_dot):
                            solved_nodes.add(stem)
                    elif s.startswith("reductions/") and s.endswith(".lean"):
                        stem = s[len("reductions/") : -5]
                        if stem.startswith(root_prefix_dot):
                            root_reds.add(stem)
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        for subdir, target_set, exact_root in (
            ("proofs", solved_nodes, True),
            ("reductions", root_reds, False),
        ):
            d = oma_root / subdir
            if d.is_dir() and not is_link_or_junction(d):
                try:
                    for fp in d.iterdir():
                        if fp.suffix != ".lean":
                            continue
                        stem = fp.stem
                        if (exact_root and stem == root_id) or stem.startswith(root_prefix_dot):
                            target_set.add(stem)
                except OSError:
                    pass

    if not root_reds:
        return None

    for oma_repo in cfg.paths.all_oma_repos():
        bdir = oma_repo / ".oma" / "batch"
        for bf in ("queue.tsv", "sending.tsv", "sent.tsv", "site.tsv"):
            rels, _ = parse_batch_tsv_entries(bdir / bf, is_site_tsv=(bf == "site.tsv"))
            for rp in rels:
                if rp.startswith("proofs/") and rp.endswith(".lean"):
                    stem = rp[len("proofs/") : -5]
                    if stem == root_id or stem.startswith(root_prefix_dot):
                        solved_nodes.add(stem)
                elif rp.startswith("reductions/") and rp.endswith(".lean"):
                    stem = rp[len("reductions/") : -5]
                    if stem.startswith(root_prefix_dot):
                        root_reds.add(stem)
    for hdir in (cfg.paths.handoff_pending, cfg.paths.handoff_processing, cfg.paths.handoff_done):
        if not hdir.is_dir() or is_link_or_junction(hdir):
            continue
        try:
            for jf in hdir.glob("*.json"):
                for hpid in extract_handoff_problem_ids(jf):
                    if hpid == root_id or hpid.startswith(root_prefix_dot):
                        if is_reduction_id(hpid):
                            root_reds.add(hpid)
                        else:
                            solved_nodes.add(hpid)
        except OSError:
            pass

    if not solved_nodes:
        return None

    # Phase 1: optimistic bottom-up closure assuming H1 & H2 for unmaterialized reductions (0 network)
    opt_closed = set(solved_nodes)
    opt_closed_reds: set[str] = set()
    changed = True
    while changed:
        changed = False
        for rid in root_reds:
            parent = _ALL_BRANCH_RED_RE.sub(r"\1", rid)
            if parent in opt_closed:
                continue
            r_path = oma_root / "reductions" / f"{rid}.lean"
            local_hs = _extract_claim_hyp_names(r_path)
            hs = local_hs if len(local_hs) >= 2 else ["H1", "H2"]
            if all(f"{rid}.{h}" in opt_closed for h in hs):
                opt_closed.add(parent)
                opt_closed_reds.add(rid)
                changed = True

    if not any(a in opt_closed for a in ancestors_above):
        return None

    # Phase 2: fetch any uncached reductions in opt_closed_reds in parallel, then verify exact H1..Hk closure
    red_dir = oma_root / "reductions"
    missing_reds: list[str] = []
    for rid in sorted(opt_closed_reds):
        rp = red_dir / f"{rid}.lean"
        if not rp.is_file() or rp.stat().st_size == 0:
            missing_reds.append(rid)

    if missing_reds and (oma_root / ".git").exists() and time.time() >= _read_api_backoff_until(cfg, url=RAW_BASE):
        def _dl_red(rid: str) -> None:
            try:
                safe_rid = validate_problem_id(rid)
                dst = ensure_contained_path(red_dir / f"{safe_rid}.lean", red_dir, allow_missing=True)
            except ValueError:
                return
            enc = urllib.parse.quote(safe_rid, safe="")
            download_file(f"{RAW_BASE}/reductions/{enc}.lean", dst, timeout=6, cfg=cfg)

        with ThreadPoolExecutor(max_workers=min(8, len(missing_reds))) as ex:
            futs = [ex.submit(_dl_red, r) for r in missing_reds[:24]]
            for fut in as_completed(futs):
                try:
                    fut.result()
                except Exception:
                    pass

    exact_closed = set(solved_nodes)
    changed = True
    while changed:
        changed = False
        for rid in opt_closed_reds:
            parent = _ALL_BRANCH_RED_RE.sub(r"\1", rid)
            if parent in exact_closed:
                continue
            r_path = red_dir / f"{rid}.lean"
            hs = _extract_claim_hyp_names(r_path)
            if len(hs) < 2:
                continue
            if all(f"{rid}.{h}" in exact_closed for h in hs):
                exact_closed.add(parent)
                changed = True

    for anc in ancestors_above:
        if anc in exact_closed:
            reason = f"ancestor {anc} is already transitively solved via a parallel reduction (0 pts)"
            add_raced_cache(cfg, pid, reason, permanent=True)
            return reason
    return None


def check_remote_taken(
    cfg: FleetConfig,
    problem_id: str,
    *,
    twins_map: dict[str, set[str]] | None = None,
    meta_out: dict[str, Any] | None = None,
) -> str | None:
    """Check local upstream ref, transitive parallel closure, raced cache, live API, and `/api/problems`."""
    pid = clean_problem_id(problem_id)
    twins = twins_map if twins_map is not None else load_twins_map(cfg.paths.oma_root)
    local_hit = check_local_upstream_merged(cfg, pid, twins_map=twins)
    if local_hit:
        return local_hit

    trans_hit = _check_transitive_parallel_closure(cfg, pid, twins_map=twins)
    if trans_hit:
        return trans_hit

    cached = find_raced_cache(cfg, pid, twins_map=twins)
    if cached:
        return f"cached race ({cached})"

    def _raw_fallback_hit() -> str | None:
        if time.time() < _read_api_backoff_until(cfg, url=RAW_BASE):
            return None
        for cid in ancestor_ids(pid)[:3]:
            enc = urllib.parse.quote(cid, safe="")
            try:
                if probe_raw_file_exists(f"{RAW_BASE}/proofs/{enc}.lean", timeout=4, cfg=cfg):
                    reason = f"{cid} already merged on upstream main (raw probe)"
                    add_raced_cache(cfg, cid, reason, permanent=True)
                    return reason
            except Exception:
                break
        return None

    if time.time() < _read_api_backoff_until(cfg, url=SITE_BASE):
        raw_hit = _raw_fallback_hit()
        if raw_hit:
            return raw_hit
        print(
            f"[warn] live race check unavailable for {pid} (shared API rate-limit backoff active) — proceeding unverified",
            file=sys.stderr,
        )
        return None

    raced, api_ok, api_err = check_live_race_status(
        cfg,
        [pid],
        timeout=8,
        include_desk_taken=True,
        update_cache=True,
        twins_map=twins,
    )
    if not api_ok:
        raw_hit = _raw_fallback_hit()
        if raw_hit:
            return raw_hit
        print(
            f"[warn] live race check unavailable for {pid} ({api_err or 'API error'}) — proceeding unverified",
            file=sys.stderr,
        )
    if pid in raced:
        return raced[pid]
    if not api_ok and time.time() < _read_api_backoff_until(cfg, url=SITE_BASE):
        return None

    # Check /api/problems for target + ancestors + root + twins
    disc_cfg = cfg.data.get("discovery") if isinstance(cfg.data, dict) else {}
    allow_rse = bool(disc_cfg.get("allow_reported_solved_elsewhere", False)) if isinstance(disc_cfg, dict) else False
    anc_ids = ancestor_ids(pid)
    root_id = anc_ids[-1]
    red_prefixes = [rp for aid in anc_ids if (rp := reduction_prefix_of(aid))]
    meta_ids = list(
        dict.fromkeys([*anc_ids, *red_prefixes, *expand_with_twins([root_id], cfg.paths.oma_root, twins_map=twins)])
    )
    for mid in meta_ids[:6]:
        meta = fetch_problem_meta(mid, timeout=6, cfg=cfg, use_cache=True)
        if meta:
            if mid == pid and meta_out is not None:
                meta_out.update(meta)
            if meta.get("solved") is True or bool(meta.get("solution")):
                reason = f"{mid} already solved on lefttosolve.com"
                add_raced_cache(cfg, mid, reason, permanent=True)
                return reason
            if meta.get("refuted") is True:
                reason = f"{mid} already refuted on lefttosolve.com"
                add_raced_cache(cfg, mid, reason, permanent=True)
                return reason
            if meta.get("blocked") is True:
                reason = f"{mid} marked blocked on lefttosolve.com"
                add_raced_cache(cfg, mid, reason, permanent=True)
                return reason
            if meta.get("unregistered") is not None:
                u = meta["unregistered"]
                red = f" ({u.get('reduction')})" if isinstance(u, dict) and u.get("reduction") else ""
                reason = f"{mid} is an unregistered 4th+ split on lefttosolve.com (0 pts){red}"
                add_raced_cache(cfg, mid, reason, permanent=True)
                return reason
            state = str(meta.get("state") or "").lower()
            if state in ("flagged", "refuted"):
                reason = f"{mid} is {state} on lefttosolve.com"
                add_raced_cache(cfg, mid, reason, permanent=True)
                return reason
            if state == "reported" and not allow_rse:
                reason = f"{mid} is reported solved elsewhere on lefttosolve.com"
                add_raced_cache(cfg, mid, reason, permanent=False)
                return reason

    if not allow_rse:
        rse_ids = expand_with_twins([root_id], cfg.paths.oma_root, twins_map=twins)[:4]
        for rid in rse_ids:
            rse_reason = check_reported_solved_elsewhere(rid, timeout=4, cfg=cfg, use_cache=True)
            if rse_reason:
                add_raced_cache(cfg, rid, rse_reason, permanent=False)
                return rse_reason
    return None


def _release_worker_desk_lease(cfg: FleetConfig, worker: str, problem_id: str, reason: str = "") -> None:
    w_oma = cfg.paths.worker_oma(worker)
    target = lease_target_id(problem_id)
    leases_dir = w_oma / ".oma" / "leases"
    lease_path = ensure_contained_path(leases_dir / target, leases_dir, allow_missing=True)
    if not lease_path.is_file():
        return
    tok = lease_path.read_text(encoding="utf-8", errors="replace").strip()
    if not tok:
        lease_path.unlink(missing_ok=True)
        return
    if find_sibling_batch_hit(cfg, problem_id):
        return
    oma_reason = "other"
    if _LEASE_FALSE_RE.search(reason):
        oma_reason = "statement_seems_false"
    elif _LEASE_HARD_RE.search(reason):
        oma_reason = "too_hard"
    # Always attempt server release (oma.sh beat keeps >20m leases alive!); unlink ONLY when confirmed
    if release_desk_lease(tok, reason=oma_reason, cfg=cfg):
        lease_path.unlink(missing_ok=True)


def _unlink_own_claim_lock(
    lock_path: Path,
    *,
    expected_ino: int | None,
    expected_nonce: str,
    expected_mtime_ns: int | None = None,
    expected_solver: str = "",
) -> bool:
    """Unlink a claim lock only if inode, creation nonce/mtime, and solver still match."""
    try:
        st = os.lstat(lock_path)
    except OSError:
        return False
    if is_link_or_junction(lock_path):
        return False
    if expected_ino is not None and st.st_ino != expected_ino:
        return False
    if expected_mtime_ns is not None and not expected_nonce and st.st_mtime_ns != expected_mtime_ns:
        return False
    if expected_nonce or expected_solver:
        try:
            meta = read_lock_meta(lock_path)
            st_post = os.lstat(lock_path)
        except OSError:
            return False
        if is_link_or_junction(lock_path) or st_post.st_ino != st.st_ino:
            return False
        if expected_mtime_ns is not None and not expected_nonce and st_post.st_mtime_ns != expected_mtime_ns:
            return False
        if expected_nonce and str(meta.get("nonce") or "") != expected_nonce:
            return False
        if expected_solver:
            cur_raw = str(meta.get("solver") or "").strip()
            try:
                cur_solver = normalize_worker_id(cur_raw) if cur_raw else ""
            except ValueError:
                return False
            if cur_solver != expected_solver:
                return False
    try:
        lock_path.unlink()
        _fsync_dir_posix(lock_path.parent)
        return True
    except (FileNotFoundError, OSError):
        return False


def _check_active_lock_conflicts(
    cfg: FleetConfig,
    w: str,
    pid: str,
    active: list[dict[str, Any]],
    *,
    allow_overlap: bool,
    twins_map: dict[str, set[str]],
    self_mtime_ns: int | None = None,
    self_claimed_ns: int | None = None,
) -> ClaimResult | None:
    """Validate max-claims, ancestor/descendant overlap, twin overlap, and nested parallel branches."""
    self_tie_ns = self_claimed_ns if self_claimed_ns is not None else self_mtime_ns

    def _is_newer_than_self(entry: dict[str, Any]) -> bool:
        if self_tie_ns is None:
            return False
        other_ns = entry.get("claimed_ns")
        if not isinstance(other_ns, int) or isinstance(other_ns, bool):
            other_ns = entry.get("mtime_ns", 0)
        return (other_ns, entry["problem"]) > (self_tie_ns, pid)

    my_locks = [
        a
        for a in active
        if a["solver"] == w and a["problem"] != pid and not _is_newer_than_self(a)
    ]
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
    my_branch_twins: dict[str, set[str]] = {}
    for mp, mb in my_branches.items():
        for tp in expand_with_twins([mp], cfg.paths.oma_root, twins_map=twins_map):
            if tp != mp:
                my_branch_twins.setdefault(tp, set()).add(mb)

    for a in active:
        other_pid = a["problem"]
        if other_pid == pid:
            continue
        if a["solver"] == w:
            continue
        # Deterministic tie-breaker during post-lock TOCTOU checks: earlier immutable (claimed_ns, problem) wins
        if _is_newer_than_self(a):
            continue

        other_lineage = set(lineage_ids(cfg, other_pid, twins_map=twins_map))
        if pid in other_lineage or other_pid in my_lineage:
            return ClaimResult(
                False,
                RC_ALREADY_CLAIMED,
                f"ALREADY_CLAIMED: worker '{a['solver']}' holds overlapping ancestor/descendant/twin {other_pid}.",
            )
        # Parallel-branch competition and twin-root reduction collision checks across all ancestor prefixes
        for o_parent, o_branch in all_parent_branches(other_pid):
            if o_parent in my_branches:
                if my_branches[o_parent] != o_branch:
                    return ClaimResult(
                        False,
                        RC_PARALLEL_SIBLING,
                        f"PARALLEL_SIBLING_CLAIM: worker '{a['solver']}' already holds {other_pid} "
                        f"on parallel branch {o_branch} of {o_parent}. Collaborate on {o_branch} instead of competing!",
                    )
            elif o_parent in my_branch_twins:
                return ClaimResult(
                    False,
                    RC_ALREADY_CLAIMED,
                    f"ALREADY_CLAIMED: worker '{a['solver']}' holds overlapping twin reduction target {other_pid}.",
                )
    return None


def _load_active_depth_policy(cfg: FleetConfig) -> dict[str, Any]:
    """Read active Overseer depth & near-closure policy from `claims/strategy.json` safely."""
    out: dict[str, Any] = {
        "updated_by": "default",
        "max_depth": 3,
        "allow_deep_closers": True,
        "deep_closer_max_open": 2,
        "deep_closer_max_depth": 6,
    }
    strat_path = cfg.paths.claims_dir / "strategy.json"
    if not strat_path.is_file() or is_link_or_junction(strat_path):
        return out
    try:
        raw = json.loads(strat_path.read_text(encoding="utf-8"), parse_constant=reject_json_constant)
        if not isinstance(raw, dict):
            return out
        out["updated_by"] = str(raw.get("updated_by") or "default").strip() or "default"
        if isinstance(raw.get("max_depth"), int) and not isinstance(raw.get("max_depth"), bool):
            out["max_depth"] = max(1, min(10, int(raw["max_depth"])))
        if isinstance(raw.get("allow_deep_closers"), bool):
            out["allow_deep_closers"] = raw["allow_deep_closers"]
        if isinstance(raw.get("deep_closer_max_open"), int) and not isinstance(raw.get("deep_closer_max_open"), bool):
            out["deep_closer_max_open"] = max(1, min(4, int(raw["deep_closer_max_open"])))
        if isinstance(raw.get("deep_closer_max_depth"), int) and not isinstance(raw.get("deep_closer_max_depth"), bool):
            out["deep_closer_max_depth"] = max(out["max_depth"], min(10, int(raw["deep_closer_max_depth"])))
    except Exception:
        return out
    return out


def _is_near_closure_target(cfg: FleetConfig, pid: str, *, max_open: int = 2) -> bool:
    """Return True when `pid` belongs to a partial reduction tree within `max_open` leaves of closure."""
    tq = cfg.paths.tree_queue
    if tq.is_file() and not is_link_or_junction(tq):
        try:
            qdata = json.loads(tq.read_text(encoding="utf-8"), parse_constant=reject_json_constant)
            items = qdata.get("items") if isinstance(qdata, dict) else None
            if isinstance(items, list):
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    targets = item.get("targets")
                    if not isinstance(targets, list) or pid not in targets:
                        continue
                    if bool(item.get("deep_closer")):
                        return True
                    open_hs = item.get("open_hs")
                    done_hs = item.get("done_hs")
                    if (
                        isinstance(open_hs, list)
                        and 0 < len(open_hs) <= max_open
                        and (
                            item.get("tier") in ("P0_own_partial", "P0a_known_closers")
                            or (isinstance(done_hs, list) and len(done_hs) > 0)
                        )
                    ):
                        return True
        except Exception:
            pass

    m = re.match(r"^(.+\.R\d+)\.(H\d+)$", pid)
    if not m:
        return False
    rid, hyp = m.group(1), m.group(2)
    proved_siblings: set[str] = set()
    proofs_dir = cfg.paths.oma_root / "proofs"
    if proofs_dir.is_dir() and not is_link_or_junction(proofs_dir):
        for pf in proofs_dir.glob(f"{rid}.H*.lean"):
            pm = re.match(rf"^{re.escape(rid)}\.(H\d+)\.lean$", pf.name)
            if pm and pm.group(1) != hyp:
                proved_siblings.add(pm.group(1))
    done_dir = cfg.paths.handoff_done
    if done_dir.is_dir() and not is_link_or_junction(done_dir):
        for df in done_dir.glob(f"*{rid}.H*.lean"):
            dm = re.search(rf"{re.escape(rid)}\.(H\d+)\.lean$", df.name)
            if dm and dm.group(1) != hyp:
                proved_siblings.add(dm.group(1))
    if not proved_siblings:
        return False
    red_file = cfg.paths.oma_root / "reductions" / f"{rid}.lean"
    if red_file.is_file() and not is_link_or_junction(red_file):
        try:
            rtxt = red_file.read_text(encoding="utf-8", errors="replace")
            all_hs = {
                a or b or c
                for a, b, c in re.findall(r"\bdef\s+(H\d+)\b|\btheorem\s+(H\d+)\b|\babbrev\s+(H\d+)\b", rtxt)
            }
            if all_hs:
                remaining = all_hs - proved_siblings
                return len(remaining) <= max_open
        except OSError:
            pass
    return True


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
    w = normalize_worker_id(worker, allow_empty=False)
    pid, lock_path = _claim_lock_path(cfg, problem_id)
    cfg.paths.ensure_runtime_dirs()
    surface_unread_notices(cfg, w)

    # 1. Pause, external blocker, and cooldown checks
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
    cd = is_worker_cooling_down(cfg, w)
    if cd:
        return ClaimResult(
            False,
            RC_PAUSED,
            f"COOLDOWN: worker '{w}' is cooling down until {cd.get('until_utc') or cd.get('until_epoch')} "
            f"({cd.get('reason') or 'quota'}).",
        )

    skip_index = load_skip_index(cfg)
    try:
        prune_scope = str(cfg.paths.claims_dir.resolve())
    except OSError:
        prune_scope = str(cfg.paths.claims_dir)
    now_mono = time.monotonic()
    should_prune = True
    if _hygiene_heartbeat_is_fresh(cfg):
        with _CLAIM_PRUNE_LOCK:
            last_mono = _LAST_CLAIM_PRUNE_MONO.get(prune_scope)
            if last_mono is not None and (now_mono - last_mono) < _CLAIM_PRUNE_THROTTLE_SEC:
                should_prune = False
    twins: dict[str, set[str]] | None = None
    batch_idx: SiblingBatchIndex | None = None
    active: list[dict[str, Any]] | None = None
    if should_prune:
        _, _, twins, batch_idx, active = _prune_stale_with_snapshots(cfg, skip_index=skip_index)
        with _CLAIM_PRUNE_LOCK:
            _LAST_CLAIM_PRUNE_MONO[prune_scope] = now_mono
    if twins is None:
        twins = load_twins_map(cfg.paths.oma_root)

    # 2. Fleet skip list (objective defects only) & progressive attempt cooldown
    attempt_idx = load_attempt_notes_index(cfg)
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
        att_ent = attempt_idx.get(pid)
        if att_ent and att_ent.get("active_cooldown") and not _has_open_helper_rescue(cfg, pid):
            rem_min = max(1, int(round((float(att_ent["cooldown_until_epoch"]) - time.time()) / 60.0)))
            last_note = str((att_ent.get("notes") or [{}])[-1].get("note") or "").strip()
            return ClaimResult(
                False,
                RC_SKIP_LISTED,
                f"ATTEMPT_COOLDOWN: {pid} has {att_ent['attempts']} prior attempt(s); cooling down for {rem_min}m "
                f"(last note: {last_note[:160]}; pass --force-skip to resume with a new tactic).",
            )

    # 3. Depth spam & non-math / optional operator-configured exclusions
    cfg_block_depth = int(cfg.data.get("discovery", {}).get("block_depth_gte", 4))
    depth_pol = _load_active_depth_policy(cfg)
    eff_block_depth = (
        max(2, int(depth_pol["max_depth"]) + 1)
        if depth_pol["updated_by"] != "default"
        else cfg_block_depth
    )
    depth = reduction_depth(pid)
    if depth >= eff_block_depth and not allow_deep:
        near_closer_ok = (
            bool(depth_pol["allow_deep_closers"])
            and depth <= int(depth_pol["deep_closer_max_depth"])
            and _is_near_closure_target(cfg, pid, max_open=int(depth_pol["deep_closer_max_open"]))
        )
        if not near_closer_ok:
            return ClaimResult(
                False,
                RC_DEEP_SPAM_BLOCKED,
                f"DEEP_SPAM_BLOCK: {pid} has reduction depth={depth} (>= {eff_block_depth}). "
                "Peeling easy leaves off deep chains earns 0 realized points unless the entire root closes "
                "(pass --allow-deep only when closing the remaining tree).",
            )

    low_pid = pid.lower()
    if not allow_tier3 and any(kw in low_pid for kw in NON_MATH_KEYWORDS):
        return ClaimResult(
            False,
            RC_TIER3_BLOCKED,
            f"TIER3_BLOCK: {pid} matches non-math filter list (pass --allow-tier3 to override).",
        )
    if not allow_tier3:
        disc_cfg = cfg.data.get("discovery") if isinstance(cfg.data, dict) else {}
        extra_excl = disc_cfg.get("exclude_keywords") if isinstance(disc_cfg, dict) else None
        if isinstance(extra_excl, list):
            for raw_kw in extra_excl:
                kw = str(raw_kw or "").strip().lower()
                if kw and kw in low_pid:
                    return ClaimResult(
                        False,
                        RC_TIER3_BLOCKED,
                        f"TIER3_BLOCK: {pid} matches configured discovery.exclude_keywords ({kw!r}; pass --allow-tier3 to override).",
                    )

    # 4. Pre-lock active-lock collision checks
    if active is None:
        active = list_active_locks(cfg)
    conflict = _check_active_lock_conflicts(cfg, w, pid, active, allow_overlap=allow_overlap, twins_map=twins)
    if conflict is not None:
        return conflict

    # 5. Pre-lock sibling batch/handoff check (reusing snapshot from prune when available)
    if batch_idx is None:
        batch_idx = load_sibling_batch_index(cfg, skip_index=skip_index, twins_map=twins)
    sib_hit = find_sibling_batch_hit(cfg, pid, batch_index=batch_idx, twins_map=twins)
    if sib_hit:
        return ClaimResult(False, RC_SIBLING_DUPLICATE, f"SIBLING_DUPLICATE: {pid} already in {sib_hit}.")

    # 6. Remote / local upstream check
    claim_meta: dict[str, Any] = {}
    if not skip_remote_check:
        try:
            taken = check_remote_taken(cfg, pid, twins_map=twins, meta_out=claim_meta)
        except TypeError:
            taken = check_remote_taken(cfg, pid, twins_map=twins)
        if taken:
            return ClaimResult(False, RC_ALREADY_TAKEN_REMOTE, f"ALREADY_TAKEN: {pid} — {taken}.")

    # 7. Atomic OS-level O_CREAT | O_EXCL lock acquisition with immutable claimed_ns, nonce, and fsync
    _, lock_path = _claim_lock_path(cfg, pid)
    my_claimed_ns = time.time_ns()
    my_nonce = secrets.token_hex(8)
    payload = (
        json.dumps(
            {
                "problem": pid,
                "solver": w,
                "claimed_utc": utc_now_iso(),
                "claimed_ns": my_claimed_ns,
                "nonce": my_nonce,
                "pid": os.getpid(),
            },
            separators=(",", ":"),
        )
        + "\n"
    )
    my_ino: int | None = None

    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            try:
                my_ino = os.fstat(fd).st_ino
            except OSError:
                my_ino = None
            _write_all_fd(fd, payload.encode("utf-8"))
            try:
                os.fsync(fd)
            except OSError:
                pass
            _fsync_dir_posix(lock_path.parent)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            _unlink_own_claim_lock(lock_path, expected_ino=my_ino, expected_nonce="")
            raise
        else:
            os.close(fd)
    except FileExistsError:
        owner_status, owner, _ = _safe_read_lock_owner(lock_path)
        if owner_status == "ok" and owner == w:
            try:
                os.utime(lock_path, None)
            except FileNotFoundError:
                return ClaimResult(
                    False,
                    RC_ALREADY_CLAIMED,
                    f"LOCK_VANISHED: {pid} lock disappeared during renewal. Retry.",
                )
            except OSError:
                return ClaimResult(
                    False,
                    RC_ALREADY_CLAIMED,
                    f"LOCK_ERROR: {pid} lock could not be renewed. Retry.",
                )
            log_event(cfg, w, "claim_renew", problem=pid)
            _warn_skipped_siblings(cfg, pid, skip_index=skip_index)
            prior_notes = get_problem_attempt_notes(cfg, pid, attempt_index=attempt_idx, max_notes=3)
            if prior_notes:
                snips = "; ".join(
                    f"[{n.get('problem', pid)} by {n.get('solver', '?')}] {str(n.get('note') or '')[:140]}"
                    for n in prior_notes
                )
                print(f"[prior-notes] {len(prior_notes)} prior attempt note(s): {snips}", file=sys.stderr)
            return ClaimResult(True, RC_OK, f"RENEWED: {pid} (already held by worker '{w}')", lock_path)
        label = owner if owner_status == "ok" else (owner_status if owner_status in ("corrupt", "missing") else "unknown")
        return ClaimResult(
            False,
            RC_ALREADY_CLAIMED,
            f"ALREADY_CLAIMED: {pid} is locked by worker '{label}'. Pick another target.",
        )

    # 8. Post-lock TOCTOU validation (pause/cooldown flags, concurrent active locks, and active sibling batches)
    post_pause = pause_reason(cfg)
    if post_pause:
        _unlink_own_claim_lock(lock_path, expected_ino=my_ino, expected_nonce=my_nonce)
        return ClaimResult(False, RC_PAUSED, f"PAUSED: {post_pause}. Do not claim new work while paused.")
    post_ext = read_external_blocker(cfg)
    if post_ext:
        _unlink_own_claim_lock(lock_path, expected_ino=my_ino, expected_nonce=my_nonce)
        return ClaimResult(
            False,
            RC_PAUSED,
            f"BLOCKED_EXTERNAL: {post_ext}. Do not claim new work while external blocker is active.",
        )
    post_cd = is_worker_cooling_down(cfg, w)
    if post_cd:
        _unlink_own_claim_lock(lock_path, expected_ino=my_ino, expected_nonce=my_nonce)
        return ClaimResult(
            False,
            RC_PAUSED,
            f"COOLDOWN: worker '{w}' is cooling down until {post_cd.get('until_utc') or post_cd.get('until_epoch')} "
            f"({post_cd.get('reason') or 'quota'}).",
        )

    post_conflict = _check_active_lock_conflicts(
        cfg,
        w,
        pid,
        list_active_locks(cfg),
        allow_overlap=allow_overlap,
        twins_map=twins,
        self_claimed_ns=my_claimed_ns,
    )
    if post_conflict is not None:
        _unlink_own_claim_lock(lock_path, expected_ino=my_ino, expected_nonce=my_nonce)
        return post_conflict

    sib_after = find_sibling_batch_hit(cfg, pid, twins_map=twins, active_only=True)
    if sib_after:
        _unlink_own_claim_lock(lock_path, expected_ino=my_ino, expected_nonce=my_nonce)
        return ClaimResult(False, RC_SIBLING_DUPLICATE, f"SIBLING_DUPLICATE (TOCTOU guard): {pid} in {sib_after}.")

    log_event(cfg, w, "claim", problem=pid, depth=depth)
    _warn_skipped_siblings(cfg, pid, skip_index=skip_index)
    prior_notes = get_problem_attempt_notes(cfg, pid, attempt_index=attempt_idx, max_notes=3)
    if prior_notes:
        snips = "; ".join(
            f"[{n.get('problem', pid)} by {n.get('solver', '?')}] {str(n.get('note') or '')[:140]}"
            for n in prior_notes
        )
        print(f"[prior-notes] {len(prior_notes)} prior attempt note(s): {snips}", file=sys.stderr)
    meta_parts: list[str] = [f"depth={depth}"]
    if isinstance(claim_meta.get("points"), (int, float)) and not isinstance(claim_meta.get("points"), bool):
        meta_parts.append(f"pts={claim_meta['points']}")
    if isinstance(claim_meta.get("liveAgents"), int) and not isinstance(claim_meta.get("liveAgents"), bool):
        meta_parts.append(f"liveAgents={claim_meta['liveAgents']}")
    return ClaimResult(True, RC_OK, f"CLAIMED: {pid} by worker '{w}' ({', '.join(meta_parts)})", lock_path)


def renew_problem(cfg: FleetConfig, worker: str, problem_id: str, *, force: bool = False) -> ClaimResult:
    w = normalize_worker_id(worker, allow_empty=False)
    pid, lock_path = _claim_lock_path(cfg, problem_id)
    surface_unread_notices(cfg, w)
    if not lock_path.is_file():
        return ClaimResult(False, 1, f"NOT_FOUND: no active lock for {pid}")
    if not force:
        owner_status, owner, owner_raw = _safe_read_lock_owner(lock_path)
        if owner_status == "missing":
            return ClaimResult(False, 1, f"NOT_FOUND: no active lock for {pid}")
        if owner_status == "corrupt":
            return ClaimResult(
                False,
                RC_ALREADY_CLAIMED,
                f"OWNERSHIP_ERROR: {pid} has corrupt lock owner {owner_raw!r} (pass --force to override).",
            )
        if owner_status == "unreadable":
            return ClaimResult(
                False,
                RC_ALREADY_CLAIMED,
                f"OWNERSHIP_ERROR: {pid} lock metadata is unreadable (pass --force to override).",
            )
        if owner_status == "ok" and owner != w:
            return ClaimResult(
                False,
                RC_ALREADY_CLAIMED,
                f"OWNERSHIP_ERROR: {pid} is owned by worker '{owner}', not '{w}' (pass --force to override).",
            )
    try:
        os.utime(lock_path, None)
    except FileNotFoundError:
        return ClaimResult(False, 1, f"NOT_FOUND: no active lock for {pid}")
    except OSError as exc:
        return ClaimResult(False, RC_ALREADY_CLAIMED, f"LOCK_ERROR: failed to renew {pid}: {exc}")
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


def _draft_extends_checkpoint(draft: bytes, saved: bytes) -> bool:
    """Return True if `saved` extends `draft` directly or inserts lemmas inside its closing namespace."""
    if saved.startswith(draft):
        return True
    body, _, closing = draft.rstrip(b"\r\n").rpartition(b"\n")
    if not body or not re.fullmatch(rb"end [A-Za-z_][A-Za-z0-9_']*", closing):
        return False
    opening = b"namespace " + closing[4:]
    return (
        opening in body.splitlines()
        and saved.startswith(body + b"\n")
        and saved.rstrip(b"\r\n").endswith(b"\n" + closing)
    )


def _archive_released_proof_draft(cfg: FleetConfig, worker: str, pid: str) -> Path | None:
    """Move an untracked skeleton or open-rescue checkpoint draft out of `proofs/` into worker `scratch/`."""
    w = normalize_worker_id(worker, allow_empty=False)
    clean_pid = validate_problem_id(pid)
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return None
    try:
        lock_path = ensure_contained_path(claims_dir / f"{clean_pid}.lock", claims_dir, allow_missing=True)
    except ValueError:
        return None
    if lock_path.exists() or is_link_or_junction(lock_path):
        return None

    w_base = cfg.paths.worker_base(w)
    w_oma = cfg.paths.worker_oma(w)
    proofs_dir = w_oma / "proofs"
    if (
        is_link_or_junction(w_base)
        or is_link_or_junction(w_oma)
        or is_link_or_junction(proofs_dir)
        or not proofs_dir.is_dir()
    ):
        return None
    try:
        draft = ensure_contained_path(proofs_dir / f"{clean_pid}.lean", proofs_dir, allow_missing=True)
    except ValueError:
        return None
    if is_link_or_junction(draft):
        return None
    try:
        st = os.lstat(draft)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    try:
        draft = ensure_contained_path(draft, proofs_dir, require_file=True)
    except ValueError:
        return None

    git_bin = cfg.tool_bin("git_bin", ("git",))
    if not git_bin:
        return None
    try:
        res = subprocess.run(
            [git_bin, "status", "--porcelain=v1", "--untracked-files=all", "--", f"proofs/{clean_pid}.lean"],
            cwd=w_oma,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
            **hidden_subprocess_kwargs(),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0 or res.stdout.strip() != f"?? proofs/{clean_pid}.lean":
        return None

    try:
        data = draft.read_bytes()
    except OSError:
        return None

    if _SKELETON_DRAFT_RE.fullmatch(data):
        kind = "skeleton"
    elif data and not _SOLUTION_OR_DISPROOF_BYTES_RE.search(data):
        rescue_dir = cfg.paths.rescue_dir
        if is_link_or_junction(rescue_dir) or not rescue_dir.is_dir():
            return None
        try:
            rescue_json = ensure_contained_path(rescue_dir / f"{clean_pid}.json", rescue_dir, allow_missing=True)
            rescue_lean = ensure_contained_path(rescue_dir / f"{clean_pid}.lean", rescue_dir, allow_missing=True)
        except ValueError:
            return None
        if is_link_or_junction(rescue_json) or is_link_or_junction(rescue_lean):
            return None
        try:
            rj_st = os.lstat(rescue_json)
            rl_st = os.lstat(rescue_lean)
        except OSError:
            return None
        if not (stat.S_ISREG(rj_st.st_mode) and stat.S_ISREG(rl_st.st_mode)):
            return None
        try:
            r_obj = json.loads(rescue_json.read_text(encoding="utf-8"), parse_constant=reject_json_constant)
            r_bytes = rescue_lean.read_bytes()
        except (OSError, UnicodeDecodeError, ValueError, TypeError):
            return None
        own_open = (
            isinstance(r_obj, dict)
            and (r_obj.get("status"), r_obj.get("source_worker"), r_obj.get("problem_id")) == ("open", w, clean_pid)
            and _draft_extends_checkpoint(data, r_bytes)
        )
        borrowed_claimed = (
            isinstance(r_obj, dict)
            and (r_obj.get("status"), r_obj.get("claimed_by"), r_obj.get("problem_id")) == ("claimed", w, clean_pid)
            and r_bytes == data
        )
        if own_open or borrowed_claimed:
            kind = "checkpoint"
        else:
            return None
    else:
        return None

    scratch_dir = cfg.paths.worker_scratch(w)
    if is_link_or_junction(scratch_dir):
        return None
    try:
        scratch_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    if is_link_or_junction(scratch_dir):
        return None
    try:
        dest = ensure_contained_path(scratch_dir / f"{clean_pid}.{kind}.txt", scratch_dir, allow_missing=True)
    except ValueError:
        return None
    if dest.exists() or is_link_or_junction(dest):
        chosen: Path | None = None
        for idx in range(10):
            suffix = "" if idx == 0 else f"_{idx}"
            cand_name = f"{clean_pid}.{kind}.{st.st_mtime_ns}{suffix}.txt"
            try:
                cand = ensure_contained_path(scratch_dir / cand_name, scratch_dir, allow_missing=True)
            except ValueError:
                return None
            if not cand.exists() and not is_link_or_junction(cand):
                chosen = cand
                break
        if chosen is None:
            return None
        dest = chosen
    if lock_path.exists() or is_link_or_junction(lock_path):
        return None
    if is_link_or_junction(draft):
        return None
    try:
        if not stat.S_ISREG(os.lstat(draft).st_mode) or draft.read_bytes() != data:
            return None
        draft.rename(dest)
        return dest
    except OSError:
        return None


def release_problem(
    cfg: FleetConfig,
    worker: str,
    problem_id: str,
    reason: str = "",
    *,
    force: bool = False,
    allow_transient: bool = False,
) -> ClaimResult:
    w = normalize_worker_id(worker, allow_empty=False)
    pid, lock_path = _claim_lock_path(cfg, problem_id)
    surface_unread_notices(cfg, w)

    # Verify lock ownership before adding skips or unlinking another worker's active or fresh ownerless lock
    owner_st: os.stat_result | None = None
    if lock_path.is_file() and not force:
        try:
            owner_st = os.lstat(lock_path)
        except OSError:
            owner_st = None
        if owner_st is not None:
            owner_status, owner, owner_raw = _safe_read_lock_owner(lock_path)
            if owner_status == "corrupt":
                return ClaimResult(
                    False,
                    RC_ALREADY_CLAIMED,
                    f"OWNERSHIP_ERROR: refusing to release {pid} with corrupt lock owner {owner_raw!r} (caller='{w}'; pass --force to override).",
                )
            if owner_status == "ok" and owner != w:
                return ClaimResult(
                    False,
                    RC_ALREADY_CLAIMED,
                    f"OWNERSHIP_ERROR: refusing to release {pid} owned by worker '{owner}' (caller='{w}'; pass --force to override).",
                )
            if owner_status in ("ownerless", "unreadable") and w != "overseer" and (time.time() - owner_st.st_mtime) <= 15.0:
                return ClaimResult(
                    False,
                    RC_ALREADY_CLAIMED,
                    f"OWNERSHIP_ERROR: refusing to release fresh ownerless lock {pid} (caller='{w}'; pass --force to override).",
                )

    # Persist outcome BEFORE unlinking lock or running network lease release (crash-safe!)
    skip_added = False
    raced_logged = False
    attempt_note_info: dict[str, Any] | None = None
    skip_transient_pat: str | None = None
    if reason:
        skip_transient_pat = None if allow_transient else match_transient_skip_reason(cfg, reason)
        if skip_transient_pat is not None:
            pass
        elif not allow_transient and _OPEN_PR_RACED_RE.search(reason) and not is_objective_permanent_skip_reason(reason):
            add_raced_cache(cfg, pid, reason, permanent=False)
            raced_logged = True
        elif allow_transient or is_objective_permanent_skip_reason(reason):
            skip_added = add_fleet_skip(cfg, pid, w, reason, allow_transient=allow_transient)
        else:
            attempt_note_info = add_attempt_note(cfg, pid, w, reason)

    removed = False
    unlink_error = ""
    if lock_path.is_file() and not is_link_or_junction(lock_path):
        can_unlink = force
        if not can_unlink:
            try:
                cur_st = os.lstat(lock_path)
                if is_link_or_junction(lock_path):
                    can_unlink = False
                elif owner_st is not None and cur_st.st_ino != owner_st.st_ino:
                    can_unlink = False
                else:
                    cur_status, cur_owner, _ = _safe_read_lock_owner(lock_path)
                    if cur_status == "ok":
                        can_unlink = cur_owner == w
                    elif cur_status == "ownerless":
                        can_unlink = (w == "overseer") or ((time.time() - cur_st.st_mtime) > 15.0)
                    else:
                        can_unlink = False
            except OSError:
                can_unlink = False
        if can_unlink:
            for attempt in range(6):
                try:
                    lock_path.unlink(missing_ok=True)
                    _fsync_dir_posix(lock_path.parent)
                    removed = True
                    unlink_error = ""
                    break
                except OSError as exc:
                    unlink_error = str(exc) or type(exc).__name__
                    if not lock_path.exists():
                        removed = True
                        unlink_error = ""
                        break
                    if attempt < 5:
                        time.sleep(0.05 * (attempt + 1))

    try:
        _archive_released_proof_draft(cfg, w, pid)
    except Exception:
        pass

    try:
        rescue_dir = cfg.paths.rescue_dir
        if not is_link_or_junction(rescue_dir) and rescue_dir.is_dir():
            r_meta = ensure_contained_path(rescue_dir / f"{pid}.json", rescue_dir, allow_missing=True)
            if r_meta.is_file() and not is_link_or_junction(r_meta):
                r_obj = json.loads(r_meta.read_text(encoding="utf-8"), parse_constant=reject_json_constant)
                if isinstance(r_obj, dict) and r_obj.get("status") == "claimed" and r_obj.get("claimed_by") == w:
                    from . import rescue as rescue_mod

                    rescue_mod.release_rescue_claim(cfg, pid, worker=w)
    except Exception:
        pass

    _release_worker_desk_lease(cfg, w, pid, reason=reason)
    log_event(cfg, w, "claim_release", problem=pid, reason=reason)
    suffix = ""
    if reason:
        if skip_added:
            suffix = f" [logged skip: {reason}]"
        elif raced_logged:
            suffix = f" [logged raced TTL: {reason}]"
        elif attempt_note_info and attempt_note_info.get("ok"):
            cd_h = round(float(attempt_note_info.get("cooldown_sec") or 0.0) / 3600.0, 1)
            suffix = f" [logged attempt note #{attempt_note_info['attempt']}; cooldown {cd_h:g}h: {reason}]"
        elif skip_transient_pat is not None:
            suffix = f" [transient reason not added to skip list: {reason}]"
    if unlink_error and lock_path.exists():
        return ClaimResult(
            False,
            1,
            f"RELEASE_ERROR: could not remove lock {pid} (worker '{w}'): {unlink_error}{suffix}",
        )
    msg = f"RELEASED: {pid} (worker '{w}')" if removed else f"RELEASED (no lock existed): {pid}"
    return ClaimResult(True, RC_OK, msg + suffix)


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
        obj = json.loads(path.read_text(encoding="utf-8", errors="replace"), parse_constant=reject_json_constant)
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    until_epoch = _safe_finite_float(obj.get("until_epoch"))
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
    cd_path = ensure_contained_path(
        cfg.paths.cooldowns_dir / (f"worker_{w}.json" if w else f"pool_{p}.json"),
        cfg.paths.cooldowns_dir,
        allow_missing=True,
    )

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
            if not isinstance(lock_path, Path):
                continue
            expected_ino_raw = item.get("ino")
            expected_ino = expected_ino_raw if isinstance(expected_ino_raw, int) and not isinstance(expected_ino_raw, bool) else None
            expected_mtime_raw = item.get("mtime_ns")
            expected_mtime_ns = (
                expected_mtime_raw if isinstance(expected_mtime_raw, int) and not isinstance(expected_mtime_raw, bool) else None
            )
            expected_nonce = str(item.get("nonce") or "")
            if not _unlink_own_claim_lock(
                lock_path,
                expected_ino=expected_ino,
                expected_nonce=expected_nonce,
                expected_mtime_ns=expected_mtime_ns,
                expected_solver=lock_solver,
            ):
                continue
            try:
                _release_worker_desk_lease(cfg, lock_solver, lock_pid, reason="other")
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

        try:
            st_pre = os.lstat(fp)
        except OSError:
            continue
        if is_link_or_junction(fp):
            continue
        rec = _read_cooldown_record(fp)
        if rec is None:
            continue
        until_epoch = float(rec["until_epoch"])

        if until_epoch <= now:
            if prune_expired:
                unlinked = False
                try:
                    st_post = os.lstat(fp)
                    if (
                        not is_link_or_junction(fp)
                        and st_post.st_ino == st_pre.st_ino
                        and st_post.st_mtime_ns == st_pre.st_mtime_ns
                    ):
                        fp.unlink(missing_ok=True)
                        unlinked = True
                except OSError:
                    unlinked = False
                if unlinked:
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
                fresh = _read_cooldown_record(fp)
                if fresh is not None and float(fresh["until_epoch"]) > now:
                    rec = fresh
                    until_epoch = float(rec["until_epoch"])
                else:
                    continue
            else:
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
