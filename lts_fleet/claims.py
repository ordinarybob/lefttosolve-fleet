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
    check_cached_reported_root,
    check_reported_solved_elsewhere,
    classify_problem_meta_block,
    download_file,
    download_files_batch,
    fetch_problem_meta,
    probe_raw_file_exists,
    query_desk_taken,
    query_pending_earliest_status,
    read_api_backoff_until,
    record_reported_root_state,
    release_desk_lease,
)
from .lean_syntax import mask_lean_string_literals, strip_lean_comments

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

_STRUCTURED_DEFECT_PREFIX_RE = re.compile(
    r"(?:^|[\s;:|,])defect\s*:\s*"
    r"(?:false|sorryax|oom|mis-?stat\w*|unfaithful|wrong[_\s]def\w*|untypable|"
    r"statement[_\s]bug|undecidable|zfc[_\s-]*independent|counterexample|cex|refuted|"
    r"already[_\s](?:solved|merged|refuted))\b",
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
_CLAUSE_NEG_PREFIX_RE = re.compile(
    r"\b(?:no|not|never|none|zero|without|free\s+of|avoid(?:ed|ing)?|ruled\s+out|"
    r"cannot|can't|couldn't|didn't|don't|doesn't|isn't|aren't|wasn't|weren't|"
    r"failed(?:\s+to)?|unable\s+to|unlikely(?:\s+to)?|neither|nor|if|whether|maybe|perhaps|"
    r"check(?:ed|ing)?(?:\s+for)?|search(?:ed|ing)?(?:\s+for)?|test(?:ed|ing)?(?:\s+for)?|"
    r"verify(?:ing)?|verified\s+no|un-?)\b",
    re.I,
)
_SCRIPT_OOM_CONTEXT_RE = re.compile(
    r"\b(?:python|script|search|solver|brute[- ]?force|enumeration|subprocess|helper|agent|node|browser|wsl|docker)\b",
    re.I,
)
_LEAN_OOM_CONTEXT_RE = re.compile(r"\b(?:lean|kernel|lake|elaborat\w*|typecheck\w*|16\s*g)\b", re.I)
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
    r"\b(?:no|not|never|cannot|can't|couldn't|didn't|don't|failed|ruled\s+out|free\s+of|"
    r"without|any|needs?|must|would|if|maybe|whether|searching|check(?:ed|ing)?|zero|for\s+a|avoid(?:ed|ing)?)\b",
    re.I,
)
_DEAD_TREE_WORD_RE = re.compile(r"\bdead\s+tree\b", re.I)
_OPEN_PR_RACED_RE = re.compile(
    r"\b(?:existing\s+open\b.*\bpr\b|confirmed\s+open\s+pr|open\s+(?:github\s+)?(?:pr|pull)\b)",
    re.I,
)
_DEAD_TREE_REASON_RE = re.compile(
    r"(?<!not\s)(?<!not\s\s)(?<!no\s)(?<!never\s)(?<!isn't\s)(?<!aren't\s)"
    r"\bdead\s+tree\b[\s\S]{0,120}(?<!no\s)(?<!not\s)(?<!zero\s)(?<!without\s)"
    r"(?:\bsorryax\w*|\b(?:false|disprov\w*|counterexample|cex|mis-?stat\w*|unfaithful|undecidable|oom|out\s+of\s+memory|kernel\s+infeasible|zfc[-\s]+independent)\b)"
    r"|(?<!no\s)(?<!not\s)(?<!zero\s)(?<!without\s)"
    r"(?:\bsorryax\w*|\b(?:false|disprov\w*|counterexample|cex|mis-?stat\w*|unfaithful|undecidable|oom|out\s+of\s+memory|kernel\s+infeasible|zfc[-\s]+independent)\b)"
    r"[\s\S]{0,80}(?<!not\s)(?<!no\s)(?<!never\s)\bdead\s+tree\b",
    re.I,
)
ATTEMPT_COOLDOWN_TIERS_SEC: tuple[float, ...] = (7200.0, 21600.0, 86400.0)
_ADVISORY_CRITIC_BREAKS_AT: frozenset[str] = frozenset(
    {
        "critic_dead_end_or_suspect_h",
        "critic_stale_setup_noise",
    }
)
_STRUCTURED_BREAKS_AT_RE = re.compile(
    r"(?:^|[;|\n.,])\s*breaks[_\s-]*at\s*:\s*(.*?)(?=(?:[;|\n.,]\s*(?:breaks[_\s-]*at|salvage)\s*:)|[;|\n]|$)",
    re.I | re.S,
)
_STRUCTURED_SALVAGE_RE = re.compile(
    r"(?:^|[;|\n.,])\s*salvage\s*:\s*(.*?)(?=(?:[;|\n.,]\s*(?:breaks[_\s-]*at|salvage)\s*:)|[;|\n]|$)",
    re.I | re.S,
)
_MAX_NOTE_BYTES = 2048
_MAX_BREAKS_AT_BYTES = 512
_MAX_SALVAGE_BYTES = 1024
_NON_LLM_COOLDOWN_REASON_RE = re.compile(
    r"\b(?:github|lefttosolve|site|desk|upstream|cloudflare|ssh|tunnel|git|disk|network|"
    r"dns|tls|ssl|cert|scheduler|oom)\b|"
    r"\blean\s+(?:compile|build|error|timeout|oom|kernel|crash|hang)\b|"
    r"\b(?:compile|build|kernel)\s+(?:error|timeout|failure|oom)\b|"
    r"\b(?:http[/\s-]*(?:\d\.\d\s+)?)?(?:429|502|503|504)\b|"
    r"\brate[\s_-]*limit(?:ed|ing)?\b",
    re.I,
)
_LLM_QUOTA_CONTEXT_RE = re.compile(
    r"(?:^|[_\s\-:/])(?:llm|model|api\s*quota|quota\w*|token\w*|anthropic|claude|openai|codex|gpt|gemini|grok|xai|billing|credits?|usage\s+limit|plan\s+limit)(?:$|[_\s\-:/])",
    re.I,
)
_LEASE_BACKOFF_TIERS_SEC: tuple[float, ...] = (300.0, 900.0, 3600.0)
_LEASE_BACKOFF_FILENAME = ".lease_release_backoff.json"
_MAX_COOLDOWN_FUTURE_SEC = 604800.0
_MAX_NOTE_SCAN_SUBSTR_SKIP = True
_LS_TREE_ROOT_CACHE_LOCK = threading.Lock()
_LS_TREE_ROOT_CACHE: dict[tuple[str, str, str], tuple[float, dict[str, set[str]], dict[str, set[str]]]] = {}
_LS_TREE_ROOT_CACHE_MAX_ENTRIES = 2
_LS_TREE_ROOT_SCOPED_CACHE: dict[
    tuple[str, str],
    tuple[str, dict[str, tuple[float, frozenset[str], frozenset[str]]]],
] = {}
_LS_TREE_ROOT_SCOPED_MAX_ROOTS = 128
_LS_TREE_ROOT_SCOPED_MAX_SCOPES = 4
_LS_TREE_ROOT_CACHE_TTL_SEC = 30.0
_TWINS_WARNED_SIG: set[tuple[str, int, int]] = set()
_TWINS_WARN_LOCK = threading.Lock()
_CLAIM_HYP_DEF_RE = re.compile(
    r"^[ \t]*(?:@\[[^\]]*\]\s*)*"
    r"(?:(?:private|protected|noncomputable|local|scoped)\s+)*"
    r"(?:def|abbrev)\s+(H[1-9]\d*)\s*:\s*Prop\s*:=",
    re.M,
)
_ANY_HYP_DECL_RE = re.compile(
    r"^[ \t]*"
    r"(?:@\[[^\]]*\]\s*"
    r"|(?:set_option\s+\S+\s+(?:\"[^\"]*\"|[^\s\"]+)\s+in|private|protected|public|meta|noncomputable|local|scoped|partial|unsafe)\s+)*"
    r"(?:def|abbrev|theorem|lemma|axiom|opaque|inductive|structure|class|coinductive)\s+(H\d+)(?![A-Za-z0-9_'])",
    re.M,
)
_TOP_DECL_BOUNDARY_RE = re.compile(
    r"^(?:@\[[^\]]*\]\s*)*"
    r"(?:(?:private|protected|noncomputable|partial|unsafe|scoped|local)\s+)*"
    r"(?:def|theorem|lemma|abbrev|structure|class|inductive|instance|axiom|example|"
    r"end|namespace|section|open|variable|universe|set_option|#)\b",
    re.M,
)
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
_SOLVED_RESCUE_REASON_RE = re.compile(r"already (?:solved|merged|proved)|on main|transitively solved", re.I)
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
    """Best-effort auto-resolution for a matching rescue bundle (logs unexpected errors)."""
    try:
        clean = clean_problem_id(problem_id)
        if not clean:
            return
        from .rescue import resolve_rescue_bundle

        resolve_rescue_bundle(cfg, clean, status=status, worker=worker)
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"[:200]
        print(f"[warn] rescue resolve failed for {problem_id}: {err}", file=sys.stderr)
        try:
            log_event(
                cfg,
                worker or "fleet",
                "rescue_resolve_failed",
                touch_hb=False,
                problem_id=clean_problem_id(problem_id),
                status=status,
                error=err,
            )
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


def is_filtered_target_name(
    pid: str,
    *,
    cfg: FleetConfig | None = None,
    harness: str = "",
    model: str = "default",
) -> bool:
    """Return True only when `pid` is blocked by an active scoped safety trigger for `(harness, model)`."""
    if cfg is None or not str(harness or "").strip():
        return False
    from .safety_triggers import find_safety_trigger_block

    return find_safety_trigger_block(cfg, pid, harness=harness, model=model or "default") is not None


def matches_exclude_keywords(cfg: FleetConfig, problem_id: str) -> str | None:
    """Return the matching configured `discovery.exclude_keywords` entry (lowercase), or None."""
    low_pid = clean_problem_id(problem_id).lower()
    if not low_pid:
        return None
    disc_cfg = cfg.data.get("discovery") if isinstance(cfg.data, dict) else {}
    extra_excl = disc_cfg.get("exclude_keywords") if isinstance(disc_cfg, dict) else None
    if not isinstance(extra_excl, list):
        return None
    for raw_kw in extra_excl:
        if not isinstance(raw_kw, str):
            continue
        kw = raw_kw.strip().lower()
        if kw and kw in low_pid:
            return kw
    return None


def validate_cooldown_reason(reason: str) -> str | None:
    """Return error message if `reason` describes a non-LLM infra/site failure, else None."""
    txt = (reason or "").strip()
    if not txt:
        return None
    if not _NON_LLM_COOLDOWN_REASON_RE.search(txt):
        return None
    if _LLM_QUOTA_CONTEXT_RE.search(txt) and not re.search(
        r"\b(?:github|lefttosolve|site|desk|upstream|cloudflare|ssh|tunnel|git|disk|network|dns|tls|ssl|cert|scheduler|oom)\b",
        txt,
        re.I,
    ):
        return None
    return (
        f"Refusing worker cooldown for non-LLM reason {txt!r}. "
        "Reserve cooldowns strictly for LLM quota, rate-limit, billing, or auth exhaustion."
    )


def _clause_bounds(text: str, pos: int) -> tuple[int, int]:
    start = 0
    for sep in (";", ".", "!", "\n", "|"):
        idx = text.rfind(sep, 0, pos)
        if idx >= 0 and idx + 1 > start:
            start = idx + 1
    end = len(text)
    for sep in (";", ".", "!", "\n", "|", "?"):
        idx = text.find(sep, pos)
        if idx >= 0 and idx < end:
            end = idx + (1 if sep == "?" else 0)
    return start, end


def _is_clause_negated_or_question(text: str, match_start: int, match_end: int, *, neg_re: re.Pattern[str] = _CLAUSE_NEG_PREFIX_RE) -> bool:
    c_start, c_end = _clause_bounds(text, match_start)
    clause = text[c_start:c_end]
    if "?" in clause:
        return True
    prefix = text[c_start:match_start]
    if neg_re.search(prefix):
        return True
    return False


def _is_open_pr_raced_reason(reason: str) -> bool:
    txt = (reason or "").strip()
    if not txt:
        return False
    for m in _OPEN_PR_RACED_RE.finditer(txt):
        if not _is_clause_negated_or_question(txt, m.start(), m.end()):
            return True
    return False


def is_objective_permanent_skip_reason(reason: str) -> bool:
    """Return True only when `reason` reports an objective logical, soundness, or feasibility defect."""
    txt = (reason or "").strip()
    if not txt:
        return False
    if _STRUCTURED_DEFECT_PREFIX_RE.search(txt):
        return True
    for m in _ALWAYS_OBJECTIVE_DEFECT_RE.finditer(txt):
        if _is_clause_negated_or_question(txt, m.start(), m.end()):
            continue
        matched = m.group(0).lower()
        if matched in ("oom", "out of memory"):
            c_start, c_end = _clause_bounds(txt, m.start())
            clause = txt[c_start:c_end]
            if _SCRIPT_OOM_CONTEXT_RE.search(clause) and not _LEAN_OOM_CONTEXT_RE.search(clause):
                continue
        return True
    for m in _VERDICT_FALSE_RE.finditer(txt):
        if not _is_clause_negated_or_question(txt, m.start(), m.end()):
            return True
    for m in _POS_CEX_RE.finditer(txt):
        if not _is_clause_negated_or_question(txt, m.start(), m.end(), neg_re=_NEG_CEX_PREFIX_RE):
            return True
    return False


def _is_dead_tree_reason(reason: str) -> bool:
    txt = reason or ""
    if not is_objective_permanent_skip_reason(txt):
        return False
    for m in _DEAD_TREE_WORD_RE.finditer(txt):
        if not _is_clause_negated_or_question(txt, m.start(), m.end()):
            return True
    return False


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
    """Read trimmed 1-line summary from `claims/BLOCKED_EXTERNAL.flag` if present (fail closed on OSError)."""
    flag = cfg.paths.blocked_external_flag
    try:
        if not flag.is_file():
            return None
        raw = flag.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return None
    except OSError:
        return flag.name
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


def _warn_twins_once(twins_path: Path, message: str) -> None:
    try:
        st = os.stat(twins_path)
        sig = (str(twins_path), int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        sig = (str(twins_path), 0, 0)
    with _TWINS_WARN_LOCK:
        if sig in _TWINS_WARNED_SIG:
            return
        if len(_TWINS_WARNED_SIG) >= 64:
            _TWINS_WARNED_SIG.clear()
        _TWINS_WARNED_SIG.add(sig)
    print(f"[warn] twins.json: {message}", file=sys.stderr)


def load_twins_map(oma_root: Path) -> dict[str, set[str]]:
    twins_path = oma_root / "data" / "twins.json"
    out: dict[str, set[str]] = {}
    if not twins_path.is_file():
        return out
    try:
        obj = json.loads(twins_path.read_text(encoding="utf-8"), parse_constant=reject_json_constant)
    except Exception as exc:
        _warn_twins_once(twins_path, f"failed to parse {twins_path}: {exc}")
        return out
    if not isinstance(obj, dict):
        _warn_twins_once(twins_path, f"expected JSON object in {twins_path}")
        return out
    pairs = obj.get("pairs", [])
    if not isinstance(pairs, list):
        _warn_twins_once(twins_path, f"expected list 'pairs' in {twins_path}")
        return out
    for pair in pairs:
        if not isinstance(pair, list) or len(pair) < 2:
            continue
        members = [str(x).strip() for x in pair if isinstance(x, str) and x.strip()]
        if len(members) < 2:
            continue
        for i, a in enumerate(members):
            for b in members[i + 1 :]:
                if a != b:
                    out.setdefault(a, set()).add(b)
                    out.setdefault(b, set()).add(a)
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
            if _SORRY_AX_REASON_RE.search(reason):
                propagated[prob] = obj
            if _is_dead_tree_reason(reason):
                red_prefix = reduction_prefix_of(prob)
                if red_prefix:
                    propagated[red_prefix] = obj
    except OSError:
        pass
    # Rebuild sibling-skip buckets from the final exact map after scanning all lines.
    for prob, obj in exact.items():
        lm = _LEAF_ID_RE.match(prob)
        if not lm:
            continue
        red_pref = lm.group(1)
        if red_pref in propagated:
            continue
        raw_reason = obj.get("reason")
        reason = raw_reason if isinstance(raw_reason, str) else ("" if raw_reason is None else str(raw_reason))
        if _is_dead_tree_reason(reason):
            continue
        by_red_prefix.setdefault(red_pref, {})[prob] = obj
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


def _cap_redacted_utf8(text: str, max_bytes: int) -> str:
    cleaned = redact_text_secrets(str(text or "")).strip()
    enc = cleaned.encode("utf-8", errors="replace")
    if len(enc) <= max_bytes:
        return cleaned
    return enc[:max_bytes].decode("utf-8", errors="ignore").rstrip()


def _parse_structured_note_clauses(text: str) -> tuple[str, str]:
    raw = str(text or "")
    ba_m = _STRUCTURED_BREAKS_AT_RE.search(raw)
    sv_m = _STRUCTURED_SALVAGE_RE.search(raw)
    ba = ba_m.group(1).strip() if ba_m else ""
    sv = sv_m.group(1).strip() if sv_m else ""
    return ba, sv


def _format_prior_note_snippet(rec: dict[str, Any], fallback_pid: str) -> str:
    src = rec.get("problem", fallback_pid)
    solver = rec.get("solver", "?")
    note_txt = str(rec.get("note") or "").strip()
    extras: list[str] = []
    ba_txt = str(rec.get("breaks_at") or "").strip()
    sv_txt = str(rec.get("salvage") or "").strip()
    if ba_txt and ba_txt not in note_txt:
        extras.append(f"breaks_at: {ba_txt}")
    if sv_txt and sv_txt not in note_txt:
        extras.append(f"salvage: {sv_txt}")
    rendered = f"{note_txt} | {' | '.join(extras)}" if (note_txt and extras) else (note_txt or " | ".join(extras))
    return f"[{src} by {solver}] {rendered[:180]}"


def add_fleet_skip_status(
    cfg: FleetConfig,
    problem_id: str,
    worker: str,
    reason: str,
    *,
    allow_transient: bool = False,
    permanent: bool = False,
) -> str:
    """Append an objective or explicitly permanent skip and return a structured outcome status.

    Returns one of:
      - `"skipped"`: newly persisted to `skip_targets.jsonl` (or upgraded an existing entry)
      - `"unchanged"`: target was already skipped in `skip_targets.jsonl`
      - `"routed_attempt_note"`: non-defect, non-transient reason persisted to `attempt_notes.jsonl`
      - `"refused_transient"`: transient/infra reason refused (not written to `skip_targets.jsonl`)
      - `"failed"`: symlink/junction refusal, lock timeout, validation failure, or write error
    """
    try:
        pid = validate_problem_id(problem_id)
        norm_worker = normalize_worker_id(worker) or "unknown"
    except ValueError:
        return "failed"
    reason = (reason or "").strip()
    if not allow_transient and not permanent:
        matched_pat = match_transient_skip_reason(cfg, reason)
        if matched_pat is not None:
            print(
                f"[guard] NOT adding {pid} to skip_targets.jsonl: reason matched transient error pattern "
                f"{matched_pat!r} without a concrete mathematical blocker. Retry after recovery, pass "
                "allow_transient=True, or supply a concrete mathematical reason.",
                file=sys.stderr,
            )
            return "refused_transient"
        if not is_objective_permanent_skip_reason(reason):
            print(
                f"[guard] NOT adding {pid} to skip_targets.jsonl: reason {reason!r} is not an objective "
                "mathematical/soundness/feasibility defect; routing to attempt_notes.jsonl instead.",
                file=sys.stderr,
            )
            note_res = add_attempt_note(cfg, pid, norm_worker, reason or "non-defect skip note")
            return "routed_attempt_note" if (isinstance(note_res, dict) and note_res.get("ok")) else "failed"

    skip_path = cfg.paths.skip_file
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(skip_path):
        return "failed"
    lock_path = skip_path.with_name(skip_path.name + ".lock")
    if is_link_or_junction(lock_path):
        return "failed"

    is_dead_tree = _is_dead_tree_reason(reason)
    is_sorry_ax = bool(_SORRY_AX_REASON_RE.search(reason))
    status = "failed"
    try:
        cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(skip_path) or is_link_or_junction(lock_path):
            return "failed"
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock or is_link_or_junction(skip_path):
                return "failed"
            existing = None
            if skip_path.is_file() and skip_path.stat().st_size > 0:
                existing = find_fleet_skip(cfg, pid)
            if existing:
                existing_reason = str(existing.get("reason", ""))
                upgrade_to_dead_tree = bool(is_dead_tree and not _is_dead_tree_reason(existing_reason))
                upgrade_to_sorry_ax = bool(is_sorry_ax and not _SORRY_AX_REASON_RE.search(existing_reason))
                upgrade_to_perm = bool((permanent and not existing.get("permanent")) or (allow_transient and not existing.get("allow_transient")))
                if not (upgrade_to_dead_tree or upgrade_to_sorry_ax or upgrade_to_perm):
                    return "unchanged"
            rec: dict[str, Any] = {
                "problem": pid,
                "solver": norm_worker,
                "reason": reason or "marked skip",
                "ts": utc_now_iso(),
            }
            if allow_transient:
                rec["allow_transient"] = True
            if permanent:
                rec["permanent"] = True
            _append_jsonl_unlocked(skip_path, [rec])
            status = "skipped"
    except (OSError, ValueError):
        return "failed"

    if status == "skipped" and (is_dead_tree or is_sorry_ax):
        _try_resolve_rescue(cfg, pid, status="abandoned", worker=norm_worker)
    return status


def add_fleet_skip(
    cfg: FleetConfig,
    problem_id: str,
    worker: str,
    reason: str,
    *,
    allow_transient: bool = False,
    permanent: bool = False,
) -> bool:
    """Append an objective or explicitly permanent skip to claims/skip_targets.jsonl under lock."""
    return (
        add_fleet_skip_status(
            cfg,
            problem_id,
            worker,
            reason,
            allow_transient=allow_transient,
            permanent=permanent,
        )
        == "skipped"
    )


def _has_open_helper_rescue(
    cfg: FleetConfig,
    problem_id: str,
    attempt_entry: dict[str, Any] | None = None,
    *,
    now: float | None = None,
) -> bool:
    """Return True if `problem_id` has a verified open helper rescue newer than active cooldown notes."""
    pid = clean_problem_id(problem_id)
    if not pid:
        return False
    try:
        from .rescue import has_open_helper_rescue

        return has_open_helper_rescue(cfg, pid, attempt_entry=attempt_entry, now=now)
    except Exception:
        return False


def _append_attempt_notes_locked_status(
    cfg: FleetConfig,
    records: list[dict[str, Any]],
    *,
    dedup_by_pid_note: bool = False,
    sort_by_ts: bool = False,
) -> tuple[bool, int]:
    if not records:
        return True, 0
    notes_path = cfg.paths.attempt_notes_file
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(notes_path):
        return False, 0
    lock_path = notes_path.with_name(notes_path.name + ".lock")
    if is_link_or_junction(lock_path):
        return False, 0
    try:
        cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock or is_link_or_junction(notes_path):
                return False, 0
            existing_lines: list[str] = []
            if notes_path.is_file():
                existing_lines = [
                    ln for ln in notes_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()
                ]
            to_write = records
            if dedup_by_pid_note and existing_lines:
                seen: set[tuple[str, str]] = set()
                for ln in existing_lines:
                    try:
                        obj = json.loads(ln, parse_constant=reject_json_constant)
                    except (ValueError, TypeError):
                        continue
                    if isinstance(obj, dict):
                        seen.add(
                            (
                                clean_problem_id(str(obj.get("problem") or "")).lower(),
                                str(obj.get("note") or "").strip(),
                            )
                        )
                filtered: list[dict[str, Any]] = []
                for rec in records:
                    key = (
                        clean_problem_id(str(rec.get("problem") or "")).lower(),
                        str(rec.get("note") or "").strip(),
                    )
                    if key in seen:
                        continue
                    seen.add(key)
                    filtered.append(rec)
                to_write = filtered
            if not to_write:
                return True, 0
            if sort_by_ts and existing_lines:
                tagged: list[tuple[float, str, int, str]] = []
                seq = 0
                for ln in existing_lines:
                    try:
                        obj = json.loads(ln, parse_constant=reject_json_constant)
                    except (ValueError, TypeError):
                        obj = None
                    if isinstance(obj, dict):
                        tagged.append((_safe_finite_float(obj.get("ts_epoch")) or 0.0, str(obj.get("ts") or ""), seq, ln))
                    else:
                        tagged.append((0.0, "", seq, ln))
                    seq += 1
                for rec in to_write:
                    encoded = json.dumps(rec, separators=(",", ":"), allow_nan=False)
                    tagged.append((_safe_finite_float(rec.get("ts_epoch")) or 0.0, str(rec.get("ts") or ""), seq, encoded))
                    seq += 1
                tagged.sort(key=lambda t: (t[0], t[1], t[2]))
                atomic_write_text(notes_path, "\n".join(t[3] for t in tagged) + "\n")
                return True, len(to_write)
            _append_jsonl_unlocked(notes_path, to_write)
            return True, len(to_write)
    except (OSError, ValueError):
        return False, 0


def _append_attempt_notes_locked(
    cfg: FleetConfig,
    records: list[dict[str, Any]],
    *,
    dedup_by_pid_note: bool = False,
) -> int:
    _, count = _append_attempt_notes_locked_status(cfg, records, dedup_by_pid_note=dedup_by_pid_note)
    return count


def _attempt_note_has_positive_cooldown(rec: dict[str, Any]) -> bool:
    """Return True if an attempt_notes.jsonl record imposed a strictly positive cooldown window."""
    cd_val = _safe_finite_float(rec.get("cooldown_until_epoch"))
    if cd_val is None or cd_val <= 0.0:
        return False
    ts_val = _safe_finite_float(rec.get("ts_epoch"))
    if ts_val is not None and ts_val > 0.0:
        return cd_val > ts_val
    return True


def _attempt_note_counts_as_attempt(
    rec: dict[str, Any],
    *,
    require_positive_cooldown: bool = True,
) -> bool:
    """Return True if an attempt_notes.jsonl record counts as a solver attempt.

    Zero-cooldown advisory notes (e.g. `count_attempt=False` or Blind Critic annotations) remain
    visible in `notes` without inflating attempt counts or escalating progressive cooldown tiers.
    """
    if rec.get("count_attempt") is False:
        return False
    ba = str(rec.get("breaks_at") or "").strip().lower()
    if ba in _ADVISORY_CRITIC_BREAKS_AT:
        return False
    ts_val = _safe_finite_float(rec.get("ts_epoch"))
    cd_val = _safe_finite_float(rec.get("cooldown_until_epoch"))
    cd_sec = _safe_finite_float(rec.get("cooldown_sec"))
    has_pos_cd = _attempt_note_has_positive_cooldown(rec)
    note_txt = str(rec.get("note") or "").strip()
    if note_txt.lower().startswith("[blind critic]") and not has_pos_cd:
        return False
    if cd_sec is not None and cd_sec <= 0.0 and not has_pos_cd:
        return False
    if ts_val is not None and ts_val > 0.0 and cd_val is not None and cd_val > 0.0 and cd_val <= ts_val:
        return False
    if require_positive_cooldown and ts_val is not None and cd_val is not None and cd_val <= ts_val:
        return False
    return True


def add_attempt_note(
    cfg: FleetConfig,
    problem_id: str,
    worker: str,
    note: str,
    *,
    cooldown_sec: float | None = None,
    now: float | None = None,
    breaks_at: str = "",
    salvage: str = "",
    count_attempt: bool = True,
) -> dict[str, Any]:
    """Record a non-defect attempt/barrier note with a progressive cooldown (never a permanent ban)."""
    pid = clean_problem_id(problem_id)
    pid_key = pid.lower()
    cleaned_note = _cap_redacted_utf8(note, _MAX_NOTE_BYTES)
    if not pid or not cleaned_note:
        return {"ok": False, "attempt": 0, "cooldown_sec": 0.0, "cooldown_until_epoch": 0.0}
    parsed_ba, parsed_sv = _parse_structured_note_clauses(cleaned_note)
    clean_breaks_at = _cap_redacted_utf8(breaks_at or parsed_ba, _MAX_BREAKS_AT_BYTES)
    clean_salvage = _cap_redacted_utf8(salvage or parsed_sv, _MAX_SALVAGE_BYTES)

    notes_path = cfg.paths.attempt_notes_file
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(notes_path):
        return {"ok": False, "attempt": 0, "cooldown_sec": 0.0, "cooldown_until_epoch": 0.0}
    lock_path = notes_path.with_name(notes_path.name + ".lock")
    if is_link_or_junction(lock_path):
        return {"ok": False, "attempt": 0, "cooldown_sec": 0.0, "cooldown_until_epoch": 0.0}
    cur_now = time.time() if now is None else _safe_finite_float(now)
    if cur_now is None:
        return {"ok": False, "attempt": 0, "cooldown_sec": 0.0, "cooldown_until_epoch": 0.0}
    explicit_cd: float | None = None
    if cooldown_sec is not None:
        parsed_cd = _safe_finite_float(cooldown_sec)
        if parsed_cd is None:
            return {"ok": False, "attempt": 0, "cooldown_sec": 0.0, "cooldown_until_epoch": 0.0}
        explicit_cd = max(0.0, parsed_cd)
    is_critic_advisory = (
        clean_breaks_at.lower() in _ADVISORY_CRITIC_BREAKS_AT
        and explicit_cd is not None
        and explicit_cd == 0.0
    )
    effective_count_attempt = bool(count_attempt) and not is_critic_advisory
    norm_worker = normalize_worker_id(worker) or "unknown"
    try:
        cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock or is_link_or_junction(notes_path):
                return {"ok": False, "attempt": 0, "cooldown_sec": 0.0, "cooldown_until_epoch": 0.0}
            prior_count = 0
            max_recorded_attempt = 0
            if notes_path.is_file():
                for ln in notes_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not ln.strip() or pid_key not in ln.lower():
                        continue
                    try:
                        obj = json.loads(ln, parse_constant=reject_json_constant)
                    except (ValueError, TypeError):
                        continue
                    if isinstance(obj, dict) and clean_problem_id(str(obj.get("problem") or "")).lower() == pid_key:
                        if not _attempt_note_counts_as_attempt(obj, require_positive_cooldown=True):
                            continue
                        prior_count += 1
                        raw_att = obj.get("attempt")
                        if isinstance(raw_att, int) and not isinstance(raw_att, bool) and raw_att > max_recorded_attempt:
                            max_recorded_attempt = raw_att
            if effective_count_attempt:
                attempt = max(prior_count, max_recorded_attempt) + 1
                if explicit_cd is None:
                    tier_idx = min(len(ATTEMPT_COOLDOWN_TIERS_SEC) - 1, max(0, attempt - 1))
                    eff_cd = float(ATTEMPT_COOLDOWN_TIERS_SEC[tier_idx])
                else:
                    eff_cd = explicit_cd
            else:
                attempt = 0
                eff_cd = 0.0 if explicit_cd is None else explicit_cd
            ts_ep = round(cur_now, 2)
            if ts_ep > cur_now:
                ts_ep = round(ts_ep - 0.01, 2)
            if eff_cd > 0.0:
                cd_until = round(cur_now + eff_cd, 2)
                if cd_until <= ts_ep:
                    cd_until = round(ts_ep + max(eff_cd, 0.01), 2)
            else:
                cd_until = 0.0
            rec: dict[str, Any] = {
                "problem": pid,
                "solver": norm_worker,
                "note": cleaned_note,
                "ts": utc_now_iso(),
                "ts_epoch": ts_ep,
                "attempt": attempt,
                "count_attempt": effective_count_attempt,
                "cooldown_sec": round(eff_cd, 2),
                "cooldown_until_epoch": cd_until,
            }
            if clean_breaks_at:
                rec["breaks_at"] = clean_breaks_at
            if clean_salvage:
                rec["salvage"] = clean_salvage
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


def _is_structured_note(rec: dict[str, Any]) -> bool:
    return bool(str(rec.get("breaks_at") or "").strip() or str(rec.get("salvage") or "").strip())


def _select_retained_notes(
    entries: list[dict[str, Any]],
    *,
    max_per_problem: int,
    now: float,
) -> list[dict[str, Any]]:
    """Keep active cooldowns, newest structured breaks_at/salvage notes, and newest plain notes."""
    ordered = sorted(
        entries,
        key=lambda r: (_safe_finite_float(r.get("ts_epoch")) or 0.0, str(r.get("ts") or "")),
    )
    if len(ordered) <= max_per_problem:
        return ordered
    active_ids = {
        id(r)
        for r in ordered
        if _attempt_note_has_positive_cooldown(r)
        and (_safe_finite_float(r.get("cooldown_until_epoch")) or 0.0) > now
    }
    keep_ids: set[int] = set(active_ids)
    # Prioritize up to max_per_problem newest structured notes even when active plain cooldowns exist.
    struct_kept = sum(1 for r in ordered if id(r) in keep_ids and _is_structured_note(r))
    if struct_kept < max_per_problem:
        for r in reversed(ordered):
            if struct_kept >= max_per_problem:
                break
            rid = id(r)
            if rid in keep_ids or not _is_structured_note(r):
                continue
            keep_ids.add(rid)
            struct_kept += 1
    if len(keep_ids) < max_per_problem:
        for r in reversed(ordered):
            if len(keep_ids) >= max_per_problem:
                break
            keep_ids.add(id(r))
    return [r for r in ordered if id(r) in keep_ids]


class _AttemptNotesIndex(dict):
    """Case-insensitive lookup dict mapping canonical lowercase IDs to attempt-note summaries."""

    def get(self, key: Any, default: Any = None) -> Any:
        if isinstance(key, str):
            norm = clean_problem_id(key).lower()
            if norm in self:
                return super().get(norm)
        return super().get(key, default)

    def __contains__(self, key: object) -> bool:
        if isinstance(key, str):
            norm = clean_problem_id(key).lower()
            if super().__contains__(norm):
                return True
        return super().__contains__(key)


def load_attempt_notes_index(
    cfg: FleetConfig,
    *,
    now: float | None = None,
) -> dict[str, dict[str, Any]]:
    """Load `{problem_id_lower: {problem, attempts, cooldown_until_epoch, active_cooldown, latest_active_note_epoch, notes}}`."""
    out: dict[str, dict[str, Any]] = _AttemptNotesIndex()
    p = cfg.paths.attempt_notes_file
    if is_link_or_junction(p) or not p.is_file():
        return out
    cur_now = time.time() if now is None else float(now)
    raw_by_key: dict[str, list[dict[str, Any]]] = {}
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
            pid_key = pid.lower()
            ent = out.get(pid_key)
            if ent is None:
                ent = {
                    "problem": pid,
                    "attempts": 0,
                    "max_attempt": 0,
                    "cooldown_until_epoch": 0.0,
                    "active_cooldown": False,
                    "latest_active_note_epoch": 0.0,
                    "notes": [],
                }
                out[pid_key] = ent
                raw_by_key[pid_key] = []
            if _attempt_note_counts_as_attempt(obj, require_positive_cooldown=False):
                ent["attempts"] += 1
                raw_att = obj.get("attempt")
                if isinstance(raw_att, int) and not isinstance(raw_att, bool) and raw_att > ent["max_attempt"]:
                    ent["max_attempt"] = raw_att
            cd_val = _safe_finite_float(obj.get("cooldown_until_epoch")) or 0.0
            has_pos_cd = _attempt_note_has_positive_cooldown(obj)
            if has_pos_cd and cd_val > ent["cooldown_until_epoch"]:
                ent["cooldown_until_epoch"] = cd_val
            if has_pos_cd and cd_val > cur_now:
                note_ep = _safe_finite_float(obj.get("ts_epoch")) or _parse_iso_epoch(str(obj.get("ts") or "")) or 0.0
                if note_ep > ent["latest_active_note_epoch"]:
                    ent["latest_active_note_epoch"] = note_ep
            raw_by_key[pid_key].append(obj)
    except OSError:
        return out
    for pid_key, ent in out.items():
        ent["attempts"] = max(int(ent["attempts"]), int(ent.pop("max_attempt", 0)))
        ent["active_cooldown"] = bool(ent["cooldown_until_epoch"] > cur_now)
        ent["notes"] = _select_retained_notes(raw_by_key[pid_key], max_per_problem=5, now=cur_now)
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
    seen_keys: set[str] = set()
    for aid in ancestor_ids(pid):
        ak = aid.lower()
        if ak in seen_keys:
            continue
        seen_keys.add(ak)
        ent = idx.get(aid) or idx.get(ak)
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
    if len(collected) > max_notes:
        chosen: list[dict[str, Any]] = [r for r in collected if _is_structured_note(r)][:max_notes]
        if len(chosen) < max_notes:
            chosen_ids = {id(r) for r in chosen}
            for r in collected:
                if len(chosen) >= max_notes:
                    break
                if id(r) not in chosen_ids:
                    chosen.append(r)
        chosen.sort(
            key=lambda r: (
                _safe_finite_float(r.get("ts_epoch")) or 0.0,
                str(r.get("ts") or ""),
            ),
            reverse=True,
        )
        return chosen
    return collected[:max_notes]


def compact_attempt_notes(
    cfg: FleetConfig,
    *,
    max_per_problem: int = 5,
    max_total_lines: int = 10000,
) -> dict[str, int]:
    """Keep active cooldowns, structured notes, and newest `max_per_problem` notes per problem atomically."""
    p = cfg.paths.attempt_notes_file
    empty = {"before": 0, "after": 0, "dropped": 0}
    if is_link_or_junction(p) or not p.is_file():
        return empty
    lock_path = p.with_name(p.name + ".lock")
    if is_link_or_junction(lock_path):
        return empty
    eff_per = max(1, int(max_per_problem))
    eff_total = max(1, int(max_total_lines))
    now_ep = time.time()
    try:
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock or is_link_or_junction(p) or not p.is_file():
                return empty
            non_empty = [ln for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
            n_before = len(non_empty)
            per_pid: dict[str, list[tuple[int, str, dict[str, Any]]]] = {}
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
                pid = clean_problem_id(str(obj.get("problem") or "")).lower()
                if not pid:
                    passthrough.append((idx_i, ln))
                    continue
                per_pid.setdefault(pid, []).append((idx_i, ln, obj))

            combined: list[tuple[float, int, str, bool]] = [
                (0.0, idx_i, ln, False) for idx_i, ln in passthrough
            ]
            for bucket in per_pid.values():
                obj_to_pair = {id(obj): (idx_i, ln) for idx_i, ln, obj in bucket}
                retained = _select_retained_notes(
                    [obj for _, _, obj in bucket],
                    max_per_problem=eff_per,
                    now=now_ep,
                )
                for r_obj in retained:
                    orig_i, orig_ln = obj_to_pair[id(r_obj)]
                    ts_val = _safe_finite_float(r_obj.get("ts_epoch")) or _parse_iso_epoch(str(r_obj.get("ts") or "")) or 0.0
                    is_protected = (
                        (
                            _attempt_note_has_positive_cooldown(r_obj)
                            and (_safe_finite_float(r_obj.get("cooldown_until_epoch")) or 0.0) > now_ep
                        )
                        or _is_structured_note(r_obj)
                    )
                    combined.append((ts_val, orig_i, orig_ln, is_protected))
            combined.sort(key=lambda t: (t[0], t[1]))
            if len(combined) > eff_total:
                active_rows = [t for t in combined if t[3]]
                other_rows = [t for t in combined if not t[3]]
                keep_other = max(0, eff_total - len(active_rows))
                combined = active_rows + (other_rows[-keep_other:] if keep_other > 0 else [])
                combined.sort(key=lambda t: (t[0], t[1]))
            kept = [t[2] for t in combined]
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
            open_pr_rows: list[tuple[str, tuple[str, str, bool | None]]] = []
            note_rows: list[tuple[str, dict[str, Any]]] = []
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
                if is_objective_permanent_skip_reason(reason) or obj.get("permanent") is True or obj.get("allow_transient") is True:
                    kept_lines.append(ln)
                    kept_obj += 1
                elif _is_open_pr_raced_reason(reason):
                    open_pr_rows.append((ln, (pid, reason, False)))
                else:
                    ba, sv = _parse_structured_note_clauses(reason)
                    nrec: dict[str, Any] = {
                        "problem": pid,
                        "solver": solver,
                        "note": _cap_redacted_utf8(reason or "migrated prior attempt note", _MAX_NOTE_BYTES),
                        "ts": ts_str,
                        "ts_epoch": round(ts_ep, 2),
                        "attempt": 1,
                        "cooldown_until_epoch": 0.0,
                    }
                    if ba:
                        nrec["breaks_at"] = _cap_redacted_utf8(ba, _MAX_BREAKS_AT_BYTES)
                    if sv:
                        nrec["salvage"] = _cap_redacted_utf8(sv, _MAX_SALVAGE_BYTES)
                    note_rows.append((ln, nrec))

            raced_ok = True
            if open_pr_rows:
                raced_ok, _ = add_raced_cache_batch_status(cfg, [ent for _, ent in open_pr_rows])
                if not raced_ok:
                    kept_lines.extend(ln for ln, _ in open_pr_rows)
            notes_ok = True
            if note_rows:
                notes_ok, _ = _append_attempt_notes_locked_status(
                    cfg,
                    [rec for _, rec in note_rows],
                    dedup_by_pid_note=True,
                    sort_by_ts=True,
                )
                if not notes_ok:
                    kept_lines.extend(ln for ln, _ in note_rows)
            if len(kept_lines) < n_before:
                atomic_write_text(skip_path, ("\n".join(kept_lines) + "\n") if kept_lines else "")
            return {
                "before": n_before,
                "kept_objective": kept_obj,
                "migrated_open_pr": len(open_pr_rows) if raced_ok else 0,
                "migrated_attempt_notes": len(note_rows) if notes_ok else 0,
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
            best_sorry_by_pid: dict[str, tuple[str, str]] = {}
            best_dead_by_pid: dict[str, tuple[str, str]] = {}
            passthrough: list[str] = []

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
                ts_str = str(obj.get("ts") or "")
                is_sx = bool(_SORRY_AX_REASON_RE.search(reason))
                is_dt = _is_dead_tree_reason(reason)
                if is_sx:
                    prev_sx = best_sorry_by_pid.get(pid)
                    if prev_sx is None:
                        best_sorry_by_pid[pid] = (ts_str, ln)
                    else:
                        dropped_dups += 1
                        if ts_str >= prev_sx[0]:
                            best_sorry_by_pid[pid] = (ts_str, ln)
                if is_dt:
                    prev_dt = best_dead_by_pid.get(pid)
                    if prev_dt is None:
                        best_dead_by_pid[pid] = (ts_str, ln)
                    else:
                        dropped_dups += 1
                        if ts_str >= prev_dt[0]:
                            best_dead_by_pid[pid] = (ts_str, ln)
                if not is_sx and not is_dt:
                    prev = best_by_pid.get(pid)
                    if prev is None:
                        best_by_pid[pid] = (1, ts_str, ln)
                    else:
                        dropped_dups += 1
                        if ts_str >= prev[1]:
                            best_by_pid[pid] = (1, ts_str, ln)

            kept_map: list[str] = []
            seen_kept_ln: set[str] = set()
            all_pids = sorted(set(best_by_pid) | set(best_sorry_by_pid) | set(best_dead_by_pid))
            for pid in all_pids:
                sx_ent = best_sorry_by_pid.get(pid)
                dt_ent = best_dead_by_pid.get(pid)
                if sx_ent is not None or dt_ent is not None:
                    if pid in best_by_pid:
                        dropped_dups += 1
                    for ent_pair in (dt_ent, sx_ent):
                        if ent_pair is not None and ent_pair[1] not in seen_kept_ln:
                            seen_kept_ln.add(ent_pair[1])
                            kept_map.append(ent_pair[1])
                elif pid in best_by_pid:
                    kept_map.append(best_by_pid[pid][2])

            kept = passthrough + kept_map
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


def add_raced_cache_batch_status(
    cfg: FleetConfig,
    entries: list[tuple[str, str, bool | None]],
    *,
    ttl_sec: int = 5400,
) -> tuple[bool, int]:
    """Atomically deduplicate and append raced_cache.jsonl entries under lock, returning `(ok, written)`."""
    if not entries:
        return True, 0
    p = cfg.paths.raced_cache_file
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(p):
        return False, 0
    lock_path = p.with_name(p.name + ".lock")
    if is_link_or_junction(lock_path):
        return False, 0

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
        return True, 0

    to_append: list[dict[str, Any]] = []
    perm_added: list[tuple[str, str]] = []
    try:
        cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        with file_lock(lock_path, timeout_sec=5.0) as have_lock:
            if not have_lock or is_link_or_junction(p):
                return False, 0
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
        return False, 0

    for pid, reason in perm_added:
        r_status = "solved" if _SOLVED_RESCUE_REASON_RE.search(reason) else "abandoned"
        _try_resolve_rescue(cfg, pid, status=r_status)
    return True, len(to_append)


def add_raced_cache_batch(
    cfg: FleetConfig,
    entries: list[tuple[str, str, bool | None]],
    *,
    ttl_sec: int = 5400,
) -> int:
    """Atomically deduplicate and append raced_cache.jsonl entries under one lock acquisition."""
    _, count = add_raced_cache_batch_status(cfg, entries, ttl_sec=ttl_sec)
    return count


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


def load_done_index_ids(cfg: FleetConfig) -> tuple[list[str], bool]:
    """Load `handoff/done_index.txt` with canonical `.done_index_seeded` (`seeded`/`empty`) verification.

    Returns `(problem_ids, trusted_index)` where `trusted_index=False` means `handoff/done/*.json`
    should be scanned and backfilled into `done_index.txt`.
    """
    done_idx_path = cfg.paths.handoff_done_index
    seeded_marker = done_idx_path.with_name(".done_index_seeded")
    ids: list[str] = []
    if is_link_or_junction(cfg.paths.handoff_dir) or is_link_or_junction(done_idx_path):
        return ids, False
    idx_read_ok = True
    idx_has_entries = False
    if done_idx_path.is_file():
        try:
            for line in done_idx_path.read_text(encoding="utf-8", errors="replace").splitlines():
                pid = clean_problem_id(line)
                if not pid:
                    continue
                idx_has_entries = True
                ids.append(pid)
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
    trusted = idx_read_ok and has_seeded_marker and (idx_has_entries or marker_is_empty_seed)
    return ids, trusted


def _write_done_index_seeded_marker(cfg: FleetConfig, *, has_entries: bool, backfill_ids: list[str]) -> None:
    done_idx_path = cfg.paths.handoff_done_index
    seeded_marker = done_idx_path.with_name(".done_index_seeded")
    if (
        not cfg.paths.handoff_dir.is_dir()
        or is_link_or_junction(cfg.paths.handoff_dir)
        or is_link_or_junction(done_idx_path)
        or is_link_or_junction(seeded_marker)
    ):
        return
    marker_val = ""
    if backfill_ids:
        backfill_ok, _ = append_done_index_ids(cfg, backfill_ids, timeout_sec=10.0)
        if backfill_ok:
            marker_val = "seeded\n"
    elif has_entries:
        marker_val = "seeded\n"
    else:
        marker_val = "empty\n"
    if marker_val:
        try:
            atomic_write_text(seeded_marker, marker_val)
        except OSError:
            pass


def extract_hypothesis_bodies_with_status(raw: str) -> tuple[dict[str, str], bool]:
    """Extract `{Hk: prop_body}` and whether all `H\\d+` declarations form a clean contiguous `H1..Hk` (`k >= 2`)."""
    stripped = mask_lean_string_literals(
        strip_lean_comments(raw.replace("\r\n", "\n").replace("\r", "\n"))
    )
    hyp_matches = list(_CLAIM_HYP_DEF_RE.finditer(stripped))
    if not hyp_matches:
        return {}, False
    decl_starts = [m.start() for m in _TOP_DECL_BOUNDARY_RE.finditer(stripped)]
    bodies: dict[str, str] = {}
    for hm in hyp_matches:
        hname = hm.group(1)
        body_start = hm.end()
        body_end = len(stripped)
        for ds in decl_starts:
            if ds > hm.start():
                body_end = ds
                break
        bodies[hname] = stripped[body_start:body_end].strip()

    decl_scan = stripped.replace(";", "\n").replace("«", "").replace("»", "")
    all_decl_names = {m.group(1) for m in _ANY_HYP_DECL_RE.finditer(decl_scan)}
    unparsed = all_decl_names - set(bodies.keys())
    found = sorted(bodies.keys(), key=lambda s: int(s[1:]))
    expected = [f"H{i}" for i in range(1, len(found) + 1)]
    syntax_clean = (not unparsed) and len(found) >= 2 and found == expected
    return bodies, syntax_clean


def compute_transitively_closed_nodes(
    solved_nodes: set[str],
    reduction_graph: dict[str, list[str]],
) -> set[str]:
    """Compute exact bottom-up fixed-point closure over a parallel-reduction graph."""
    closed: set[str] = {
        cid
        for raw in solved_nodes
        if (cid := clean_problem_id(str(raw))) and not is_reduction_id(cid)
    }
    if not reduction_graph:
        return closed

    edge_parent: list[str] = []
    remaining: list[int] = []
    waiters: dict[str, list[int]] = {}
    queue: list[str] = []

    for raw_rid, raw_hyps in reduction_graph.items():
        rid = clean_problem_id(str(raw_rid))
        if not rid:
            continue
        m = _ALL_BRANCH_RED_RE.match(rid)
        if not m:
            continue
        parent = m.group(1)
        if not raw_hyps:
            continue
        req_children: list[str] = []
        seen_ch: set[str] = set()
        for h in raw_hyps:
            hc = clean_problem_id(str(h))
            if not hc:
                continue
            child_id = f"{rid}.{hc}" if re.fullmatch(r"H\d+", hc) else hc
            if child_id not in seen_ch:
                seen_ch.add(child_id)
                req_children.append(child_id)
        if not req_children:
            continue
        open_children = [ch for ch in req_children if ch not in closed]
        if not open_children:
            if parent not in closed:
                closed.add(parent)
                queue.append(parent)
            continue
        e_idx = len(edge_parent)
        edge_parent.append(parent)
        remaining.append(len(open_children))
        for ch in open_children:
            waiters.setdefault(ch, []).append(e_idx)

    head = 0
    while head < len(queue):
        node = queue[head]
        head += 1
        for e_idx in waiters.get(node, ()):
            if remaining[e_idx] <= 0:
                continue
            remaining[e_idx] -= 1
            if remaining[e_idx] == 0:
                parent = edge_parent[e_idx]
                if parent not in closed:
                    closed.add(parent)
                    queue.append(parent)
    return closed


@dataclass
class SiblingBatchIndex:
    proof_hits: dict[str, str]          # problem_id -> source description
    inflight_reds: dict[str, tuple[str, str]]  # reduction_id (P.Rm) -> (parent P, source)
    handoff_hits: dict[str, str]        # problem_id -> handoff description
    inflight_reds_by_parent: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    verified_proof_hits: set[str] = field(default_factory=set)
    verified_handoff_hits: set[str] = field(default_factory=set)


def load_sibling_batch_index(
    cfg: FleetConfig,
    *,
    active_only: bool = False,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
    twins_map: dict[str, set[str]] | None = None,
) -> SiblingBatchIndex:
    """Build an O(1) snapshot across all `.oma/batch/*.tsv` and `handoff/` directories."""
    proof_hits: dict[str, str] = {}
    verified_proof_hits: set[str] = set()
    inflight_reds: dict[str, tuple[str, str]] = {}
    inflight_reds_by_parent: dict[str, list[tuple[str, str]]] = {}
    handoff_hits: dict[str, str] = {}
    verified_handoff_hits: set[str] = set()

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
                    if bf == "site.tsv" and pid and not is_reduction_id(pid):
                        verified_proof_hits.add(pid)
                elif rp.startswith("reductions/") and rp.endswith(".lean"):
                    rid = rp[len("reductions/") : -5]
                    _add_reduction(rid, f"{who} ({bf}: {rp})", allow_dead_tree_skip=is_completed_batch)

    trust_done_index = False
    idx_has_entries = False
    if not active_only:
        done_idx_ids, trust_done_index = load_done_index_ids(cfg)
        idx_has_entries = bool(done_idx_ids)
        src_desc = "submitter (handoff/done_index)"
        for pid in done_idx_ids:
            handoff_hits.setdefault(pid, src_desc)
            if not is_reduction_id(pid):
                verified_handoff_hits.add(pid)
            if is_reduction_id(pid):
                _add_reduction(pid, src_desc, allow_dead_tree_skip=True)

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
                if is_done_dir and not is_reduction_id(pid):
                    verified_handoff_hits.add(pid)
                if is_reduction_id(pid):
                    _add_reduction(pid, src_desc, allow_dead_tree_skip=is_done_dir)
                if is_done_dir and pid not in seen_backfill_ids:
                    seen_backfill_ids.add(pid)
                    backfill_done_ids.append(pid)

    if (not active_only) and (not trust_done_index) and done_scan_ok:
        _write_done_index_seeded_marker(cfg, has_entries=idx_has_entries, backfill_ids=backfill_done_ids)

    return SiblingBatchIndex(
        proof_hits=proof_hits,
        inflight_reds=inflight_reds,
        handoff_hits=handoff_hits,
        inflight_reds_by_parent=inflight_reds_by_parent,
        verified_proof_hits=verified_proof_hits,
        verified_handoff_hits=verified_handoff_hits,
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


def parse_iso_epoch(ts_str: str) -> float | None:
    s = (ts_str or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        val = datetime.fromisoformat(s).astimezone(timezone.utc).timestamp()
    except Exception:
        return None
    return val if math.isfinite(val) and val > 0.0 else None


def _parse_iso_epoch(ts_str: str) -> float | None:
    return parse_iso_epoch(ts_str)


def _claim_guard_path(lock_path: Path) -> Path:
    return lock_path.with_name(lock_path.name + ".guard")


def _parse_claimed_ns(meta: dict[str, Any], claimed_utc: str) -> int:
    """Return immutable creation timestamp in ns, or `0` when absent/invalid (never mutable mtime)."""
    raw = meta.get("claimed_ns")
    if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if s.isascii() and s.isdigit():
            val = int(s)
            if val > 0:
                return val
    parsed_utc = parse_iso_epoch(claimed_utc)
    if parsed_utc is not None:
        return int(parsed_utc * 1_000_000_000)
    return 0


def is_claim_lock_active(
    cfg: FleetConfig,
    problem_id: str,
    *,
    expected_owner: str = "",
    exclude_owner: str = "",
    stale_sec: float = 3600.0,
    now_ts: float | None = None,
) -> bool:
    """Return True if `claims/<problem_id>.lock` is actively held matching owner filter and pause rules."""
    claims_dir = cfg.paths.claims_dir
    if not claims_dir.is_dir() or is_link_or_junction(claims_dir):
        return False
    try:
        pid = validate_problem_id(problem_id)
        lock_file = ensure_contained_path(claims_dir / f"{pid}.lock", claims_dir, allow_missing=True)
    except ValueError:
        return False
    if is_link_or_junction(lock_file):
        return False
    try:
        st = os.lstat(lock_file)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    try:
        lock_meta = read_lock_meta(lock_file)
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
    # Pauses freeze lock expiration so active claims survive operator/external halts.
    if is_paused(cfg):
        return True
    cur_now = time.time() if now_ts is None else float(now_ts)
    if (cur_now - st.st_mtime) < stale_sec:
        return True
    # Only trust PID liveness when boot_id and proc_start protect against PID reuse.
    if lock_meta.get("boot_id") and lock_meta.get("proc_start"):
        return lock_owner_is_alive(lock_meta)
    return False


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


def _build_active_lock_entry(lp: Path, st: os.stat_result, meta: dict[str, Any], now: float) -> dict[str, Any]:
    raw_solver = str(meta.get("solver", "")).strip()
    try:
        solver = normalize_worker_id(raw_solver) if raw_solver else ""
    except ValueError:
        solver = ""
    claimed_utc = str(meta.get("claimed_utc", ""))
    claimed_epoch = parse_iso_epoch(claimed_utc) or st.st_mtime
    claimed_ns = _parse_claimed_ns(meta, claimed_utc)
    wall_age_min = round(max(0.0, (now - claimed_epoch) / 60.0), 1)
    hb_age_min = round(max(0.0, (now - st.st_mtime) / 60.0), 1)
    return {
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


def list_active_locks(cfg: FleetConfig) -> list[dict[str, Any]]:
    if not cfg.paths.claims_dir.is_dir():
        return []
    now = time.time()
    out: list[dict[str, Any]] = []
    for lp in sorted(cfg.paths.claims_dir.glob("*.lock")):
        if is_non_claim_lock_name(lp.name):
            continue
        last_err: OSError | None = None
        missing = False
        is_link = False
        for attempt in range(3):
            try:
                if is_link_or_junction(lp):
                    is_link = True
                    last_err = None
                    break
                st = lp.stat()
                meta = read_lock_meta(lp)
                out.append(_build_active_lock_entry(lp, st, meta, now))
                last_err = None
                break
            except FileNotFoundError:
                missing = True
                last_err = None
                break
            except OSError as exc:
                last_err = exc
                if attempt < 2:
                    time.sleep(0.02 * (attempt + 1))
        if not missing and not is_link and last_err is not None:
            # Fail closed on transient read/permission errors so conflicting cross-target claims are blocked.
            out.append(
                {
                    "problem": lp.name[:-5],
                    "solver": "<unreadable>",
                    "claimed_utc": "",
                    "claimed_ns": 0,
                    "nonce": "",
                    "pid": 0,
                    "ino": 0,
                    "age_min": 0.0,
                    "heartbeat_age_min": 0.0,
                    "mtime_ns": 0,
                    "lock_path": lp,
                    "unreadable": True,
                }
            )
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


def _load_lease_backoff(cfg: FleetConfig) -> dict[str, dict[str, Any]]:
    path = cfg.paths.claims_dir / _LEASE_BACKOFF_FILENAME
    if is_link_or_junction(path) or not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8", errors="replace"), parse_constant=reject_json_constant)
    except (OSError, ValueError, TypeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return {str(k): dict(v) for k, v in raw.items() if isinstance(k, str) and isinstance(v, dict)}


def _save_lease_backoff(cfg: FleetConfig, data: dict[str, dict[str, Any]]) -> None:
    path = cfg.paths.claims_dir / _LEASE_BACKOFF_FILENAME
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(path):
        return
    try:
        if len(data) > 500:
            items = sorted(data.items(), key=lambda kv: _safe_finite_float(kv[1].get("next_retry_epoch")) or 0.0, reverse=True)[:500]
            data = dict(items)
        atomic_write_text(path, json.dumps(data, separators=(",", ":"), allow_nan=False) + "\n")
    except (OSError, ValueError, TypeError):
        pass


def _prune_stale_inner(
    cfg: FleetConfig,
    mins: int,
    now: float,
    *,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
    allow_network_lease_release: bool = True,
) -> tuple[int, int, dict[str, set[str]] | None, SiblingBatchIndex | None, list[dict[str, Any]] | None]:
    paused_why = is_paused(cfg)
    cutoff = now - mins * 60.0
    pruned_locks = 0
    twins: dict[str, set[str]] | None = None
    batch_idx: SiblingBatchIndex | None = None
    surviving_locks: list[dict[str, Any]] = []
    if cfg.paths.claims_dir.is_dir():
        twins = load_twins_map(cfg.paths.oma_root)
        batch_idx = load_sibling_batch_index(cfg, skip_index=skip_index, twins_map=twins)
        for lp in sorted(cfg.paths.claims_dir.glob("*.lock")):
            if is_non_claim_lock_name(lp.name) or is_link_or_junction(lp):
                continue
            pid_name = lp.name[:-5]
            guard_p = _claim_guard_path(lp)
            if is_link_or_junction(guard_p):
                continue
            try:
                with file_lock(guard_p, timeout_sec=0.05) as have_guard:
                    if not have_guard or is_link_or_junction(lp):
                        continue
                    try:
                        st = os.lstat(lp)
                    except FileNotFoundError:
                        continue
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
                        if is_empty_orphan and st.st_size > 0 and paused_why:
                            log_event(
                                cfg,
                                "fleet",
                                "corrupt_lock_reaped_while_paused",
                                touch_hb=False,
                                problem=pid_name,
                                size=st.st_size,
                                paused=paused_why,
                            )
                        st2 = os.lstat(lp)
                        if (
                            not is_link_or_junction(lp)
                            and st2.st_ino == st.st_ino
                            and st2.st_mtime_ns == st.st_mtime_ns
                            and st2.st_size == st.st_size
                        ):
                            lp.unlink(missing_ok=True)
                            _fsync_dir_posix(lp.parent)
                            pruned_locks += 1
                            continue
                    surviving_locks.append(_build_active_lock_entry(lp, st, meta, now))
            except OSError:
                continue

    if paused_why:
        return pruned_locks, 0, twins, batch_idx, None

    protected_targets: set[str] = set()
    for item in surviving_locks:
        _add_protected_lease_target(protected_targets, str(item.get("problem") or ""))

    oma_repos = cfg.paths.all_oma_repos()
    if batch_idx is not None:
        for h_pid, h_src in batch_idx.handoff_hits.items():
            if "handoff/pending" in h_src or "handoff/processing" in h_src:
                _add_protected_lease_target(protected_targets, h_pid)
        for p_pid, p_src in batch_idx.proof_hits.items():
            if "(queue.tsv:" in p_src or "(sending.tsv:" in p_src:
                _add_protected_lease_target(protected_targets, p_pid)
        for r_pid, (_, r_src) in batch_idx.inflight_reds.items():
            if "(queue.tsv:" in r_src or "(sending.tsv:" in r_src or "handoff/pending" in r_src or "handoff/processing" in r_src:
                _add_protected_lease_target(protected_targets, r_pid)

    lease_cutoff = now - max(3600.0, mins * 60.0)
    pruned_leases = 0
    backoff_map = _load_lease_backoff(cfg) if allow_network_lease_release else {}
    backoff_dirty = False
    if allow_network_lease_release:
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
                    bk_key = str(lf)
                    bk_ent = backoff_map.get(bk_key)
                    if bk_ent and (_safe_finite_float(bk_ent.get("next_retry_epoch")) or 0.0) > now:
                        continue
                    tok = lf.read_text(encoding="utf-8", errors="replace").strip()
                    if tok and not release_desk_lease(tok, reason="other", cfg=cfg):
                        prev_fails = int(bk_ent.get("fails", 0)) if bk_ent else 0
                        fails = prev_fails + 1
                        wait_s = _LEASE_BACKOFF_TIERS_SEC[min(len(_LEASE_BACKOFF_TIERS_SEC) - 1, fails - 1)]
                        backoff_map[bk_key] = {"fails": fails, "next_retry_epoch": round(now + wait_s, 1)}
                        backoff_dirty = True
                        continue
                    if bk_key in backoff_map:
                        backoff_map.pop(bk_key, None)
                        backoff_dirty = True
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
        if backoff_dirty:
            _save_lease_backoff(cfg, backoff_map)
    return pruned_locks, pruned_leases, twins, batch_idx, surviving_locks


def _prune_stale_with_snapshots(
    cfg: FleetConfig,
    stale_minutes: int | None = None,
    *,
    skip_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
    allow_network_lease_release: bool = True,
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
            return _prune_stale_inner(
                cfg,
                mins,
                now,
                skip_index=skip_index,
                allow_network_lease_release=allow_network_lease_release,
            )
        finally:
            release_reapable_lock(
                prune_lock,
                expected_token=tok,
                expected_ino=ino,
                owner_pid=os.getpid(),
            )
    return _prune_stale_inner(
        cfg,
        mins,
        now,
        skip_index=skip_index,
        allow_network_lease_release=allow_network_lease_release,
    )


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
    err_msg = "; ".join(dict.fromkeys(e for e in (err_pend, err_taken) if e))
    return raced, api_ok, err_msg


_CLAIM_HYP_DEF_RE = re.compile(
    r"^[ \t]*(?:@\[[^\]]*\]\s*)*"
    r"(?:(?:private|protected|noncomputable|local|scoped)\s+)*"
    r"(?:def|abbrev)\s+(H[1-9]\d*)\s*:\s*Prop\s*:=",
    re.M,
)


def _extract_claim_hyp_names(path: Path) -> list[str]:
    """Return contiguous H1..Hk names (`k >= 2`) only when reduction syntax is clean."""
    if not path.is_file() or is_link_or_junction(path):
        return []
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    bodies, syntax_clean = extract_hypothesis_bodies_with_status(raw)
    if not syntax_clean:
        return []
    return sorted(bodies.keys(), key=lambda h: int(h[1:]))


def _load_ls_tree_for_roots(
    oma_root: Path,
    git_bin: str,
    ref: str,
    sha: str,
    rel_roots: set[str] | frozenset[str],
) -> tuple[set[str], set[str]]:
    """Stream `git ls-tree` keeping only filenames belonging to `rel_roots` (evicts stale SHAs)."""
    wanted = {r for r in rel_roots if r}
    if not wanted:
        return set(), set()
    try:
        root_key = str(oma_root.resolve())
    except OSError:
        root_key = str(oma_root)
    scope_key = (root_key, ref)
    now_mono = time.monotonic()
    union_proofs: set[str] = set()
    union_reds: set[str] = set()
    missing: list[str] = []

    with _LS_TREE_ROOT_CACHE_LOCK:
        scope_ent = _LS_TREE_ROOT_SCOPED_CACHE.get(scope_key)
        if scope_ent is None or scope_ent[0] != sha:
            entries: dict[str, tuple[float, frozenset[str], frozenset[str]]] = {}
        else:
            entries = scope_ent[1]
        for rt in wanted:
            hit = entries.get(rt)
            if hit is not None and (now_mono - hit[0]) < _LS_TREE_ROOT_CACHE_TTL_SEC:
                union_proofs.update(hit[1])
                union_reds.update(hit[2])
            else:
                missing.append(rt)

    if not missing:
        return union_proofs, union_reds

    missing_set = set(missing)
    fetched_proofs: dict[str, set[str]] = {rt: set() for rt in missing}
    fetched_reds: dict[str, set[str]] = {rt: set() for rt in missing}
    proof_exact = {f"proofs/{r}.lean".encode("utf-8") for r in missing}
    proof_prefs = tuple(f"proofs/{r}.".encode("utf-8") for r in missing)
    red_prefs = tuple(f"reductions/{r}.".encode("utf-8") for r in missing)
    timed_out = False
    proc: subprocess.Popen[bytes] | None = None
    timer: threading.Timer | None = None
    ok = False
    try:
        proc = subprocess.Popen(
            [git_bin, "-C", str(oma_root), "ls-tree", "-r", "--name-only", ref, "proofs", "reductions"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            **hidden_subprocess_kwargs(),
        )

        def _kill_proc() -> None:
            nonlocal timed_out
            timed_out = True
            if proc is not None and proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass

        timer = threading.Timer(15.0, _kill_proc)
        timer.daemon = True
        timer.start()
        if proc.stdout is not None:
            for raw in proc.stdout:
                line = raw.rstrip(b"\r\n")
                if not line.endswith(b".lean"):
                    continue
                if line in proof_exact or line.startswith(proof_prefs):
                    stem = line[7:-5].decode("utf-8", errors="replace")
                    if not is_reduction_id(stem):
                        rt = _STRIP_REDUCTION_SUFFIX_RE.sub("", stem)
                        if rt in missing_set:
                            fetched_proofs[rt].add(stem)
                elif line.startswith(red_prefs):
                    stem = line[11:-5].decode("utf-8", errors="replace")
                    rt = _STRIP_REDUCTION_SUFFIX_RE.sub("", stem)
                    if rt in missing_set:
                        fetched_reds[rt].add(stem)
        ok = True
    except (OSError, subprocess.SubprocessError):
        ok = False
    finally:
        if timer is not None:
            timer.cancel()
        if proc is not None:
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            try:
                proc.wait(timeout=5)
            except (OSError, subprocess.SubprocessError):
                try:
                    proc.kill()
                except OSError:
                    pass
                ok = False

    if ok and not timed_out and proc is not None and proc.returncode == 0:
        for rt in missing:
            union_proofs.update(fetched_proofs[rt])
            union_reds.update(fetched_reds[rt])
        with _LS_TREE_ROOT_CACHE_LOCK:
            cur_scope = _LS_TREE_ROOT_SCOPED_CACHE.get(scope_key)
            if cur_scope is None or cur_scope[0] != sha:
                cur_entries: dict[str, tuple[float, frozenset[str], frozenset[str]]] = {}
            else:
                cur_entries = cur_scope[1]
            # Drop expired entries before adding new ones so cache stays tiny.
            expired = [k for k, v in cur_entries.items() if (now_mono - v[0]) >= _LS_TREE_ROOT_CACHE_TTL_SEC]
            for k in expired:
                cur_entries.pop(k, None)
            for rt in missing:
                cur_entries[rt] = (now_mono, frozenset(fetched_proofs[rt]), frozenset(fetched_reds[rt]))
            while len(cur_entries) > _LS_TREE_ROOT_SCOPED_MAX_ROOTS:
                oldest_rt = min(cur_entries, key=lambda k: cur_entries[k][0])
                cur_entries.pop(oldest_rt, None)
            while (
                scope_key not in _LS_TREE_ROOT_SCOPED_CACHE
                and len(_LS_TREE_ROOT_SCOPED_CACHE) >= _LS_TREE_ROOT_SCOPED_MAX_SCOPES
            ):
                first_key = next(iter(_LS_TREE_ROOT_SCOPED_CACHE))
                _LS_TREE_ROOT_SCOPED_CACHE.pop(first_key, None)
            _LS_TREE_ROOT_SCOPED_CACHE[scope_key] = (sha, cur_entries)
    return union_proofs, union_reds


def _load_ls_tree_index_by_root(
    oma_root: Path,
    git_bin: str,
    ref: str,
    sha: str,
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    try:
        root_key = str(oma_root.resolve())
    except OSError:
        root_key = str(oma_root)
    cache_key = (root_key, ref, sha)
    now_mono = time.monotonic()
    with _LS_TREE_ROOT_CACHE_LOCK:
        cached = _LS_TREE_ROOT_CACHE.get(cache_key)
        if cached is not None and (now_mono - cached[0]) < _LS_TREE_ROOT_CACHE_TTL_SEC:
            return cached[1], cached[2]
    proofs_by_root: dict[str, set[str]] = {}
    reds_by_root: dict[str, set[str]] = {}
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
        if proc.returncode != 0:
            return proofs_by_root, reds_by_root
        for ln in proc.stdout.splitlines():
            s = ln.strip()
            if s.startswith("proofs/") and s.endswith(".lean"):
                stem = s[len("proofs/") : -5]
                if not is_reduction_id(stem):
                    rt = _STRIP_REDUCTION_SUFFIX_RE.sub("", stem)
                    proofs_by_root.setdefault(rt, set()).add(stem)
            elif s.startswith("reductions/") and s.endswith(".lean"):
                stem = s[len("reductions/") : -5]
                rt = _STRIP_REDUCTION_SUFFIX_RE.sub("", stem)
                reds_by_root.setdefault(rt, set()).add(stem)
    except (OSError, subprocess.SubprocessError):
        return proofs_by_root, reds_by_root
    with _LS_TREE_ROOT_CACHE_LOCK:
        stale_keys = [k for k in _LS_TREE_ROOT_CACHE if k[0] == root_key and k[1] == ref]
        for k in stale_keys:
            _LS_TREE_ROOT_CACHE.pop(k, None)
        while len(_LS_TREE_ROOT_CACHE) >= _LS_TREE_ROOT_CACHE_MAX_ENTRIES:
            oldest_k = min(_LS_TREE_ROOT_CACHE, key=lambda k: _LS_TREE_ROOT_CACHE[k][0])
            _LS_TREE_ROOT_CACHE.pop(oldest_k, None)
        _LS_TREE_ROOT_CACHE[cache_key] = (now_mono, proofs_by_root, reds_by_root)
    return proofs_by_root, reds_by_root


def _check_transitive_parallel_closure(
    cfg: FleetConfig,
    problem_id: str,
    *,
    twins_map: dict[str, set[str]] | None = None,
    batch_index: SiblingBatchIndex | None = None,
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
    twins = twins_map if twins_map is not None else load_twins_map(oma_root)
    rel_roots = set(expand_with_twins([root_id], oma_root, twins_map=twins))
    rel_prefixes = tuple(f"{r}." for r in rel_roots)

    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    ref, sha = resolve_upstream_ref_and_sha(oma_root, git_bin=git_bin)

    root_reds: set[str] = set()
    verified_solved: set[str] = set()
    pending_solved: set[str] = set()

    if ref:
        p_set, r_set = _load_ls_tree_for_roots(oma_root, git_bin, ref, sha, rel_roots)
        verified_solved.update(p_set)
        root_reds.update(r_set)
    else:
        for subdir, target_set, exact_root in (
            ("proofs", verified_solved, True),
            ("reductions", root_reds, False),
        ):
            d = oma_root / subdir
            if d.is_dir() and not is_link_or_junction(d):
                try:
                    for fp in d.iterdir():
                        if fp.suffix != ".lean":
                            continue
                        stem = fp.stem
                        if exact_root and is_reduction_id(stem):
                            continue
                        if (exact_root and stem in rel_roots) or stem.startswith(rel_prefixes):
                            target_set.add(stem)
                except OSError:
                    pass

    eff_batch = batch_index if batch_index is not None else load_sibling_batch_index(cfg, twins_map=twins)
    for stem in eff_batch.proof_hits:
        if is_reduction_id(stem):
            continue
        if stem in rel_roots or stem.startswith(rel_prefixes):
            if stem in eff_batch.verified_proof_hits:
                verified_solved.add(stem)
            else:
                pending_solved.add(stem)
    for stem in eff_batch.handoff_hits:
        if is_reduction_id(stem):
            continue
        if stem in rel_roots or stem.startswith(rel_prefixes):
            if stem in eff_batch.verified_handoff_hits:
                verified_solved.add(stem)
            else:
                pending_solved.add(stem)
    for rid in eff_batch.inflight_reds:
        if rid.startswith(rel_prefixes):
            root_reds.add(rid)

    all_solved = verified_solved | pending_solved
    if not root_reds or not all_solved:
        return None

    red_dir = oma_root / "reductions"
    hyp_memo: dict[str, tuple[list[str], bool]] = {}

    def _memo_hyps(rid: str) -> tuple[list[str], bool]:
        hit = hyp_memo.get(rid)
        if hit is not None:
            return hit
        rp = red_dir / f"{rid}.lean"
        if not rp.is_file() or is_link_or_junction(rp):
            return [], False
        try:
            raw = rp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return [], False
        bodies, clean = extract_hypothesis_bodies_with_status(raw)
        hs_list = sorted(bodies.keys(), key=lambda h: int(h[1:])) if clean else []
        res = (hs_list, clean)
        hyp_memo[rid] = res
        return res

    # Phase 1: optimistic bottom-up closure assuming H1 & H2 only for unmaterialized reductions.
    opt_graph: dict[str, list[str]] = {}
    for rid in root_reds:
        hs_list, clean = _memo_hyps(rid)
        if clean:
            opt_graph[rid] = hs_list
        elif not (red_dir / f"{rid}.lean").is_file():
            opt_graph[rid] = ["H1", "H2"]

    opt_closed = compute_transitively_closed_nodes(all_solved, opt_graph)
    if not any(a in opt_closed for a in ancestors_above):
        return None

    opt_closed_reds = [
        rid
        for rid in sorted(root_reds)
        if rid in opt_graph and all(f"{rid}.{h}" in opt_closed for h in opt_graph[rid])
    ]

    # Phase 2: fetch uncached reductions in bounded waves, then verify exact clean H1..Hk closure.
    missing_reds: list[str] = []
    for rid in opt_closed_reds:
        rp = red_dir / f"{rid}.lean"
        if not rp.is_file() or rp.stat().st_size == 0:
            missing_reds.append(rid)

    if missing_reds and (oma_root / ".git").exists() and time.time() >= read_api_backoff_until(cfg, url=RAW_BASE):
        wave_cap = 96
        dl_items: list[tuple[str, Path]] = []
        for rid in missing_reds[:wave_cap]:
            try:
                safe_rid = validate_problem_id(rid)
                dst = ensure_contained_path(red_dir / f"{safe_rid}.lean", red_dir, allow_missing=True)
            except ValueError:
                continue
            enc = urllib.parse.quote(safe_rid, safe="")
            dl_items.append((f"{RAW_BASE}/reductions/{enc}.lean", dst))
        if dl_items:
            download_files_batch(dl_items, max_workers=8, timeout=6, cfg=cfg)
            for rid in missing_reds[:wave_cap]:
                hyp_memo.pop(rid, None)

    verified_graph: dict[str, list[str]] = {}
    for rid in opt_closed_reds:
        hs_list, clean = _memo_hyps(rid)
        if clean and hs_list:
            verified_graph[rid] = hs_list

    verified_closed = compute_transitively_closed_nodes(verified_solved, verified_graph)
    for anc in ancestors_above:
        if anc in verified_closed:
            reason = f"ancestor {anc} is already transitively solved via a parallel reduction (0 pts)"
            add_raced_cache(cfg, pid, reason, permanent=True)
            return reason

    all_closed = compute_transitively_closed_nodes(all_solved, verified_graph)
    for anc in ancestors_above:
        if anc in all_closed:
            reason = f"ancestor {anc} is pending transitive closure via an in-flight parallel reduction"
            add_raced_cache(cfg, pid, reason, permanent=False)
            return reason
    return None


def check_cached_live_race(
    cfg: FleetConfig,
    problem_id: str,
    *,
    twins_map: dict[str, set[str]] | None = None,
) -> str | None:
    """Read-only lookup across local `pending_cache.json` and `desk_taken_cache.json` (0 HTTP calls)."""
    pid = clean_problem_id(problem_id)
    if not pid:
        return None
    twins = twins_map if twins_map is not None else load_twins_map(cfg.paths.oma_root)
    handle = cfg.github_handle
    cids = lineage_ids(cfg, pid, twins_map=twins)
    all_rel_paths: list[str] = []
    for c in cids:
        all_rel_paths.append(f"proofs/{c}.lean")
        if is_reduction_id(c):
            all_rel_paths.append(f"reductions/{c}.lean")
    earliest, _, _ = query_pending_earliest_status(
        all_rel_paths,
        github_handle=handle,
        cfg=cfg,
        use_cache=True,
        cache_only=True,
    )
    taken_map, _, _ = query_desk_taken(
        cids,
        github_handle=handle,
        cfg=cfg,
        use_cache=True,
        cache_only=True,
    )
    for cid in cids:
        for rp in (f"proofs/{cid}.lean", f"reductions/{cid}.lean"):
            hit = earliest.get(rp)
            if isinstance(hit, dict):
                who_raw = str(hit.get("by") or "")
                if not _is_external_author(who_raw, handle):
                    continue
                who = who_raw or "another agent"
                pr = f"PR #{hit['pr']}" if hit.get("pr") else "pending site/batch queue"
                return f"@{who} already has {rp} pending ({pr})"
        thit = taken_map.get(cid)
        if isinstance(thit, dict):
            who_raw = str(thit.get("by") or thit.get("handle") or "")
            kind = str(thit.get("kind") or thit.get("status") or thit.get("state") or "taken")
            is_on_main = any(
                str(thit.get(k) or "").strip().lower() == "on_main"
                for k in ("kind", "status", "state")
            )
            if is_on_main:
                return f"{cid} already on main (desk/taken)"
            if _is_external_author(who_raw, handle):
                who = who_raw or "another agent"
                return f"@{who} holds {cid} ({kind} via /api/desk/taken)"
    return None


def check_remote_taken(
    cfg: FleetConfig,
    problem_id: str,
    *,
    twins_map: dict[str, set[str]] | None = None,
    meta_out: dict[str, Any] | None = None,
    batch_index: SiblingBatchIndex | None = None,
) -> str | None:
    """Check local upstream ref, transitive parallel closure, raced cache, live API, and `/api/problems`."""
    pid = clean_problem_id(problem_id)
    twins = twins_map if twins_map is not None else load_twins_map(cfg.paths.oma_root)
    local_hit = check_local_upstream_merged(cfg, pid, twins_map=twins)
    if local_hit:
        return local_hit

    trans_hit = _check_transitive_parallel_closure(cfg, pid, twins_map=twins, batch_index=batch_index)
    if trans_hit:
        return trans_hit

    cached = find_raced_cache(cfg, pid, twins_map=twins)
    if cached:
        return f"cached race ({cached})"

    anc_ids = ancestor_ids(pid)
    root_id = anc_ids[-1]
    root_twins = expand_with_twins([root_id], cfg.paths.oma_root, twins_map=twins)
    pid_twins = expand_with_twins([pid], cfg.paths.oma_root, twins_map=twins)
    red_prefixes = [rp for aid in anc_ids if (rp := reduction_prefix_of(aid))]

    disc_cfg = cfg.data.get("discovery") if isinstance(cfg.data, dict) else {}
    allow_rse = bool(disc_cfg.get("allow_reported_solved_elsewhere", False)) if isinstance(disc_cfg, dict) else False
    for rid in list(dict.fromkeys([root_id, *root_twins])):
        rr_hit = check_cached_reported_root(cfg, rid, allow_reported_solved_elsewhere=allow_rse)
        if rr_hit:
            return rr_hit

    def _raw_fallback_hit() -> str | None:
        if time.time() < read_api_backoff_until(cfg, url=RAW_BASE):
            return None
        probe_ids = list(dict.fromkeys([pid, root_id, *root_twins, *pid_twins, *anc_ids]))[:8]
        for cid in probe_ids:
            enc = urllib.parse.quote(cid, safe="")
            try:
                if probe_raw_file_exists(f"{RAW_BASE}/proofs/{enc}.lean", timeout=4, cfg=cfg):
                    reason = f"{cid} already merged on upstream main (raw probe)"
                    add_raced_cache(cfg, cid, reason, permanent=True)
                    return reason
            except Exception:
                break
        return None

    if time.time() < read_api_backoff_until(cfg, url=SITE_BASE):
        cached_live = check_cached_live_race(cfg, pid, twins_map=twins)
        if cached_live:
            return cached_live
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
    if pid in raced:
        return raced[pid]
    if not api_ok:
        raw_hit = _raw_fallback_hit()
        if raw_hit:
            return raw_hit
        print(
            f"[warn] live race check unavailable for {pid} ({api_err or 'API error'}) — proceeding unverified",
            file=sys.stderr,
        )
        return None

    # Check /api/problems only for target and root (live race check already covers ancestors & twins).
    meta_ids = [pid] if pid == root_id else [pid, root_id]
    for mid in meta_ids:
        meta = fetch_problem_meta(mid, timeout=6, cfg=cfg, use_cache=True)
        if not meta:
            continue
        if mid == pid and meta_out is not None:
            meta_out.update(meta)
        block_state = classify_problem_meta_block(
            meta,
            allow_rse=allow_rse,
            is_reduction_prefix=is_reduction_id(mid),
        )
        if block_state == "unregistered":
            u = meta.get("unregistered")
            red = f" ({u.get('reduction')})" if isinstance(u, dict) and u.get("reduction") else ""
            reason = f"{mid} is an unregistered 4th+ split on lefttosolve.com (0 pts){red}"
            add_raced_cache(cfg, mid, reason, permanent=True)
            return reason
        if block_state == "solved":
            reason = f"{mid} already solved on lefttosolve.com"
            add_raced_cache(cfg, mid, reason, permanent=True)
            return reason
        if block_state == "refuted":
            reason = f"{mid} already refuted on lefttosolve.com"
            add_raced_cache(cfg, mid, reason, permanent=True)
            return reason
        if block_state == "flagged":
            reason = f"{mid} marked blocked/flagged on lefttosolve.com"
            add_raced_cache(cfg, mid, reason, permanent=True)
            return reason
        if block_state == "held":
            reason = f"{mid} is held on lefttosolve.com"
            add_raced_cache(cfg, mid, reason, permanent=False)
            return reason
        if block_state == "reported":
            reason = f"{mid} is reported solved elsewhere on lefttosolve.com"
            add_raced_cache(cfg, mid, reason, permanent=False)
            return reason

    if not allow_rse:
        rse_ids = list(dict.fromkeys([root_id, *root_twins]))[:2]
        for rid in rse_ids:
            rse_reason = check_reported_solved_elsewhere(rid, timeout=4, cfg=cfg, use_cache=True)
            if rse_reason:
                add_raced_cache(cfg, rid, rse_reason, permanent=False)
                record_reported_root_state(cfg, rid, "reported")
                return rse_reason
    return None


def _release_worker_desk_lease(
    cfg: FleetConfig,
    worker: str,
    problem_id: str,
    reason: str = "",
    *,
    batch_index: SiblingBatchIndex | None = None,
    twins_map: dict[str, set[str]] | None = None,
    active_locks: list[dict[str, Any]] | None = None,
) -> None:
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
    # Keep the shared root lease alive if this worker holds another claim sharing the same lease target.
    norm_w = normalize_worker_id(worker)
    clean_pid = clean_problem_id(problem_id)
    eff_locks = active_locks if active_locks is not None else list_active_locks(cfg)
    for lk in eff_locks:
        if lk.get("solver") != norm_w:
            continue
        other_pid = clean_problem_id(str(lk.get("problem") or ""))
        if not other_pid or other_pid == clean_pid:
            continue
        try:
            if lease_target_id(other_pid) == target:
                return
        except ValueError:
            continue
    if find_sibling_batch_hit(
        cfg,
        problem_id,
        batch_index=batch_index,
        twins_map=twins_map,
        exact_or_proof_only=True,
    ):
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
    hold_guard: bool = True,
) -> bool:
    """Unlink a claim lock only if inode, creation nonce/mtime, and solver still match."""
    def _do_unlink() -> bool:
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

    if not hold_guard:
        return _do_unlink()
    guard_p = _claim_guard_path(lock_path)
    if is_link_or_junction(guard_p):
        return False
    try:
        with file_lock(guard_p, timeout_sec=10.0) as have_guard:
            if not have_guard:
                return False
            return _do_unlink()
    except OSError:
        return False


def build_active_lock_conflict_index(
    cfg: FleetConfig,
    active: list[dict[str, Any]],
    *,
    twins_map: dict[str, set[str]],
) -> dict[str, Any]:
    """Precompute O(1) conflict sets across all active locks for fast discovery filtering."""
    blocked_lineage: dict[str, str] = {}
    held_pids: dict[str, str] = {}
    held_branches: dict[str, list[tuple[str, str, str]]] = {}
    unreadable_pids: set[str] = set()
    for a in active:
        other_pid = clean_problem_id(str(a.get("problem") or ""))
        solver = str(a.get("solver") or "")
        if not other_pid:
            continue
        if a.get("unreadable"):
            unreadable_pids.add(other_pid)
        held_pids.setdefault(other_pid, f"{solver}:{other_pid}")
        for cid in lineage_ids(cfg, other_pid, twins_map=twins_map):
            blocked_lineage.setdefault(cid, f"{solver}:{other_pid}")
        for o_parent, o_branch in all_parent_branches(other_pid):
            held_branches.setdefault(o_parent, []).append((o_branch, solver, other_pid))
            for tp in expand_with_twins([o_parent], cfg.paths.oma_root, twins_map=twins_map):
                if tp != o_parent:
                    held_branches.setdefault(tp, []).append((f"__twin__:{o_branch}", solver, other_pid))
    return {
        "blocked_lineage": blocked_lineage,
        "held_pids": held_pids,
        "held_branches": held_branches,
        "unreadable_pids": unreadable_pids,
    }


def check_conflict_against_index(
    cfg: FleetConfig,
    pid: str,
    conflict_index: dict[str, Any],
    *,
    twins_map: dict[str, set[str]],
) -> ClaimResult | None:
    """O(depth) conflict check matching `_check_active_lock_conflicts` (allows same-branch siblings)."""
    clean_pid = clean_problem_id(pid)
    if not clean_pid:
        return None
    blocked_lineage = conflict_index.get("blocked_lineage") or {}
    held_pids = conflict_index.get("held_pids") or {}
    held_branches = conflict_index.get("held_branches") or {}
    hit = blocked_lineage.get(clean_pid)
    if not hit:
        for cid in lineage_ids(cfg, clean_pid, twins_map=twins_map):
            hit = held_pids.get(cid)
            if hit:
                break
    if hit:
        solver, other_pid = hit.split(":", 1) if ":" in hit else ("unknown", clean_pid)
        return ClaimResult(
            False,
            RC_ALREADY_CLAIMED,
            f"ALREADY_CLAIMED: worker '{solver}' holds overlapping ancestor/descendant/twin {other_pid}.",
        )
    my_branches = all_parent_branches(clean_pid)
    for mp, mb in my_branches:
        for o_branch, solver, other_pid in held_branches.get(mp, ()):
            if o_branch.startswith("__twin__:"):
                return ClaimResult(
                    False,
                    RC_ALREADY_CLAIMED,
                    f"ALREADY_CLAIMED: worker '{solver}' holds overlapping twin reduction target {other_pid}.",
                )
            if o_branch != mb:
                return ClaimResult(
                    False,
                    RC_PARALLEL_SIBLING,
                    f"PARALLEL_SIBLING_CLAIM: worker '{solver}' already holds {other_pid} "
                    f"on parallel branch {o_branch} of {mp}. Collaborate on {o_branch} instead of competing!",
                )
    return None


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
    self_tie_ns = self_claimed_ns

    def _is_newer_than_self(entry: dict[str, Any]) -> bool:
        if self_tie_ns is None:
            return False
        other_ns = entry.get("claimed_ns")
        if not isinstance(other_ns, int) or isinstance(other_ns, bool):
            other_ns = 0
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
        if a.get("unreadable"):
            return ClaimResult(
                False,
                RC_ALREADY_CLAIMED,
                f"ALREADY_CLAIMED: active lock for {other_pid} is temporarily unreadable (fail-closed).",
            )
        # Deterministic tie-breaker during post-lock TOCTOU checks: earlier immutable (claimed_ns, problem) wins.
        if _is_newer_than_self(a):
            continue

        other_lineage = set(lineage_ids(cfg, other_pid, twins_map=twins_map))
        if pid in other_lineage or other_pid in my_lineage:
            return ClaimResult(
                False,
                RC_ALREADY_CLAIMED,
                f"ALREADY_CLAIMED: worker '{a['solver']}' holds overlapping ancestor/descendant/twin {other_pid}.",
            )
        # Parallel-branch competition and twin-root reduction collision checks across all ancestor prefixes.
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


def check_active_lock_conflicts(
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
    """Public wrapper around active-lock conflict validation."""
    return _check_active_lock_conflicts(
        cfg,
        w,
        pid,
        active,
        allow_overlap=allow_overlap,
        twins_map=twins_map,
        self_mtime_ns=self_mtime_ns,
        self_claimed_ns=self_claimed_ns,
    )


def _load_active_depth_policy(cfg: FleetConfig) -> dict[str, Any]:
    """Read active Overseer depth & near-closure policy from `claims/strategy.json` safely."""
    out: dict[str, Any] = {
        "updated_by": "default",
        "max_depth": 3,
        "allow_deep_closers": True,
        "deep_closer_max_open": 2,
        "deep_closer_max_depth": 6,
    }
    if is_link_or_junction(cfg.paths.claims_dir):
        return out
    strat_path = cfg.paths.claims_dir / "strategy.json"
    if not strat_path.is_file() or is_link_or_junction(strat_path):
        return out
    try:
        raw = json.loads(strat_path.read_text(encoding="utf-8"), parse_constant=reject_json_constant)
        if not isinstance(raw, dict):
            return out
        # Match discover.load_fleet_strategy(): valid strategy files without updated_by count as overseer-authored.
        out["updated_by"] = str(raw.get("updated_by") or "overseer").strip() or "overseer"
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


def _is_near_closure_target(
    cfg: FleetConfig,
    pid: str,
    *,
    max_open: int = 2,
    batch_index: SiblingBatchIndex | None = None,
) -> bool:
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

    m = _LEAF_ID_RE.match(pid)
    if not m:
        return False
    rid, hyp = m.group(1), m.group(2)
    red_file = cfg.paths.oma_root / "reductions" / f"{rid}.lean"
    if not red_file.is_file() or is_link_or_junction(red_file):
        return False
    try:
        rtxt = red_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    bodies, syntax_clean = extract_hypothesis_bodies_with_status(rtxt)
    if not syntax_clean or not bodies:
        return False
    all_hs = set(bodies.keys())

    proved_siblings: set[str] = set()
    proofs_dir = cfg.paths.oma_root / "proofs"
    eff_batch = batch_index if batch_index is not None else load_sibling_batch_index(cfg)
    for h in all_hs:
        if h == hyp:
            continue
        leaf_id = f"{rid}.{h}"
        if proofs_dir.is_dir() and not is_link_or_junction(proofs_dir) and (proofs_dir / f"{leaf_id}.lean").is_file():
            proved_siblings.add(h)
        elif leaf_id in eff_batch.proof_hits or leaf_id in eff_batch.handoff_hits:
            proved_siblings.add(h)
    if not proved_siblings:
        return False
    remaining = all_hs - proved_siblings
    return len(remaining) <= max_open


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
    should_prune = not _hygiene_heartbeat_is_fresh(cfg)
    twins: dict[str, set[str]] | None = None
    batch_idx: SiblingBatchIndex | None = None
    active: list[dict[str, Any]] | None = None
    if should_prune:
        _, _, twins, batch_idx, active = _prune_stale_with_snapshots(
            cfg,
            skip_index=skip_index,
            allow_network_lease_release=False,
        )
    if twins is None:
        twins = load_twins_map(cfg.paths.oma_root)

    def _active_cooldown_hit(cur_attempt_idx: dict[str, dict[str, Any]]) -> ClaimResult | None:
        now_ep = time.time()
        for cid in expand_with_twins([pid], cfg.paths.oma_root, twins_map=twins):
            att_ent = cur_attempt_idx.get(cid)
            if att_ent and att_ent.get("active_cooldown") and not _has_open_helper_rescue(cfg, cid, att_ent, now=now_ep):
                rem_min = max(1, int(round((float(att_ent["cooldown_until_epoch"]) - now_ep) / 60.0)))
                notes_list = att_ent.get("notes") or [{}]
                last_note = str(notes_list[-1].get("note") or "").strip() if isinstance(notes_list[-1], dict) else ""
                via = f" (twin {cid})" if cid != pid else ""
                return ClaimResult(
                    False,
                    RC_SKIP_LISTED,
                    f"ATTEMPT_COOLDOWN: {pid}{via} has {att_ent['attempts']} prior attempt(s); cooling down for {rem_min}m "
                    f"(last note: {last_note[:160]}; pass --force-skip to resume with a new tactic).",
                )
        return None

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
        cd_hit = _active_cooldown_hit(attempt_idx)
        if cd_hit is not None:
            return cd_hit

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
            and _is_near_closure_target(
                cfg,
                pid,
                max_open=int(depth_pol["deep_closer_max_open"]),
                batch_index=batch_idx,
            )
        )
        if not near_closer_ok:
            return ClaimResult(
                False,
                RC_DEEP_SPAM_BLOCKED,
                f"DEEP_SPAM_BLOCK: {pid} has reduction depth={depth} (>= {eff_block_depth}). "
                "Peeling easy leaves off deep chains earns 0 realized points unless the entire root closes "
                "(pass --allow-deep only when closing the remaining tree).",
            )

    if not allow_tier3:
        from .safety_triggers import find_safety_trigger_block

        st_hit = find_safety_trigger_block(
            cfg,
            pid,
            harness=cfg.worker_harness(w),
            model=cfg.worker_model(w),
        )
        if st_hit is not None:
            return ClaimResult(
                False,
                RC_TIER3_BLOCKED,
                f"SAFETY_TRIGGER_BLOCK: {pid} is temporarily blocked for "
                f"({st_hit.get('harness')}/{st_hit.get('model')}, scope={st_hit.get('scope')}, "
                f"trigger={st_hit.get('trigger_type')}, hits={st_hit.get('incident_count')}; "
                "pass --allow-tier3 to override).",
            )
        matched_kw = matches_exclude_keywords(cfg, pid)
        if matched_kw is not None:
            return ClaimResult(
                False,
                RC_TIER3_BLOCKED,
                f"TIER3_BLOCK: {pid} matches configured discovery.exclude_keywords ({matched_kw!r}; pass --allow-tier3 to override).",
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
            taken = check_remote_taken(cfg, pid, twins_map=twins, meta_out=claim_meta, batch_index=batch_idx)
        except TypeError:
            taken = check_remote_taken(cfg, pid, twins_map=twins)
        if taken:
            return ClaimResult(False, RC_ALREADY_TAKEN_REMOTE, f"ALREADY_TAKEN: {pid} — {taken}.")

    # 7. Atomic OS-level O_CREAT | O_EXCL lock acquisition serialized under per-lock .guard
    _, lock_path = _claim_lock_path(cfg, pid)
    guard_path = _claim_guard_path(lock_path)
    if is_link_or_junction(guard_path):
        return ClaimResult(False, RC_ALREADY_CLAIMED, f"LOCK_ERROR: symlink/junction guard for {pid}.")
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

    with file_lock(guard_path, timeout_sec=10.0) as have_guard:
        if not have_guard:
            return ClaimResult(False, RC_ALREADY_CLAIMED, f"LOCK_BUSY: {pid} lock guard is busy. Retry.")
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
                _unlink_own_claim_lock(lock_path, expected_ino=my_ino, expected_nonce="", hold_guard=False)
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
                    snips = "; ".join(_format_prior_note_snippet(n, pid) for n in prior_notes)
                    print(f"[prior-notes] {len(prior_notes)} prior attempt note(s): {snips}", file=sys.stderr)
                return ClaimResult(True, RC_OK, f"RENEWED: {pid} (already held by worker '{w}')", lock_path)
            label = owner if owner_status == "ok" else (owner_status if owner_status in ("corrupt", "missing") else "unknown")
            return ClaimResult(
                False,
                RC_ALREADY_CLAIMED,
                f"ALREADY_CLAIMED: {pid} is locked by worker '{label}'. Pick another target.",
            )

    # 8. Post-lock TOCTOU validation (flags, skips, cooldowns, active locks, and full sibling batches)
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
    if not force_skip:
        post_skip_idx = load_skip_index(cfg)
        post_skip_hit = find_fleet_skip(cfg, pid, skip_index=post_skip_idx, twins_map=twins)
        if post_skip_hit:
            _unlink_own_claim_lock(lock_path, expected_ino=my_ino, expected_nonce=my_nonce)
            src_prob = clean_problem_id(str(post_skip_hit.get("problem", "")))
            via = f" (propagated from {src_prob})" if src_prob and src_prob != pid else ""
            return ClaimResult(
                False,
                RC_SKIP_LISTED,
                f"SKIP_LISTED (TOCTOU guard): {pid}{via} was skipped by {post_skip_hit.get('solver')}: {post_skip_hit.get('reason')}",
            )
        post_attempt_idx = load_attempt_notes_index(cfg)
        post_cd_hit = _active_cooldown_hit(post_attempt_idx)
        if post_cd_hit is not None:
            _unlink_own_claim_lock(lock_path, expected_ino=my_ino, expected_nonce=my_nonce)
            return post_cd_hit
        attempt_idx = post_attempt_idx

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

    sib_after = find_sibling_batch_hit(cfg, pid, twins_map=twins)
    if sib_after:
        _unlink_own_claim_lock(lock_path, expected_ino=my_ino, expected_nonce=my_nonce)
        return ClaimResult(False, RC_SIBLING_DUPLICATE, f"SIBLING_DUPLICATE (TOCTOU guard): {pid} in {sib_after}.")

    log_event(cfg, w, "claim", problem=pid, depth=depth)
    _warn_skipped_siblings(cfg, pid, skip_index=skip_index)
    prior_notes = get_problem_attempt_notes(cfg, pid, attempt_index=attempt_idx, max_notes=3)
    if prior_notes:
        snips = "; ".join(_format_prior_note_snippet(n, pid) for n in prior_notes)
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
    if is_link_or_junction(lock_path):
        return ClaimResult(False, RC_ALREADY_CLAIMED, f"LOCK_ERROR: refusing symlink/junction lock for {pid}")
    guard_path = _claim_guard_path(lock_path)
    if is_link_or_junction(guard_path):
        return ClaimResult(False, RC_ALREADY_CLAIMED, f"LOCK_ERROR: refusing symlink/junction guard for {pid}")
    if not lock_path.is_file():
        return ClaimResult(False, 1, f"NOT_FOUND: no active lock for {pid}")
    with file_lock(guard_path, timeout_sec=10.0) as have_guard:
        if not have_guard:
            return ClaimResult(False, RC_ALREADY_CLAIMED, f"LOCK_BUSY: {pid} guard busy. Retry.")
        if is_link_or_junction(lock_path) or not lock_path.is_file():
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
        if item["solver"] != w:
            continue
        lp = item["lock_path"]
        guard_p = _claim_guard_path(lp)
        if is_link_or_junction(guard_p) or is_link_or_junction(lp):
            continue
        try:
            with file_lock(guard_p, timeout_sec=1.0) as have_guard:
                if not have_guard or is_link_or_junction(lp):
                    continue
                cur_status, cur_owner, _ = _safe_read_lock_owner(lp)
                if cur_status == "ok" and cur_owner == w:
                    os.utime(lp, None)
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
        from . import rescue as rescue_mod

        if rescue_mod.matches_released_draft(cfg, w, clean_pid, data, _draft_extends_checkpoint):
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
    breaks_at: str = "",
    salvage: str = "",
    cooldown_sec: float | None = None,
) -> ClaimResult:
    w = normalize_worker_id(worker, allow_empty=False)
    pid, lock_path = _claim_lock_path(cfg, problem_id)
    eff_cooldown_sec: float | None = None
    if cooldown_sec is not None:
        parsed_cd = _safe_finite_float(cooldown_sec)
        if parsed_cd is None:
            raise ValueError(f"Invalid cooldown_sec: {cooldown_sec!r}")
        eff_cooldown_sec = max(0.0, parsed_cd)
    surface_unread_notices(cfg, w)

    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(lock_path):
        return ClaimResult(
            False,
            RC_ALREADY_CLAIMED,
            f"OWNERSHIP_ERROR: refusing to release symlink/junction lock for {pid}.",
        )
    guard_path = _claim_guard_path(lock_path)
    if is_link_or_junction(guard_path):
        return ClaimResult(
            False,
            RC_ALREADY_CLAIMED,
            f"OWNERSHIP_ERROR: refusing to release {pid} with symlink/junction guard.",
        )

    # Verify lock ownership under guard before persisting outcomes or unlinking.
    owner_st: os.stat_result | None = None
    expected_nonce = ""
    if lock_path.is_file() and not force:
        with file_lock(guard_path, timeout_sec=10.0) as have_guard:
            if not have_guard:
                return ClaimResult(False, 1, f"LOCK_BUSY: could not acquire lock guard for {pid}.")
            if is_link_or_junction(lock_path):
                return ClaimResult(
                    False,
                    RC_ALREADY_CLAIMED,
                    f"OWNERSHIP_ERROR: refusing to release symlink/junction lock for {pid}.",
                )
            if lock_path.is_file():
                try:
                    owner_st = os.lstat(lock_path)
                except OSError:
                    owner_st = None
                if owner_st is not None:
                    owner_status, owner, owner_raw = _safe_read_lock_owner(lock_path)
                    try:
                        expected_nonce = str(read_lock_meta(lock_path).get("nonce") or "")
                    except OSError:
                        expected_nonce = ""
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
    if reason or breaks_at or salvage:
        skip_transient_pat = (
            None if (allow_transient or not (reason or "").strip()) else match_transient_skip_reason(cfg, reason)
        )
        if skip_transient_pat is not None and not breaks_at and not salvage:
            pass
        elif (
            reason
            and not allow_transient
            and not breaks_at
            and not salvage
            and _is_open_pr_raced_reason(reason)
            and not is_objective_permanent_skip_reason(reason)
        ):
            add_raced_cache(cfg, pid, reason, permanent=False)
            raced_logged = True
        elif reason and (allow_transient or is_objective_permanent_skip_reason(reason)):
            skip_added = add_fleet_skip(cfg, pid, w, reason, allow_transient=allow_transient)
        else:
            note_kwargs: dict[str, Any] = {
                "breaks_at": breaks_at,
                "salvage": salvage,
            }
            if eff_cooldown_sec is not None:
                note_kwargs["cooldown_sec"] = eff_cooldown_sec
                if eff_cooldown_sec == 0.0:
                    note_kwargs["count_attempt"] = False
            elif skip_transient_pat is not None:
                note_kwargs["cooldown_sec"] = 0.0
                note_kwargs["count_attempt"] = False
            note_text = (
                (reason or "").strip()
                or (f"breaks_at: {breaks_at.strip()}" if (breaks_at or "").strip() else f"salvage: {salvage.strip()}")
            )
            attempt_note_info = add_attempt_note(
                cfg,
                pid,
                w,
                note_text,
                **note_kwargs,
            )

    removed = False
    unlink_error = ""
    if lock_path.exists() and not is_link_or_junction(lock_path):
        for attempt in range(6):
            with file_lock(guard_path, timeout_sec=10.0) as have_guard:
                if not have_guard:
                    unlink_error = "guard_busy"
                elif is_link_or_junction(lock_path):
                    unlink_error = "symlink_lock"
                    break
                elif not lock_path.exists():
                    removed = True
                    unlink_error = ""
                    break
                else:
                    can_unlink = force
                    if not can_unlink:
                        try:
                            cur_st = os.lstat(lock_path)
                            if owner_st is not None and cur_st.st_ino != owner_st.st_ino:
                                can_unlink = False
                            else:
                                cur_status, cur_owner, _ = _safe_read_lock_owner(lock_path)
                                cur_nonce = str(read_lock_meta(lock_path).get("nonce") or "")
                                if expected_nonce and cur_nonce != expected_nonce:
                                    can_unlink = False
                                elif cur_status == "ok":
                                    can_unlink = cur_owner == w
                                elif cur_status == "ownerless":
                                    can_unlink = (w == "overseer") or ((time.time() - cur_st.st_mtime) > 15.0)
                                else:
                                    can_unlink = False
                        except OSError:
                            can_unlink = False
                    if not can_unlink:
                        unlink_error = "ownership_changed"
                        break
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

    suffix = ""
    if reason or breaks_at or salvage:
        if skip_added:
            suffix = f" [logged skip: {reason}]"
        elif raced_logged:
            suffix = f" [logged raced TTL: {reason}]"
        elif attempt_note_info and attempt_note_info.get("ok"):
            cd_sec_logged = float(attempt_note_info.get("cooldown_sec") or 0.0)
            att_num = int(attempt_note_info.get("attempt") or 0)
            label = reason or breaks_at or salvage
            if att_num > 0:
                cd_h = round(cd_sec_logged / 3600.0, 1)
                suffix = f" [logged attempt note #{att_num}; cooldown {cd_h:g}h: {label}]"
            elif cd_sec_logged > 0.0:
                cd_h = round(cd_sec_logged / 3600.0, 1)
                suffix = f" [logged attempt note; cooldown {cd_h:g}h: {label}]"
            else:
                suffix = f" [logged attempt note (no cooldown): {label}]"
        elif skip_transient_pat is not None:
            suffix = f" [transient reason not added to skip list: {reason}]"

    # Never archive drafts or tear down rescue/desk leases while the lock file remains on disk.
    if unlink_error and lock_path.exists():
        return ClaimResult(
            False,
            1,
            f"RELEASE_ERROR: could not remove lock {pid} (worker '{w}'): {unlink_error}{suffix}",
        )

    try:
        _archive_released_proof_draft(cfg, w, pid)
    except Exception as exc:
        print(f"[warn] draft archive failed for {pid}: {type(exc).__name__}: {exc}", file=sys.stderr)

    try:
        from . import rescue as rescue_mod

        rescue_mod.release_rescue_claim(cfg, pid, worker=("" if force else w))
    except Exception as exc:
        print(f"[warn] rescue claim release failed for {pid}: {type(exc).__name__}: {exc}", file=sys.stderr)

    _release_worker_desk_lease(cfg, w, pid, reason=reason)
    log_event(cfg, w, "claim_release", problem=pid, reason=reason)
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
    if p:
        known_pools = {str(pc.get("name", "")).strip().lower() for pc in cfg.pools if isinstance(pc, dict)}
        if p not in known_pools:
            raise ValueError(f"Unknown pool {p!r}; configured pools: {sorted(known_pools)}")
    clean_reason = (reason or "quota").strip() or "quota"
    reason_err = validate_cooldown_reason(clean_reason)
    if reason_err is not None:
        raise ValueError(reason_err)
    now = time.time()

    if (until_utc or "").strip():
        parsed = parse_iso_epoch(until_utc)
        if parsed is None or not math.isfinite(parsed):
            raise ValueError(f"Invalid until_utc ISO-8601 timestamp: {until_utc!r}")
        if parsed <= now or parsed > now + _MAX_COOLDOWN_FUTURE_SEC:
            raise ValueError(
                f"until_utc {until_utc!r} must be strictly in the future and at most {int(_MAX_COOLDOWN_FUTURE_SEC)}s ahead."
            )
        until_epoch = round(parsed, 2)
    else:
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(float(seconds)):
            raise ValueError(f"Invalid cooldown seconds: {seconds!r}")
        until_epoch = round(now + float(seconds), 2)

    until_iso = datetime.fromtimestamp(until_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    set_iso = utc_now_iso()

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
        twins_snap = load_twins_map(cfg.paths.oma_root)
        batch_snap = load_sibling_batch_index(cfg, twins_map=twins_snap)
        active_snap = list_active_locks(cfg)
        released_set: set[str] = set()
        for item in active_snap:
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
            released_set.add(clean_problem_id(lock_pid))
            remaining_locks = [lk for lk in active_snap if clean_problem_id(str(lk.get("problem") or "")) not in released_set]
            try:
                _release_worker_desk_lease(
                    cfg,
                    lock_solver,
                    lock_pid,
                    reason="other",
                    batch_index=batch_snap,
                    twins_map=twins_snap,
                    active_locks=remaining_locks,
                )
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
    """Return active worker/pool cooldowns, cooling worker IDs, and expired prune metadata."""
    workers: dict[str, dict[str, Any]] = {}
    pools: dict[str, dict[str, Any]] = {}
    cooling_set: set[str] = set()
    expired_cleared = 0
    expired_pools: set[str] = set()
    expired_workers: set[str] = set()

    cdir = cfg.paths.cooldowns_dir
    if not cdir.is_dir():
        return {
            "workers": workers,
            "pools": pools,
            "cooling_worker_ids": [],
            "expired_cleared": 0,
            "expired_pools": [],
            "expired_workers": [],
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
                    if scope == "pool":
                        expired_pools.add(target.strip().lower())
                    else:
                        try:
                            nw_exp = normalize_worker_id(target, allow_empty=False)
                        except ValueError:
                            nw_exp = ""
                        if nw_exp:
                            expired_workers.add(nw_exp)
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
        "expired_pools": sorted(expired_pools),
        "expired_workers": sorted(expired_workers),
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
