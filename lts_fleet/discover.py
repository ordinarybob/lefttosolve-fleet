"""Central shallow-tree & direct-root queue refresher and O(1) sharded worker dispatcher.

Eliminates decentralized discovery shopping and zero-realized-point traps without ever running
`git log -- <path>`, `git show`, or `git ls-tree -l` on partial clones:
  - Coordinates blobless upstream fetches under `claims/send.lock` and reads newest `refs/oma/*` / `upstream/main`
  - Uses single-pass `os.scandir()` file-size scans, untouched `P3` gem tractability scoring,
    and pluggable `$0` pre-flight statement auditing
  - Applies two-phase optimistic transitive parallel-reduction closure without treating bare
    reductions as solved proofs
  - Uses weighted family round-robin & balanced multi-tier slates, pool-tier & rescue routing,
    and dynamic active-pool sharding excluding workers in quota cooldown.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

from . import auditor, claims, http_util, rescue
from .resources import hidden_subprocess_kwargs, host_boot_id, lock_owner_is_alive, process_start_id
from .claims import (
    ancestor_ids,
    build_active_lock_conflict_index,
    check_conflict_against_index,
    check_live_race_status,
    clean_problem_id,
    compute_transitively_closed_nodes,
    expand_with_twins,
    extract_handoff_problem_ids,
    extract_hypothesis_bodies_with_status,
    find_raced_cache,
    find_sibling_batch_hit,
    is_filtered_target_name,
    is_paused,
    is_problem_skipped,
    is_reduction_id,
    list_active_locks,
    load_raced_index,
    load_sibling_batch_index,
    load_skip_index,
    load_twins_map,
    matches_exclude_keywords,
    parse_batch_tsv_entries,
    reduction_depth,
    reduction_prefix_of,
    resolve_newest_upstream_ref,
    resolve_upstream_sha,
)
from .config import (
    FleetConfig,
    acquire_reapable_lock,
    atomic_write_text,
    ensure_contained_path,
    file_lock,
    is_link_or_junction,
    normalize_worker_id,
    reject_json_constant,
    release_reapable_lock,
    validate_problem_id,
)
from .events import log_event, surface_unread_notices, utc_now_iso
from .http_util import RAW_BASE, download_file

_DEFAULT_DOWNLOAD_FILE = download_file
from .lean_syntax import mask_lean_string_literals, strip_lean_comments
from .cargo_pack import load_cargo_pack_discovery_priors
from .reaper import load_family_telemetry_adjustments

COMPACT_MIN_BYTES = 220
COMPACT_MAX_BYTES = 32768  # 32 KiB
P3_COMPACT_BODY_MAX_CHARS = 320
P3_HIGH_TRACTABILITY_THRESHOLD = 30.0
_MAX_STMT_READ_BYTES = int(getattr(auditor, "MAX_STATEMENT_BYTES", 262144))
_STMT_AUDIT_CACHE_VERSION = 2
_STMT_AUDIT_CACHE_MAX_ENTRIES = 20000
_RED_BODY_CACHE_VERSION = 2
_RED_BODY_CACHE_MAX_ENTRIES = 150000
_RED_BODY_CACHE_MAX_ENTRY_BYTES = 65536
_LAZY_FETCH_MAX_ATTEMPTS = 250
_LAZY_FETCH_MAX_CONSEC_FAILURES = 3
_LAZY_FETCH_NEG_CACHE_TTL_SEC = 900.0
_LAZY_FETCH_NEG_CACHE_MAX_ENTRIES = 2000
_HIGH_SPLIT_RID_RE = re.compile(r"\.R([4-9]|\d{2,})\b")
_UNREGISTERED_RIDS_CACHE_NAME = ".unregistered_rids_cache.json"
_UNREGISTERED_RIDS_CACHE_MAX_ENTRIES = 5000
_UNREGISTERED_TRUE_TTL_SEC = 7.0 * 86400.0
_UNREGISTERED_FALSE_TTL_SEC = 6.0 * 3600.0
_DEFAULT_MAX_QUEUE_AGE_SEC = 3600.0
_REFRESH_THREAD_STATE = threading.local()

_HYP_DEF_RE = re.compile(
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
_INT_STR_RE = re.compile(r"^-?\d+$")
_TOP_DECL_BOUNDARY_RE = re.compile(
    r"^(?:@\[[^\]]*\]\s*)*"
    r"(?:(?:private|protected|noncomputable|partial|unsafe|scoped|local)\s+)*"
    r"(?:def|theorem|lemma|abbrev|structure|class|inductive|instance|axiom|example|"
    r"end|namespace|section|open|variable|universe|set_option|#)\b",
    re.M,
)
_ERDOS_SOLVED_RE = re.compile(r"^(?:proved|disproved|solved)\b", re.I)
_ERDOS_UNPROVABLE_RE = re.compile(r"not\s+provable|not\s+disprovable|independent", re.I)
_ZFC_UNDECIDABLE_RE = re.compile(
    r"independent\s+of\s+(?:the\s+axioms\s+of\s+)?zfc|"
    r"\bundecidable\b|"
    r"unprovable\s+in\s+zfc|"
    r"zfc[-\s]+independent",
    re.I,
)

_BOUNDED_RANGE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:≤|<=)\s*(?:\d+|2\s*\^|[A-Z]\b)"),
    re.compile(r"\bFin\s+(?:\d+|\(?[A-Za-z_]\w*)"),
    re.compile(r"\bFinset\.range\b"),
    re.compile(r"\b(?:Finset\.|Set\.)?Icc\b"),
    re.compile(r"<\s*2\s*\^"),
)
_ALWAYS_URGENT_FAST_TAGS: frozenset[str] = frozenset({"SELF_PROVED"})
_VETTED_URGENT_FAST_TAGS: frozenset[str] = frozenset({"NOT_NONEMPTY", "VACUOUS"})
_URGENT_FAST_TAGS: frozenset[str] = _ALWAYS_URGENT_FAST_TAGS | _VETTED_URGENT_FAST_TAGS
_SMALL_BOUND_RE = re.compile(
    r"(?:≤|<=|<)\s*(?:[1-4]\d{2}|[1-9]\d?)\b|"
    r"\bFin\s+(?:[1-2]\d|3[0-2]|[1-9])\b|"
    r"\bFinset\.range\s+(?:[1-4]\d{2}|[1-9]\d?)\b|"
    r"\bIcc\s+\d+\s+(?:[1-4]\d{2}|[1-9]\d?)\b"
)
_FIN_OVER_32_RE = re.compile(r"\bFin\s+\(?\s*(?:3[3-9]|[4-9]\d|\d{3,})\b")
_LARGE_EXP_OR_NUM_RE = re.compile(
    r"\^\s*\(?\s*(?:[1-9]\d+|[6-9])\s*\)?\b|\b(?:10|2)\s*\^\s*\(?\s*(?:1[6-9]|[2-9]\d)\s*\)?\b|\b\d{5,}\b"
)
_FORALL_BINDER_GROUP_RE = re.compile(
    r"(?:∀|forall)\s*((?:[\(\{][^)\}]*[\)\}][ \t]*)+|[A-Za-z_]\w*(?:[ \t]+[A-Za-z_]\w*)*[ \t]*:[ \t]*(?:ℕ|Nat|ℤ|Int)\b)"
)
_TYPED_NAT_INT_SEG_RE = re.compile(r"([A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*)\s*:\s*(ℕ|Nat|ℤ|Int)\b")
_LOWER_ONLY_FORALL_RE = re.compile(
    r"(?:∀|forall)\s*\(?\s*([A-Za-z_]\w*)\s*(?:>|≥|>=)\s*\d+"
)
_SYNTHETIC_300_SPLIT_RE = re.compile(r"\b[A-Za-z_]\w*(?:\s+0)?\s*(?:≤|<=)\s*300\b")
_DEGEN_SEQ0_300_SPLIT_RE = re.compile(r"\b[A-Za-z_]\w*\s+0\s*(?:≤|<=)\s*300\b")
_NON_FINITE_DOMAIN_RE = re.compile(
    r"[ℝℂℚ]|\b(?:Real|Complex|MetricSpace|CompactSpace|SmoothProj|atTop|Tendsto|Filter|Infinite)\b|Set\.Infinite"
)
_SETTLED_EXCLUDED_FILES: frozenset[str] = frozenset({"not_open.json", "community_reports.json", "oeis.json"})


def _top_level_conclusion(body: str) -> str:
    """Return the portion of a Prop body after the final depth-0 arrow (`→` / `->`)."""
    txt = (body or "").strip()
    depth = 0
    last_end = 0
    i = 0
    n = len(txt)
    while i < n:
        ch = txt[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}" and depth > 0:
            depth -= 1
        elif depth == 0:
            if ch == "→":
                last_end = i + 1
            elif ch == "-" and i + 1 < n and txt[i + 1] == ">":
                last_end = i + 2
                i += 1
        i += 1
    return txt[last_end:].strip()


def _has_unbounded_nat_int_quantifier(body: str) -> bool:
    for gm in _FORALL_BINDER_GROUP_RE.finditer(body):
        group_txt = gm.group(1)
        scope = body[gm.end() :]
        for sm in _TYPED_NAT_INT_SEG_RE.finditer(group_txt):
            typ = sm.group(2)
            is_int = typ in ("ℤ", "Int")
            for var in sm.group(1).split():
                esc = re.escape(var)
                has_upper = bool(
                    re.search(
                        rf"\b{esc}\s*(?:≤|<=|<)\s*(?:[1-4]\d{{2}}|[1-9]\d?)\b|"
                        rf"\b{esc}\s*∈\s*(?:Finset\.range|Icc|\[)",
                        scope,
                    )
                )
                if not has_upper:
                    return True
                if is_int:
                    has_lower = bool(
                        re.search(
                            rf"(?:-?\d+\s*(?:≤|<=|<)\s*\b{esc}\b|\b{esc}\s*(?:≥|>=|>)\s*-?\d+|\b{esc}\s*∈\s*(?:Icc|\[))",
                            scope,
                        )
                    )
                    if not has_lower:
                        return True
    for m in _LOWER_ONLY_FORALL_RE.finditer(body):
        var = m.group(1)
        scope = body[m.end() :]
        if not re.search(
            rf"\b{re.escape(var)}\s*(?:≤|<=|<)\s*(?:[1-4]\d{{2}}|[1-9]\d?)\b|"
            rf"\b{re.escape(var)}\s*∈\s*(?:Finset\.range|Icc|\[)",
            scope,
        ):
            return True
    return False


def _extract_self_proved_hs(raw_text: str) -> list[str]:
    if not raw_text:
        return []
    code = mask_lean_string_literals(strip_lean_comments(raw_text.replace("\r\n", "\n").replace("\r", "\n")))
    return sorted(
        {m.group(1) for m in re.finditer(r"\b(?:private\s+)?(?:theorem|lemma)\s+\w+\s*:\s*(H[1-9]\d*)\s*:=", code)},
        key=lambda h: int(h[1:]),
    )


def extract_fast_tags(
    raw_text: str,
    hs: list[str],
    bodies: dict[str, str],
    *,
    self_proved_hs: set[str] | frozenset[str] | None = None,
) -> dict[str, list[str]]:
    """Detect zero-I/O leaf patterns already present inside a reduction text."""
    tags: dict[str, list[str]] = {}
    sp_set = (
        self_proved_hs
        if self_proved_hs is not None
        else set(_extract_self_proved_hs(raw_text))
    )
    for h in hs:
        body = bodies.get(h, "") or ""
        t: list[str] = []
        if h in sp_set:
            t.append("SELF_PROVED")
        concl = _top_level_conclusion(body)
        if re.match(r"^(?:¬\s*Nonempty\b|IsEmpty\b)", concl):
            t.append("NOT_NONEMPTY")
        if re.search(r"¬\s*\(?[^→\n]{0,40}\.Nonempty\b\s*(?:→|->)", body) or re.match(
            r"^(?:¬\s*\(?[^→\n]{0,40}\.Nonempty\b|¬\s*Function\.Injective\b)",
            concl,
        ):
            t.append("VACUOUS")
        finite_body = _SYNTHETIC_300_SPLIT_RE.sub("", body)
        if (
            not _DEGEN_SEQ0_300_SPLIT_RE.search(body)
            and not _NON_FINITE_DOMAIN_RE.search(finite_body)
            and not _FIN_OVER_32_RE.search(finite_body)
            and not _LARGE_EXP_OR_NUM_RE.search(finite_body)
            and _SMALL_BOUND_RE.search(finite_body)
            and not _has_unbounded_nat_int_quantifier(finite_body)
        ):
            t.append("FINITE")
        if t:
            tags[h] = t
    return tags


def _compact_preview(text: str, limit: int = 420) -> str:
    s = " ".join((text or "").split())
    if len(s) <= limit:
        return s
    return s[: max(0, limit - 3)].rstrip() + "..."
_EXISTENTIAL_RE = re.compile(r"∃|\bExists\b")
_UNIVERSAL_RE = re.compile(r"∀|\bforall\b")
_NUMERIC_CONST_RE = re.compile(r"(?<![A-Za-z0-9_'])\d+(?![A-Za-z0-9_'])")

_REDUCTION_LEAF_RE = re.compile(r"^(.+\.R\d+)\.(H\d+)$")
_REDUCTION_CHILD_RE = re.compile(r"^(.+\.R\d+)\.(H\d+)\.R\d+$")
_REDUCTION_PARENT_RE = re.compile(r"^(.+)\.R\d+$")


def is_famous_or_filtered_target(
    pid: str,
    *,
    cfg: FleetConfig | None = None,
    harness: str = "",
    model: str = "default",
) -> bool:
    """Return True only if `pid` matches an active scoped safety trigger for `(harness, model)`."""
    return is_filtered_target_name(pid, cfg=cfg, harness=harness, model=model)


STRATEGY_FILENAME = "strategy.json"
VALID_DIFFICULTY_TIERS: tuple[str, ...] = ("T1", "T2", "T3")
_VALID_STRATEGY_MODES: tuple[str, ...] = ("tree", "root", "both")
_VALID_OVERRIDE_SOURCES: tuple[str, ...] = ("overseer", "auto")


def grade_candidate_tier(cand: dict[str, Any]) -> str:
    """Objectively grade a target candidate into T1 (high-closure/easier), T2 (standard), or T3 (hard)."""
    src = str(cand.get("source") or "").strip().lower()
    kind = str(cand.get("kind") or "").strip().lower()
    tier_str = str(cand.get("tier") or "")
    open_leaves = _safe_int(cand.get("open_leaves"), 0)
    depth = _safe_int(cand.get("depth"), 0)
    prior_attempts = _safe_int(cand.get("prior_attempts"), 0)
    diff_raw = cand.get("difficulty")
    difficulty: int | None = (
        None if diff_raw is None or isinstance(diff_raw, bool) else _safe_int(diff_raw, 50)
    )
    fs_raw = cand.get("file_size")
    file_size: int | None = (
        None if fs_raw is None or isinstance(fs_raw, bool) else _safe_int(fs_raw, 0)
    )
    proven_helpers = _safe_int(cand.get("proven_helpers", cand.get("proven_helper_count")), 0)
    has_reductions = bool(cand.get("has_reductions"))

    if (
        (src == "rescue" and proven_helpers >= 1 and cand.get("rescue_viable", True))
        or (
            prior_attempts < 2
            and (
                (
                    src == "tree"
                    and tier_str in ("P0_own_partial", "P0a_known_closers")
                    and 1 <= open_leaves <= 2
                    and depth <= 3
                )
                or (
                    src == "tree"
                    and (bool(cand.get("true_last_leaf")) or bool(cand.get("has_urgent_fast_win")))
                    and depth <= 3
                )
                or (
                    src == "tree"
                    and cand.get("convergence_reason") == "active_sibling"
                    and depth <= 2
                )
                or (
                    kind in ("warmup", "known", "settled_known")
                    and (difficulty is None or difficulty <= 35)
                    and (file_size is None or file_size <= 12288)
                    and depth <= 3
                )
                or (
                    src == "root"
                    and difficulty is not None
                    and difficulty <= 25
                    and (file_size is None or file_size <= 12288)
                )
                or (
                    src == "root"
                    and kind != "open"
                    and not has_reductions
                    and prior_attempts == 0
                    and file_size is not None
                    and 220 <= file_size <= 4096
                    and (difficulty is None or difficulty <= 50)
                )
            )
        )
    ):
        return "T1"
    if (
        (src == "rescue" and cand.get("rescue_viable") is False)
        or (difficulty is not None and difficulty > 60)
        or (
            src == "tree"
            and depth >= 4
            and not (open_leaves == 1 and kind in ("known", "warmup", "settled_known") and depth <= 5)
        )
        or (
            src == "root"
            and kind == "open"
            and (
                (difficulty is not None and difficulty > 50)
                or (file_size is not None and file_size > 12288)
                or not has_reductions
            )
        )
        or (src == "root" and file_size is not None and file_size > 32768)
    ):
        return "T3"
    return "T2"
_NON_VIABLE_RESCUE_REASON_RE = re.compile(
    r"(?i)\b(?:open\s+barrier|open\s+research\s+core|likely\s+unsatisfiable|unsatisfiable|"
    r"unprovable|reported\s+solved\s+elsewhere|already\s+solved|false\s+statement|counterexample)\b"
)
_MAX_VIABLE_RESCUE_BYTES = 65536
_MAX_VIABLE_RESCUE_ATTEMPTS = 2
_REDUCTION_PARENT_NODE_RE = re.compile(r"^(.+)\.R\d+$")
_LEAF_PARENT_SPLIT_RE = re.compile(r"^(.+)\.(H\d+)$")


def _compute_root_open_leaves(
    rid: str,
    open_hs_len: int,
    rid_open_hs_map: dict[str, set[str]],
) -> tuple[int | None, int]:
    """Return `(root_open_leaves, ancestor_open_siblings)` for reduction `rid`."""
    cur = rid
    ancestor_open = 0
    while True:
        mr = _REDUCTION_PARENT_NODE_RE.match(cur)
        if not mr:
            return None, ancestor_open
        parent_node = mr.group(1)
        mh = _LEAF_PARENT_SPLIT_RE.match(parent_node)
        if not mh:
            return open_hs_len + ancestor_open, ancestor_open
        prid, phyp = mh.group(1), mh.group(2)
        p_open = rid_open_hs_map.get(prid)
        if p_open is None:
            return None, ancestor_open
        ancestor_open += sum(1 for h in p_open if h != phyp)
        cur = prid


def _classify_rescue_viability(
    bundle: dict[str, Any],
    *,
    root_kind: str = "",
    tq_item: dict[str, Any] | None = None,
) -> tuple[bool, int, str]:
    """Classify a rescue bundle into `(viable, rank, tag)` where lower rank converges faster."""
    pid = clean_problem_id(str(bundle.get("problem_id") or ""))
    depth = reduction_depth(pid)
    attempts = _safe_int(bundle.get("attempts"), 0)
    reason = str(bundle.get("reason") or "")
    analysis = bundle.get("analysis") if isinstance(bundle.get("analysis"), dict) else {}
    byte_size = _safe_int(analysis.get("byte_size", bundle.get("lean_size")), 0)
    helpers = _safe_int(analysis.get("proven_helper_count"), 0)

    tq_tier = str(tq_item.get("tier") or "") if isinstance(tq_item, dict) else ""
    tq_root_open = tq_item.get("root_open_leaves") if isinstance(tq_item, dict) else None
    is_p0_closer = tq_tier in ("P0_own_partial", "P0a_known_closers") and (
        depth <= 2 or (isinstance(tq_root_open, int) and not isinstance(tq_root_open, bool) and tq_root_open <= 2)
    )

    if root_kind == "open":
        return False, 3, "open_conjecture"
    if _NON_VIABLE_RESCUE_REASON_RE.search(reason):
        return False, 3, "non_viable_reason"
    if attempts > _MAX_VIABLE_RESCUE_ATTEMPTS:
        return False, 3, "repeated_failures"
    if byte_size > _MAX_VIABLE_RESCUE_BYTES:
        return False, 3, "oversized_draft"
    if depth > 1 and not is_p0_closer:
        return False, 3, "deep_branch"

    if is_p0_closer or root_kind in ("known", "settled_known", "warmup"):
        return True, 0, "p0_or_known_rescue"
    if depth <= 1 and attempts <= 1 and 1 <= helpers <= 40 and byte_size <= 32768:
        return True, 1, "viable_shallow_rescue"
    return True, 2, "viable_rescue_retry"


_VALID_FAMILY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_HIGH_YIELD_ROOT_FAMILIES: frozenset[str] = frozenset(
    {"mo", "mse", "arxiv", "opg", "oeis", "erdos", "wp", "burdzy", "aist"}
)
_ANTI_SPAM_MAX_DEPTH = 10
DEFAULT_FLEET_STRATEGY: dict[str, Any] = {
    "primary_mode": "tree",
    "max_depth": 3,
    "allow_deep_closers": True,
    "deep_closer_max_open": 2,
    "deep_closer_max_depth": 6,
    "prefer_fast_wins": True,
    "prefer_untouched_gems": True,
    "avoid_h4_leftovers": True,
    "include_rescues": True,
    "boost_families": [],
    "suppress_families": [],
    "worker_overrides": {},
    "rationale": "",
    "updated_utc": "",
    "updated_by": "default",
}


def _normalize_family_list(raw: Any) -> list[str]:
    if raw is None:
        return []
    seq = [raw] if isinstance(raw, str) else (raw if isinstance(raw, (list, tuple, set)) else None)
    if seq is None:
        raise ValueError("Family list must be a list of strings.")
    out: list[str] = []
    seen: set[str] = set()
    for item in seq:
        if not isinstance(item, str):
            continue
        for part in item.split(","):
            clean = part.strip().lower()
            if not clean:
                continue
            if not _VALID_FAMILY_NAME_RE.fullmatch(clean):
                raise ValueError(f"Invalid family name {part!r}: must match ^[a-z0-9][a-z0-9_-]{{0,31}}$.")
            if clean not in seen:
                seen.add(clean)
                out.append(clean)
                if len(out) >= 20:
                    return out
    return out


def _normalize_strategy_dict(cfg: FleetConfig, raw: Any, *, existing: dict[str, Any] | None = None) -> dict[str, Any]:
    block_depth = _safe_int(cfg.data.get("discovery", {}).get("block_depth_gte"), 4)
    explicit_depth = (
        (isinstance(raw, dict) and raw.get("max_depth") is not None)
        or str((existing or {}).get("updated_by") or "") != "default"
        or str((raw or {}).get("updated_by") or "") != "default"
    )
    max_allowed_depth = (
        _ANTI_SPAM_MAX_DEPTH if explicit_depth else max(1, min(_ANTI_SPAM_MAX_DEPTH, block_depth - 1))
    )
    base: dict[str, Any] = dict(DEFAULT_FLEET_STRATEGY)
    base["max_depth"] = min(3, max(1, min(_ANTI_SPAM_MAX_DEPTH, block_depth - 1)))
    if isinstance(existing, dict):
        base.update(existing)
    if not isinstance(raw, dict):
        return base

    out = dict(base)
    out["boost_families"] = list(base.get("boost_families") or [])
    out["suppress_families"] = list(base.get("suppress_families") or [])
    out["worker_overrides"] = {
        str(k): dict(v)
        for k, v in (base.get("worker_overrides") or {}).items()
        if isinstance(v, dict)
    }

    if "primary_mode" in raw and raw["primary_mode"] is not None:
        pm = str(raw["primary_mode"]).strip().lower()
        if pm not in _VALID_STRATEGY_MODES:
            raise ValueError(f"primary_mode must be one of {_VALID_STRATEGY_MODES}, got {raw['primary_mode']!r}.")
        out["primary_mode"] = pm

    if "max_depth" in raw and raw["max_depth"] is not None:
        if isinstance(raw["max_depth"], bool):
            raise ValueError("max_depth must be an integer.")
        md = int(raw["max_depth"])
        out["max_depth"] = max(1, min(max_allowed_depth, md))
    else:
        out["max_depth"] = max(1, min(max_allowed_depth, _safe_int(out.get("max_depth"), min(3, max_allowed_depth))))

    if "deep_closer_max_open" in raw and raw["deep_closer_max_open"] is not None:
        if isinstance(raw["deep_closer_max_open"], bool):
            raise ValueError("deep_closer_max_open must be an integer.")
        out["deep_closer_max_open"] = max(1, min(4, int(raw["deep_closer_max_open"])))
    else:
        out["deep_closer_max_open"] = max(1, min(4, _safe_int(out.get("deep_closer_max_open"), 2)))

    if "deep_closer_max_depth" in raw and raw["deep_closer_max_depth"] is not None:
        if isinstance(raw["deep_closer_max_depth"], bool):
            raise ValueError("deep_closer_max_depth must be an integer.")
        out["deep_closer_max_depth"] = max(max(out["max_depth"], 1), min(_ANTI_SPAM_MAX_DEPTH, int(raw["deep_closer_max_depth"])))
    else:
        out["deep_closer_max_depth"] = max(
            max(out["max_depth"], 1),
            min(_ANTI_SPAM_MAX_DEPTH, _safe_int(out.get("deep_closer_max_depth"), max(out["max_depth"], 6))),
        )

    for bkey in ("allow_deep_closers", "prefer_fast_wins", "prefer_untouched_gems", "avoid_h4_leftovers", "include_rescues"):
        if bkey in raw and raw[bkey] is not None:
            if not isinstance(raw[bkey], bool):
                raise ValueError(f"{bkey} must be a boolean.")
            out[bkey] = raw[bkey]

    if "boost_families" in raw:
        out["boost_families"] = _normalize_family_list(raw["boost_families"])
    if "suppress_families" in raw:
        out["suppress_families"] = _normalize_family_list(raw["suppress_families"])

    if "worker_overrides" in raw and raw["worker_overrides"] is not None:
        wov = raw["worker_overrides"]
        if not isinstance(wov, dict):
            raise ValueError("worker_overrides must be an object mapping worker IDs to override objects.")
        norm_wov: dict[str, dict[str, Any]] = {}
        for wk, wv in wov.items():
            nw = normalize_worker_id(str(wk), allow_empty=False)
            if wv is None:
                continue
            if not isinstance(wv, dict):
                raise ValueError(f"worker_overrides[{wk!r}] must be an object.")
            entry: dict[str, Any] = {}
            if "mode" in wv and wv["mode"] is not None:
                wm = str(wv["mode"]).strip().lower()
                if wm not in _VALID_STRATEGY_MODES:
                    raise ValueError(f"worker_overrides[{wk!r}].mode must be one of {_VALID_STRATEGY_MODES}.")
                entry["mode"] = wm
            if "boost_families" in wv:
                entry["boost_families"] = _normalize_family_list(wv["boost_families"])
            if "suppress_families" in wv:
                entry["suppress_families"] = _normalize_family_list(wv["suppress_families"])
            if "include_rescues" in wv and wv["include_rescues"] is not None:
                if not isinstance(wv["include_rescues"], bool):
                    raise ValueError(f"worker_overrides[{wk!r}].include_rescues must be a boolean.")
                entry["include_rescues"] = wv["include_rescues"]
            if "prefer_tiers" in wv and wv["prefer_tiers"] is not None:
                raw_pt = wv["prefer_tiers"]
                if not isinstance(raw_pt, (list, tuple)):
                    raise ValueError(f"worker_overrides[{wk!r}].prefer_tiers must be a list of difficulty tiers.")
                norm_pt: list[str] = []
                for t_item in raw_pt:
                    t_norm = str(t_item or "").strip().upper()
                    if t_norm not in VALID_DIFFICULTY_TIERS:
                        raise ValueError(
                            f"worker_overrides[{wk!r}].prefer_tiers entries must be in {VALID_DIFFICULTY_TIERS}, got {t_item!r}."
                        )
                    if t_norm not in norm_pt:
                        norm_pt.append(t_norm)
                if norm_pt:
                    entry["prefer_tiers"] = norm_pt
            if "source" in wv and wv["source"] is not None:
                src_norm = str(wv["source"]).strip().lower()
                if src_norm not in _VALID_OVERRIDE_SOURCES:
                    raise ValueError(
                        f"worker_overrides[{wk!r}].source must be one of {_VALID_OVERRIDE_SOURCES}, got {wv['source']!r}."
                    )
                entry["source"] = src_norm
            if "auto_reason" in wv and wv["auto_reason"] is not None:
                ar = str(wv["auto_reason"]).strip()[:200]
                if ar:
                    entry["auto_reason"] = ar
            if "auto_updated_epoch" in wv and wv["auto_updated_epoch"] is not None:
                if isinstance(wv["auto_updated_epoch"], bool):
                    raise ValueError(f"worker_overrides[{wk!r}].auto_updated_epoch must be a number.")
                aue = _safe_float(wv["auto_updated_epoch"], -1.0)
                if aue >= 0.0:
                    entry["auto_updated_epoch"] = round(aue, 2)
            if entry:
                norm_wov[nw] = entry
        out["worker_overrides"] = norm_wov

    if "rationale" in raw and raw["rationale"] is not None:
        out["rationale"] = str(raw["rationale"]).strip()[:500]

    return out


def _strategy_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / STRATEGY_FILENAME


def load_fleet_strategy(cfg: FleetConfig) -> dict[str, Any]:
    """Load validated Overseer-governed fleet targeting strategy (`claims/strategy.json`)."""
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return _normalize_strategy_dict(cfg, {})
    path = _strategy_path(cfg)
    if is_link_or_junction(path) or not path.is_file():
        return _normalize_strategy_dict(cfg, {})
    try:
        raw = _loads_strict_json(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return _normalize_strategy_dict(cfg, {})
        norm = _normalize_strategy_dict(cfg, raw)
        norm["updated_utc"] = str(raw.get("updated_utc") or "")
        norm["updated_by"] = str(raw.get("updated_by") or "overseer")
        return norm
    except (OSError, UnicodeDecodeError, ValueError, TypeError):
        return _normalize_strategy_dict(cfg, {})


def save_fleet_strategy(
    cfg: FleetConfig,
    patch: dict[str, Any],
    *,
    updated_by: str = "overseer",
) -> dict[str, Any]:
    """Merge and atomically persist Overseer targeting strategy updates to `claims/strategy.json`."""
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        raise ValueError(f"Refusing symlink/junction claims directory: {claims_dir}")
    path = _strategy_path(cfg)
    if is_link_or_junction(path):
        raise ValueError(f"Refusing symlink/junction strategy file: {path}")
    lock_path = path.with_name(f".{path.name}.lock")
    if is_link_or_junction(lock_path):
        raise ValueError(f"Refusing symlink/junction strategy lock: {lock_path}")
    claims_dir.mkdir(parents=True, exist_ok=True)
    with file_lock(lock_path, timeout_sec=5.0) as have_lock:
        if not have_lock:
            raise TimeoutError(f"Timed out acquiring lock for {path}")
        if path.is_file():
            try:
                raw_existing = _loads_strict_json(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
                raise ValueError(f"Refusing to overwrite unreadable/corrupt strategy file {path}: {exc}") from exc
            if not isinstance(raw_existing, dict):
                raise ValueError(f"Refusing to overwrite invalid strategy file {path}: expected JSON object.")
            existing = _normalize_strategy_dict(cfg, raw_existing)
            existing["updated_utc"] = str(raw_existing.get("updated_utc") or "")
            existing["updated_by"] = str(raw_existing.get("updated_by") or "overseer")
        else:
            existing = _normalize_strategy_dict(cfg, {})
        merged_patch = dict(patch or {})
        if "worker_overrides" in merged_patch and isinstance(merged_patch["worker_overrides"], dict):
            base_wov = dict(existing.get("worker_overrides") or {})
            for wk, wv in merged_patch["worker_overrides"].items():
                nw = normalize_worker_id(str(wk), allow_empty=False)
                if wv is None:
                    base_wov.pop(nw, None)
                else:
                    base_wov[nw] = wv
            merged_patch["worker_overrides"] = base_wov
        if merged_patch.pop("clear_worker_overrides", False):
            merged_patch["worker_overrides"] = {}
        updated = _normalize_strategy_dict(cfg, merged_patch, existing=existing)
        updated["updated_utc"] = utc_now_iso()
        updated["updated_by"] = str(updated_by or "overseer").strip()[:64] or "overseer"
        atomic_write_text(path, json.dumps(updated, indent=2, allow_nan=False) + "\n")
        return updated


def reset_fleet_strategy(cfg: FleetConfig, *, updated_by: str = "overseer") -> dict[str, Any]:
    """Reset `claims/strategy.json` back to empirical defaults."""
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        raise ValueError(f"Refusing symlink/junction claims directory: {claims_dir}")
    path = _strategy_path(cfg)
    if is_link_or_junction(path):
        raise ValueError(f"Refusing symlink/junction strategy file: {path}")
    lock_path = path.with_name(f".{path.name}.lock")
    claims_dir.mkdir(parents=True, exist_ok=True)
    with file_lock(lock_path, timeout_sec=5.0) as have_lock:
        if not have_lock:
            raise TimeoutError(f"Timed out acquiring lock for {path}")
        fresh = _normalize_strategy_dict(cfg, {})
        fresh["updated_utc"] = utc_now_iso()
        fresh["updated_by"] = str(updated_by or "overseer").strip()[:64] or "overseer"
        atomic_write_text(path, json.dumps(fresh, indent=2, allow_nan=False) + "\n")
        return fresh


def extract_root_family(problem_id: str) -> str:
    """Normalize a problem/reduction ID into its root family bucket for round-robin balancing."""
    root = re.sub(r"\.R\d+.*$", "", clean_problem_id(problem_id))
    low = root.lower()
    if low.startswith("mo-"):
        return "mo"
    if low.startswith("mse-"):
        return "mse"
    if low.startswith("arxiv-"):
        return "arxiv"
    if low.startswith("oeis-") or low.startswith("oeisa"):
        return "oeis"
    if low.startswith("opg-"):
        return "opg"
    if low.startswith("erdos"):
        return "erdos"
    if low.startswith(("wp-", "wpc-")):
        return "wp"
    if low.startswith("burdzy-"):
        return "burdzy"
    if low.startswith("aist-"):
        return "aist"
    if "." in root or (root and root[:1].isupper()):
        head = re.sub(r"\d+.*$", "", root.split(".", 1)[0]).lower()
        return head or "catalog"
    return "community"


def _safe_oma_lean_path(oma_root: Path, subdir: str, raw_id: str) -> tuple[str, Path] | None:
    """Validate `raw_id` and return `(validated_id, contained_path)` under `oma_root / subdir`, or None."""
    try:
        safe_id = validate_problem_id(raw_id)
    except ValueError:
        return None
    base_dir = oma_root / subdir
    try:
        contained = ensure_contained_path(
            base_dir / f"{safe_id}.lean",
            base_dir,
            allow_missing=True,
        )
    except ValueError:
        return None
    return safe_id, contained


def _loads_strict_json(text: str) -> Any:
    return json.loads(text, parse_constant=reject_json_constant)


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val) if math.isfinite(val) else default
    if isinstance(val, str):
        s = val.strip()
        if s and _INT_STR_RE.fullmatch(s):
            try:
                return int(s)
            except ValueError:
                return default
    return default


def _safe_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool):
        return default
    if isinstance(val, (int, float)):
        try:
            fv = float(val)
        except (OverflowError, ValueError, TypeError):
            return default
        return fv if math.isfinite(fv) else default
    if isinstance(val, str):
        try:
            fv = float(val.strip())
        except ValueError:
            return default
        return fv if math.isfinite(fv) else default
    return default


def _scan_lean_dir_with_mtime(dir_path: Path) -> tuple[dict[str, tuple[Path, int]], dict[str, int]]:
    """Single-pass `os.scandir()` collecting `{stem: (Path, size_bytes)}` and `{stem: mtime_ns}`."""
    out: dict[str, tuple[Path, int]] = {}
    mtimes: dict[str, int] = {}
    if not dir_path.is_dir() or is_link_or_junction(dir_path):
        return out, mtimes
    try:
        with os.scandir(dir_path) as it:
            for entry in it:
                name = entry.name
                if not name.endswith(".lean"):
                    continue
                entry_path = Path(entry.path)
                if is_link_or_junction(entry_path):
                    continue
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                stem = name[:-5]
                out[stem] = (entry_path, int(st.st_size))
                mtimes[stem] = int(st.st_mtime_ns)
    except OSError:
        pass
    return out, mtimes


def _scan_lean_dir(dir_path: Path) -> dict[str, tuple[Path, int]]:
    """Single-pass `os.scandir()` collecting `{stem: (Path, size_bytes)}` for `.lean` files."""
    out, _ = _scan_lean_dir_with_mtime(dir_path)
    return out


def _file_size_tractability_bonus(size_bytes: int | None) -> float:
    """Score file-size compactness, prioritizing tractable `220 B – 32 KiB` files."""
    if size_bytes is None:
        return 0.0
    if size_bytes <= 0:
        return -25.0
    if COMPACT_MIN_BYTES <= size_bytes <= 4096:
        return 12.0
    if 4096 < size_bytes <= 12288:
        return 8.0
    if 12288 < size_bytes <= COMPACT_MAX_BYTES:
        return 4.0
    if size_bytes < COMPACT_MIN_BYTES:
        return 0.0
    if size_bytes <= 98304:
        return -10.0
    return -20.0


def _git_ls_tree_names(oma_root: Path, subdir: str, git_bin: str = "git", ref: str = "") -> list[str] | None:
    """List immediate `.lean` stems in `<ref>:<subdir>/`, returning `None` on git errors or timeouts."""
    if not (oma_root / ".git").exists():
        return []
    use_ref = ref or resolve_newest_upstream_ref(oma_root, git_bin=git_bin)
    if not use_ref:
        return None
    try:
        res = subprocess.run(
            [git_bin, "-C", str(oma_root), "ls-tree", "--name-only", use_ref, f"{subdir}/"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            **hidden_subprocess_kwargs(),
        )
        if res.returncode != 0:
            return None
        out: list[str] = []
        prefix = f"{subdir}/"
        for line in res.stdout.splitlines():
            s = line.strip()
            if s.startswith(prefix) and s.endswith(".lean"):
                out.append(s[len(prefix) : -5])
        return out
    except Exception:
        return None


_DEFAULT_GIT_LS_TREE_NAMES = _git_ls_tree_names


def _git_ls_tree_names_many(
    oma_root: Path,
    subdirs: tuple[str, ...],
    git_bin: str = "git",
    ref: str = "",
) -> dict[str, list[str]] | None:
    """Batch-list immediate `.lean` stems across multiple subdirectories in one `git ls-tree` call."""
    if not subdirs:
        return {}
    if _git_ls_tree_names is not _DEFAULT_GIT_LS_TREE_NAMES:
        out_patched: dict[str, list[str]] = {}
        for sub in subdirs:
            names = _git_ls_tree_names(oma_root, sub, git_bin=git_bin, ref=ref)
            if names is None:
                return None
            out_patched[sub] = list(names)
        return out_patched

    if not (oma_root / ".git").exists():
        return None
    use_ref = ref or resolve_newest_upstream_ref(oma_root, git_bin=git_bin)
    if not use_ref:
        return None
    try:
        res = subprocess.run(
            [git_bin, "-C", str(oma_root), "ls-tree", "--name-only", use_ref, "--", *(f"{s}/" for s in subdirs)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            **hidden_subprocess_kwargs(),
        )
        if res.returncode != 0:
            return None
        out: dict[str, list[str]] = {s: [] for s in subdirs}
        prefixes = tuple((s, f"{s}/") for s in subdirs)
        for line in res.stdout.splitlines():
            s = line.strip()
            if not s.endswith(".lean"):
                continue
            for sub, prefix in prefixes:
                if s.startswith(prefix):
                    out[sub].append(s[len(prefix) : -5])
                    break
        return out
    except Exception:
        return None


def maybe_write_multi_pack_index(
    cfg: FleetConfig,
    repo_dir: Path,
    *,
    min_interval_sec: int = 2880,
) -> bool:
    """Run `git -C <repo_dir> multi-pack-index write` at most once per `min_interval_sec` (non-fatal, quiet).

    Returns True when the maintenance command executed and exited 0, False if skipped or failed.
    """
    try:
        repo = Path(repo_dir)
        if not (repo / ".git").exists():
            return False

        interval = max(0, int(min_interval_sec))
        repo_key = hashlib.sha256(str(repo.resolve()).encode("utf-8")).hexdigest()[:12]
        stamp_path = cfg.paths.claims_dir / f".midx_stamp_{repo_key}.json"
        now = time.time()

        if interval > 0 and stamp_path.is_file():
            try:
                stamp = _loads_strict_json(stamp_path.read_text(encoding="utf-8", errors="replace"))
                last_ts = _safe_float(stamp.get("ts_epoch"), 0.0) if isinstance(stamp, dict) else 0.0
                if last_ts > 0.0 and (now - last_ts) < interval:
                    return False
            except Exception:
                pass

        git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
        res = subprocess.run(
            [git_bin, "-C", str(repo), "multi-pack-index", "write"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        if res.returncode == 0:
            try:
                cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
                atomic_write_text(
                    stamp_path,
                    json.dumps({"ts_epoch": round(now, 2), "utc": utc_now_iso()}, separators=(",", ":")) + "\n",
                )
            except OSError:
                pass
            return True
        return False
    except Exception:
        return False


def _load_catalog_sources_checked(oma_root: Path) -> tuple[dict[str, dict[str, Any]], str | None]:
    """Load `data/catalog.json` with upstream `lint.py` erdosState promotion, surfacing parse/schema errors."""
    out: dict[str, dict[str, Any]] = {}
    cat_path = oma_root / "data" / "catalog.json"
    if not cat_path.is_file():
        return out, None
    try:
        raw = _loads_strict_json(cat_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return out, f"catalog.json: {exc}"
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict):
        probs = raw.get("problems")
        if not isinstance(probs, list):
            return out, "catalog.json: expected list or dict with list 'problems'"
        items = probs
    else:
        return out, f"catalog.json: expected list or dict, got {type(raw).__name__}"
    for it in items:
        if not isinstance(it, dict):
            continue
        raw_id = it.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            continue
        pid = raw_id.strip()
        rec = dict(it)
        kind = rec.get("kind") if isinstance(rec.get("kind"), str) else ""
        erdos_state = rec.get("erdosState") if isinstance(rec.get("erdosState"), str) else ""
        if kind == "open" and ".variants." not in pid and _ERDOS_SOLVED_RE.search(erdos_state):
            rec["kind"] = "known"
        out[pid] = rec
    return out, None


def _load_catalog_sources(oma_root: Path) -> dict[str, dict[str, Any]]:
    """Map root problem id -> catalog metadata applying upstream `lint.py` erdosState promotion."""
    out, err = _load_catalog_sources_checked(oma_root)
    if err:
        print(f"[warn] {err}", file=sys.stderr)
    return out


def _entry_is_zfc_undecidable(val: Any, *, depth: int = 0) -> bool:
    if depth > 5:
        return False
    if isinstance(val, str):
        return bool(_ZFC_UNDECIDABLE_RE.search(val))
    if isinstance(val, dict):
        return any(_entry_is_zfc_undecidable(v, depth=depth + 1) for v in val.values())
    if isinstance(val, (list, tuple, set, frozenset)):
        return any(_entry_is_zfc_undecidable(v, depth=depth + 1) for v in val)
    return False


def _load_settled_elsewhere_sets_checked(oma_root: Path) -> tuple[set[str], set[str], list[str]]:
    """Return `(settled_known_ids, zfc_undecidable_ids, errors)` from `data/settled_elsewhere*`."""
    known: set[str] = set()
    zfc_excluded: set[str] = set()
    errors: list[str] = []
    files: list[Path] = []
    top_file = oma_root / "data" / "settled_elsewhere.json"
    if top_file.is_file():
        files.append(top_file)
    se_dir = oma_root / "data" / "settled_elsewhere"
    if se_dir.is_dir():
        for jf in sorted(se_dir.rglob("*.json")):
            if "not_handed_out" in jf.parts or jf.name.lower() in _SETTLED_EXCLUDED_FILES:
                continue
            files.append(jf)
    for jf in files:
        try:
            raw = _loads_strict_json(jf.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{jf.name}: {exc}")
            continue
        if isinstance(raw, dict):
            entries = raw.get("entries")
            if isinstance(entries, dict):
                for k, v in entries.items():
                    if not isinstance(k, str) or not k.strip():
                        continue
                    pid = k.strip()
                    if _entry_is_zfc_undecidable(v):
                        zfc_excluded.add(pid)
                    else:
                        known.add(pid)
            elif isinstance(entries, list):
                for item in entries:
                    if isinstance(item, str) and item.strip():
                        known.add(item.strip())
                    elif isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"].strip():
                        pid = item["id"].strip()
                        if _entry_is_zfc_undecidable(item):
                            zfc_excluded.add(pid)
                        else:
                            known.add(pid)
            elif entries is not None:
                errors.append(f"{jf.name}: invalid 'entries' type {type(entries).__name__}")
            else:
                for k, v in raw.items():
                    if k in ("about", "entries", "meta", "updated", "description"):
                        continue
                    if not isinstance(k, str) or not k.strip():
                        continue
                    pid = k.strip()
                    if _entry_is_zfc_undecidable(v):
                        zfc_excluded.add(pid)
                    else:
                        known.add(pid)
        elif isinstance(raw, list):
            for item in raw:
                if isinstance(item, str) and item.strip():
                    known.add(item.strip())
                elif isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"].strip():
                    pid = item["id"].strip()
                    if _entry_is_zfc_undecidable(item):
                        zfc_excluded.add(pid)
                    else:
                        known.add(pid)
        else:
            errors.append(f"{jf.name}: expected dict or list, got {type(raw).__name__}")
    known.difference_update(zfc_excluded)
    return known, zfc_excluded, errors


def _load_settled_elsewhere_sets(oma_root: Path) -> tuple[set[str], set[str]]:
    """Return `(settled_known_ids, zfc_undecidable_ids)` from `data/settled_elsewhere*`."""
    known, zfc_excluded, errors = _load_settled_elsewhere_sets_checked(oma_root)
    for err in errors:
        print(f"[warn] {err}", file=sys.stderr)
    return known, zfc_excluded


def _load_settled_known_ids(oma_root: Path) -> set[str]:
    """Load maintainer-verified settled-elsewhere problem IDs, excluding ZFC-independent/undecidable entries."""
    known, _ = _load_settled_elsewhere_sets(oma_root)
    return known


def _load_open_review_checked(oma_root: Path) -> tuple[dict[str, set[str]], str | None]:
    """Load `content/open_review.json` into `({'confirmed', 'flagged', 'known'}, error_or_none)`."""
    out: dict[str, set[str]] = {"confirmed": set(), "flagged": set(), "known": set()}
    or_path = oma_root / "content" / "open_review.json"
    if not or_path.is_file():
        return out, None
    try:
        raw = _loads_strict_json(or_path.read_text(encoding="utf-8", errors="replace"))
    except Exception as exc:
        return out, f"open_review.json: {exc}"
    if not isinstance(raw, dict):
        return out, f"open_review.json: expected dict, got {type(raw).__name__}"
    for bucket in ("confirmed", "flagged", "known"):
        val = raw.get(bucket)
        if isinstance(val, dict):
            for k in val.keys():
                if not isinstance(k, str):
                    continue
                cid = clean_problem_id(k)
                if cid:
                    out[bucket].add(cid)
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    cid = clean_problem_id(item)
                    if cid:
                        out[bucket].add(cid)
                elif isinstance(item, dict) and isinstance(item.get("id"), str):
                    cid = clean_problem_id(item["id"])
                    if cid:
                        out[bucket].add(cid)
    return out, None


def _load_open_review(oma_root: Path) -> dict[str, set[str]]:
    """Load `content/open_review.json` into `{'confirmed': set, 'flagged': set, 'known': set}`."""
    out, err = _load_open_review_checked(oma_root)
    if err:
        print(f"[warn] {err}", file=sys.stderr)
    return out


def _meta_signature(metadata: dict[str, Any] | None, *, auditor_enabled: bool) -> str:
    if not auditor_enabled:
        return "__no_audit__"
    if not metadata:
        return ""
    try:
        encoded = json.dumps(metadata, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        return ""
    return hashlib.sha256(encoded.encode("utf-8", errors="replace")).hexdigest()[:16]


def _load_statement_metadata(
    oma_root: Path,
    root_id: str,
    *,
    catalog: dict[str, dict[str, Any]] | None = None,
    open_review: dict[str, set[str]] | None = None,
) -> dict[str, Any] | None:
    """Unified statement metadata loader delegating to `auditor.load_statement_metadata`."""
    clean_root = re.sub(r"\.R\d+.*$", "", clean_problem_id(root_id))
    if not clean_root:
        return None
    try:
        safe_root = validate_problem_id(clean_root)
    except ValueError:
        return None

    meta: dict[str, Any] = {}
    loader = getattr(auditor, "load_statement_metadata", None)
    if callable(loader):
        try:
            loaded = loader(
                safe_root,
                oma_root=oma_root,
                catalog_index=catalog,
                flagged_map=(open_review.get("flagged") if open_review is not None else None),
            )
            if isinstance(loaded, dict):
                meta.update(loaded)
        except TypeError:
            try:
                loaded = loader(safe_root, oma_root=oma_root)
                if isinstance(loaded, dict):
                    meta.update(loaded)
            except Exception:
                pass
        except Exception:
            pass

    if catalog is not None and safe_root in catalog:
        entry = catalog.get(safe_root)
        if isinstance(entry, dict) and entry:
            for ek, ev in entry.items():
                meta.setdefault(ek, ev)

    if open_review is not None:
        flagged = open_review.get("flagged", set())
        confirmed = open_review.get("confirmed", set())
        if safe_root in flagged:
            meta["open_review"] = "flagged"
        elif safe_root in confirmed and "open_review" not in meta:
            meta["open_review"] = "confirmed"

    return meta if meta else None


def _ours_done_and_held_problems(cfg: FleetConfig) -> tuple[set[str], set[str]]:
    """Return `(ours_done_ids, known_held_ids)` keeping held proofs separate from solved/credited sets."""
    ours: set[str] = set()
    held: set[str] = set()
    for oma_repo in cfg.paths.all_oma_repos():
        bdir = oma_repo / ".oma" / "batch"
        for bf in ("queue.tsv", "sending.tsv", "sent.tsv", "site.tsv"):
            fp = bdir / bf
            rels, _ = parse_batch_tsv_entries(fp, is_site_tsv=(bf == "site.tsv"))
            for rp in rels:
                if rp.startswith("proofs/") and rp.endswith(".lean"):
                    pid = rp[len("proofs/") : -5]
                    if pid and not is_reduction_id(pid):
                        ours.add(pid)
    done_idx_ids, trust_done_index = claims.load_done_index_ids(cfg)
    for pid in done_idx_ids:
        if pid and not is_reduction_id(pid):
            ours.add(pid)
    if not trust_done_index:
        done_dir = cfg.paths.handoff_done
        backfill_ids: list[str] = []
        seen_bf: set[str] = set()
        scan_ok = True
        if done_dir.is_dir() and not is_link_or_junction(done_dir):
            try:
                for jf in done_dir.glob("*.json"):
                    for pid in extract_handoff_problem_ids(jf, include_reductions=True):
                        if not pid:
                            continue
                        if pid not in seen_bf:
                            seen_bf.add(pid)
                            backfill_ids.append(pid)
                        if not is_reduction_id(pid):
                            ours.add(pid)
            except OSError:
                scan_ok = False
        if scan_ok:
            claims._write_done_index_seeded_marker(cfg, has_entries=bool(done_idx_ids), backfill_ids=backfill_ids)

    for hdir in (cfg.paths.handoff_pending, cfg.paths.handoff_processing):
        if not hdir.is_dir():
            continue
        for jf in hdir.glob("*.json"):
            for pid in extract_handoff_problem_ids(jf, include_reductions=False):
                if pid and not is_reduction_id(pid):
                    ours.add(pid)

    # Read credited proof IDs into `ours` and held proof IDs separately into `held` for P0_own_partial seeding.
    for prof_name, list_key in (("profile_snapshot.json", "known_credited_ids"), ("credited_archive.json", "ids")):
        prof_path = cfg.paths.claims_dir / prof_name
        if not prof_path.is_file() or is_link_or_junction(prof_path):
            continue
        try:
            raw_prof = json.loads(prof_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if isinstance(raw_prof, dict):
            raw_ids = raw_prof.get(list_key)
            if prof_name == "profile_snapshot.json" and isinstance(raw_prof.get("known_held_ids"), list):
                for raw_id in raw_prof["known_held_ids"]:
                    if not isinstance(raw_id, str):
                        continue
                    pid = clean_problem_id(raw_id)
                    if pid and not is_reduction_id(pid):
                        held.add(pid)
        else:
            raw_ids = raw_prof if isinstance(raw_prof, list) else None
        if not isinstance(raw_ids, list):
            continue
        for raw_id in raw_ids:
            if not isinstance(raw_id, str):
                continue
            pid = clean_problem_id(raw_id)
            if pid and not is_reduction_id(pid):
                ours.add(pid)
    held_priority_path = cfg.paths.claims_dir / "held_priority.json"
    if held_priority_path.is_file() and not is_link_or_junction(held_priority_path):
        try:
            raw_hp = json.loads(held_priority_path.read_text(encoding="utf-8", errors="replace"))
            hp_ids = raw_hp.get("ids") if isinstance(raw_hp, dict) else (raw_hp if isinstance(raw_hp, list) else None)
            if isinstance(hp_ids, list):
                for raw_id in hp_ids:
                    if not isinstance(raw_id, str):
                        continue
                    pid = clean_problem_id(raw_id)
                    if pid and not is_reduction_id(pid):
                        held.add(pid)
        except Exception:
            pass

    held.difference_update(ours)
    return ours, held


def _ours_done_problems(cfg: FleetConfig) -> set[str]:
    """Return proof IDs already accepted/queued by this fleet (excluding bare reductions & held proofs)."""
    ours, _ = _ours_done_and_held_problems(cfg)
    return ours


def _extract_hypothesis_bodies_with_status(raw: str) -> tuple[dict[str, str], bool]:
    """Delegate contiguous H1..Hk extraction to shared `claims.extract_hypothesis_bodies_with_status`."""
    return extract_hypothesis_bodies_with_status(raw)


def _extract_hypothesis_bodies_from_text(raw: str) -> dict[str, str]:
    """Extract `{Hk: prop_body}` for top-level `def`/`abbrev Hk : Prop :=` declarations after stripping comments."""
    bodies, _ = _extract_hypothesis_bodies_with_status(raw)
    return bodies


def _extract_hypothesis_bodies_and_status(path: Path) -> tuple[dict[str, str], bool]:
    if not path.is_file():
        return {}, False
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}, False
    return _extract_hypothesis_bodies_with_status(raw)


def _extract_hypothesis_bodies(path: Path) -> dict[str, str]:
    bodies, _ = _extract_hypothesis_bodies_and_status(path)
    return bodies


def _count_hypotheses_in_file(path: Path) -> list[str]:
    """Extract contiguous top-level `def`/`abbrev H1..Hk : Prop :=` (`k >= 2`) after stripping Lean comments."""
    bodies, syntax_clean = _extract_hypothesis_bodies_and_status(path)
    if not bodies or not syntax_clean:
        return []
    return sorted(bodies.keys(), key=lambda s: int(s[1:]))


def score_hypothesis_tractability(
    body: str,
    *,
    file_size: int | None = None,
    is_confirmed_open: bool = False,
) -> float:
    """Score a reduction hypothesis body for boundedness, constructive witnesses, constants, and compactness."""
    score = _file_size_tractability_bonus(file_size)
    if is_confirmed_open:
        score += 15.0

    compact = " ".join((body or "").split())
    if not compact:
        return round(score, 2)

    # Compact body length bonus (<= 320 chars sweet spot)
    blen = len(compact)
    if blen <= 160:
        score += 20.0
    elif blen <= P3_COMPACT_BODY_MAX_CHARS:
        score += 14.0
    elif blen <= 640:
        score += 4.0
    elif blen <= 1200:
        score -= 8.0
    else:
        score -= 16.0

    # Bounded-range signals (≤ N, Fin N, Finset.range, Icc, < 2^)
    bounded_hits = sum(1 for pat in _BOUNDED_RANGE_PATTERNS if pat.search(compact))
    if bounded_hits > 0:
        score += min(35.0, 20.0 + 5.0 * bounded_hits)

    # Constructive existential signal (∃)
    if _EXISTENTIAL_RE.search(compact):
        score += 18.0
        if not _UNIVERSAL_RE.search(compact) or compact.startswith(("∃", "Exists")):
            score += 6.0

    # Concrete numeric constants
    nums = set(_NUMERIC_CONST_RE.findall(compact))
    if nums:
        nontrivial_nums = [n for n in nums if n not in ("0", "1")]
        if nontrivial_nums:
            score += min(18.0, 10.0 + 2.0 * len(nontrivial_nums))
        else:
            score += 6.0

    return round(score, 2)


def _extract_statement_features(raw_txt: str, *, stripped_text: str | None = None) -> dict[str, Any]:
    """Compute statement scoring features with at most one comment strip."""
    stripped = stripped_text if stripped_text is not None else strip_lean_comments(raw_txt)
    compact = " ".join(stripped.split())
    return {
        "has_raw": bool(raw_txt),
        "compact_len": len(compact),
        "bounded": any(pat.search(compact) for pat in _BOUNDED_RANGE_PATTERNS),
        "existential": bool(_EXISTENTIAL_RE.search(compact)),
        "nontrivial_num": any(n not in ("0", "1") for n in _NUMERIC_CONST_RE.findall(compact)),
    }


def _score_from_statement_features(
    features: dict[str, Any] | None,
    *,
    file_size: int | None = None,
    difficulty: int = 50,
    kind: str = "community",
    is_confirmed_open: bool = False,
    audit_result: dict[str, Any] | None = None,
) -> float:
    diff_clamped = max(0, min(100, _safe_int(difficulty, 50)))
    score = (100 - diff_clamped) * 0.35 + _file_size_tractability_bonus(file_size)

    if kind == "warmup":
        score += 18.0
    elif kind in ("known", "settled_known"):
        score += 12.0
    if is_confirmed_open:
        score += 15.0

    if isinstance(features, dict) and features.get("has_raw"):
        clen = _safe_int(features.get("compact_len"), 0)
        if clen <= 400:
            score += 10.0
        elif clen <= 1000:
            score += 4.0
        elif clen > 3000:
            score -= 8.0
        if features.get("bounded"):
            score += 12.0
        if features.get("existential"):
            score += 8.0
        if features.get("nontrivial_num"):
            score += 6.0

    if isinstance(audit_result, dict) and str(audit_result.get("severity", "")).lower() == "warn":
        score -= 10.0 * _safe_float(audit_result.get("score"), 0.5)

    return round(score, 2)


def _score_statement_text(
    raw: str | None,
    *,
    file_size: int | None = None,
    difficulty: int = 50,
    kind: str = "community",
    is_confirmed_open: bool = False,
    audit_result: dict[str, Any] | None = None,
    stripped_text: str | None = None,
    features: dict[str, Any] | None = None,
) -> float:
    """Compute tractability score for a depth-0 root statement candidate."""
    eff_features = features
    if eff_features is None and raw:
        eff_features = _extract_statement_features(raw, stripped_text=stripped_text)
    return _score_from_statement_features(
        eff_features,
        file_size=file_size,
        difficulty=difficulty,
        kind=kind,
        is_confirmed_open=is_confirmed_open,
        audit_result=audit_result,
    )


def _ancestor_reduction_ids(pid: str) -> list[str]:
    """Return all reduction prefixes `...Rm` along the ancestor chain of `pid`."""
    out: list[str] = []
    cur = clean_problem_id(pid)
    while cur:
        rp = reduction_prefix_of(cur)
        if not rp:
            break
        if rp not in out:
            out.append(rp)
        m = _REDUCTION_PARENT_RE.match(rp)
        cur = m.group(1) if m else ""
    return out


def _statement_auditor_enabled(cfg: FleetConfig) -> bool:
    disc = cfg.data.get("discovery")
    if isinstance(disc, dict) and "statement_auditor" in disc:
        return bool(disc["statement_auditor"])
    return True


def _stmt_audit_cache_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / "statement_audit_cache.json"


def _red_body_cache_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / "reduction_body_cache.json"


def _neg_fetch_cache_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / ".reduction_fetch_neg_cache.json"


def _load_stmt_audit_cache(cfg: FleetConfig) -> dict[str, dict[str, Any]]:
    path = _stmt_audit_cache_path(cfg)
    if not path.is_file():
        return {}
    try:
        raw = _loads_strict_json(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {}
    if not isinstance(raw, dict) or raw.get("version") != _STMT_AUDIT_CACHE_VERSION:
        return {}
    entries = raw.get("entries")
    if not isinstance(entries, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for k, v in entries.items():
        if not isinstance(k, str) or not isinstance(v, dict):
            continue
        if not isinstance(v.get("mtime_ns"), int) or isinstance(v.get("mtime_ns"), bool):
            continue
        if not isinstance(v.get("size"), int) or isinstance(v.get("size"), bool):
            continue
        meta_sig = v.get("meta_sig")
        if not isinstance(meta_sig, str):
            continue
        res = v.get("result")
        if res is not None and not isinstance(res, dict):
            continue
        feats = v.get("features")
        if feats is not None and not isinstance(feats, dict):
            continue
        out[k] = v
    return out


def _save_versioned_entries_cache_locked(
    cfg: FleetConfig,
    path: Path,
    version: int,
    updates: dict[str, dict[str, Any]],
    max_entries: int,
) -> None:
    if not updates or is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(path):
        return
    lock_path = path.with_name(path.name + ".lock")
    if is_link_or_junction(lock_path):
        return
    try:
        cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        with file_lock(lock_path, timeout_sec=5.0) as have_lock:
            if not have_lock or is_link_or_junction(path):
                return
            merged: dict[str, dict[str, Any]] = {}
            if path.is_file():
                try:
                    raw = _loads_strict_json(path.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(raw, dict) and raw.get("version") == version and isinstance(raw.get("entries"), dict):
                        for k, v in raw["entries"].items():
                            if isinstance(k, str) and isinstance(v, dict):
                                merged[k] = v
                except Exception:
                    pass
            now_ts = round(time.time(), 2)
            for k, v in updates.items():
                if not isinstance(v, dict):
                    continue
                item = dict(v)
                item.setdefault("ts", now_ts)
                prev = merged.get(k)
                if prev is None or _safe_float(item.get("ts"), 0.0) >= _safe_float(prev.get("ts"), 0.0):
                    merged[k] = item
            if len(merged) > max_entries:
                ranked = sorted(
                    merged.items(),
                    key=lambda kv: (_safe_float(kv[1].get("ts"), 0.0), _safe_int(kv[1].get("mtime_ns"), 0)),
                    reverse=True,
                )[:max_entries]
                merged = dict(ranked)
            payload = {"version": version, "entries": merged}
            atomic_write_text(path, json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n")
    except (OSError, ValueError, TypeError):
        pass


def _save_stmt_audit_cache(cfg: FleetConfig, cache: dict[str, dict[str, Any]]) -> None:
    _save_versioned_entries_cache_locked(
        cfg,
        _stmt_audit_cache_path(cfg),
        _STMT_AUDIT_CACHE_VERSION,
        cache,
        _STMT_AUDIT_CACHE_MAX_ENTRIES,
    )


def _load_red_body_cache(cfg: FleetConfig) -> dict[str, dict[str, Any]]:
    path = _red_body_cache_path(cfg)
    if not path.is_file():
        return {}
    try:
        raw = _loads_strict_json(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {}
    if not isinstance(raw, dict) or raw.get("version") != _RED_BODY_CACHE_VERSION:
        return {}
    entries = raw.get("entries")
    if not isinstance(entries, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for k, v in entries.items():
        if not isinstance(k, str) or not isinstance(v, dict):
            continue
        if not isinstance(v.get("mtime_ns"), int) or isinstance(v.get("mtime_ns"), bool):
            continue
        if not isinstance(v.get("size"), int) or isinstance(v.get("size"), bool):
            continue
        bodies = v.get("bodies")
        if not isinstance(bodies, dict) or not all(isinstance(bk, str) and isinstance(bv, str) for bk, bv in bodies.items()):
            continue
        if not isinstance(v.get("syntax_clean"), bool):
            continue
        sph = v.get("self_proved_hs")
        if sph is not None and not (isinstance(sph, list) and all(isinstance(x, str) for x in sph)):
            continue
        out[k] = v
    return out


def _save_red_body_cache(cfg: FleetConfig, cache: dict[str, dict[str, Any]]) -> None:
    _save_versioned_entries_cache_locked(
        cfg,
        _red_body_cache_path(cfg),
        _RED_BODY_CACHE_VERSION,
        cache,
        _RED_BODY_CACHE_MAX_ENTRIES,
    )


def _load_neg_fetch_cache(cfg: FleetConfig, *, now: float | None = None) -> dict[str, float]:
    path = _neg_fetch_cache_path(cfg)
    if not path.is_file():
        return {}
    ts_now = time.time() if now is None else now
    try:
        raw = _loads_strict_json(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}
    out: dict[str, float] = {}
    for k, v in raw.items():
        if not isinstance(k, str):
            continue
        ts = _safe_float(v, 0.0)
        if ts > 0.0 and (ts_now - ts) <= _LAZY_FETCH_NEG_CACHE_TTL_SEC and ts <= ts_now + 60.0:
            out[k] = ts
    return out


def _save_neg_fetch_cache(cfg: FleetConfig, cache: dict[str, float]) -> None:
    path = _neg_fetch_cache_path(cfg)
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(path):
        return
    lock_path = path.with_name(path.name + ".lock")
    if is_link_or_junction(lock_path):
        return
    try:
        cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        with file_lock(lock_path, timeout_sec=5.0) as have_lock:
            if not have_lock or is_link_or_junction(path):
                return
            t_now = time.time()
            merged: dict[str, float] = {}
            if path.is_file():
                try:
                    raw = _loads_strict_json(path.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(raw, dict):
                        for k, v in raw.items():
                            if isinstance(k, str):
                                ts = _safe_float(v, 0.0)
                                if ts > 0.0 and (t_now - ts) <= _LAZY_FETCH_NEG_CACHE_TTL_SEC and ts <= t_now + 60.0:
                                    merged[k] = ts
                except Exception:
                    pass
            for k, v in cache.items():
                ts = _safe_float(v, 0.0)
                if ts > 0.0 and (t_now - ts) <= _LAZY_FETCH_NEG_CACHE_TTL_SEC and ts <= t_now + 60.0:
                    if ts >= merged.get(k, 0.0):
                        merged[k] = ts
            if len(merged) > _LAZY_FETCH_NEG_CACHE_MAX_ENTRIES:
                merged = dict(sorted(merged.items(), key=lambda kv: kv[1], reverse=True)[:_LAZY_FETCH_NEG_CACHE_MAX_ENTRIES])
            atomic_write_text(path, json.dumps(merged, separators=(",", ":"), allow_nan=False) + "\n")
    except (OSError, ValueError, TypeError):
        pass


def _read_statement_bounded(path: Path) -> tuple[str | None, int | None, int | None]:
    """Read up to `MAX_STATEMENT_BYTES + 1024` bytes from a statement file, returning `(text, mtime_ns, size)`."""
    try:
        st = path.stat()
        mtime_ns = int(st.st_mtime_ns)
        size = int(st.st_size)
    except OSError:
        return None, None, None
    try:
        with path.open("rb") as fh:
            raw = fh.read(_MAX_STMT_READ_BYTES + 1024)
    except OSError:
        return None, mtime_ns, size
    if b"\x00" in raw:
        return "__INVALID_ENCODING__", mtime_ns, size
    try:
        text = raw.decode("utf-8", errors="strict").replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeDecodeError:
        return "__INVALID_ENCODING__", mtime_ns, size
    return text, mtime_ns, size


def _run_auditor_on_text(
    clean_root: str,
    raw_text: str,
    file_size: int,
    metadata: dict[str, Any] | None,
) -> dict[str, Any] | None:
    try:
        if metadata:
            try:
                res = auditor.audit_statement_text(clean_root, raw_text, metadata=metadata)
            except TypeError:
                res = auditor.audit_statement_text(clean_root, raw_text)
        else:
            res = auditor.audit_statement_text(clean_root, raw_text)
    except Exception:
        return None
    if isinstance(res, dict) and file_size > _MAX_STMT_READ_BYTES:
        flags = res.get("flags")
        reasons = res.get("reasons")
        if isinstance(flags, list) and "excessive_bytes" not in flags:
            flags.append("excessive_bytes")
            if isinstance(reasons, list):
                reasons.append(
                    f"Raw statement file size ({file_size} bytes) exceeds {_MAX_STMT_READ_BYTES}-byte limit."
                )
        res["severity"] = "block"
        res["ok"] = False
        res["score"] = 1.0
    return res if isinstance(res, dict) else None


def _audit_and_extract_root_info(
    cfg: FleetConfig,
    root: str,
    *,
    stmt_path: Path | None = None,
    stmt_mtime_ns: int | None = None,
    stmt_size: int | None = None,
    metadata: dict[str, Any] | None = None,
    need_features: bool = False,
    audit_cache: dict[str, dict[str, Any] | None] | None = None,
    persisted_cache: dict[str, dict[str, Any]] | None = None,
    persisted_dirty: list[bool] | None = None,
    load_metadata_if_none: bool = False,
    catalog: dict[str, dict[str, Any]] | None = None,
    open_review: dict[str, set[str]] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, int | None, int | None]:
    """Single-pass cached statement audit and optional feature extraction.

    Returns `(audit_result, score_features, mtime_ns, size)`.
    """
    auditor_on = _statement_auditor_enabled(cfg)
    if not auditor_on and not need_features:
        return None, None, stmt_mtime_ns, stmt_size

    clean_root = re.sub(r"\.R\d+.*$", "", clean_problem_id(root))
    if not clean_root:
        return None, None, None, None

    if not need_features and audit_cache is not None and clean_root in audit_cache:
        return audit_cache[clean_root], None, stmt_mtime_ns, stmt_size

    stmts_dir = cfg.paths.oma_root / "statements"
    sp: Path | None
    if stmt_path is not None:
        try:
            sp = ensure_contained_path(stmt_path, stmts_dir, require_file=True)
        except ValueError:
            if audit_cache is not None:
                audit_cache[clean_root] = None
            return None, None, None, None
    else:
        safe_pair = _safe_oma_lean_path(cfg.paths.oma_root, "statements", clean_root)
        if safe_pair is None:
            if audit_cache is not None:
                audit_cache[clean_root] = None
            return None, None, None, None
        _, sp = safe_pair

    cur_mtime_ns = stmt_mtime_ns
    cur_size = stmt_size
    if cur_mtime_ns is None or cur_size is None:
        if not sp.is_file():
            if audit_cache is not None:
                audit_cache[clean_root] = None
            return None, None, None, None
        try:
            st = sp.stat()
            cur_mtime_ns = int(st.st_mtime_ns)
            cur_size = int(st.st_size)
        except OSError:
            if audit_cache is not None:
                audit_cache[clean_root] = None
            return None, None, None, None

    eff_meta = metadata
    if eff_meta is None and load_metadata_if_none and auditor_on:
        eff_meta = _load_statement_metadata(
            cfg.paths.oma_root,
            clean_root,
            catalog=catalog,
            open_review=open_review,
        )
    meta_sig = _meta_signature(eff_meta, auditor_enabled=auditor_on)

    if persisted_cache is not None:
        cached = persisted_cache.get(clean_root)
        if (
            isinstance(cached, dict)
            and cached.get("mtime_ns") == cur_mtime_ns
            and cached.get("size") == cur_size
            and cached.get("meta_sig") == meta_sig
        ):
            cached_res = cached.get("result")
            cached_feats = cached.get("features")
            if (not need_features) or isinstance(cached_feats, dict):
                if audit_cache is not None:
                    audit_cache[clean_root] = cached_res
                return cached_res, cached_feats, cur_mtime_ns, cur_size

    raw_text, read_mtime_ns, read_size = _read_statement_bounded(sp)
    if read_mtime_ns is not None:
        cur_mtime_ns = read_mtime_ns
    if read_size is not None:
        cur_size = read_size
    if raw_text is None:
        if audit_cache is not None:
            audit_cache[clean_root] = None
        return None, None, cur_mtime_ns, cur_size

    res: dict[str, Any] | None = None
    feats: dict[str, Any] | None = None
    if raw_text == "__INVALID_ENCODING__":
        res = {
            "ok": False,
            "severity": "block",
            "score": 1.0,
            "flags": ["invalid_encoding"],
            "reasons": ["Statement file contains NUL byte or invalid UTF-8."],
        }
    else:
        if auditor_on:
            res = _run_auditor_on_text(clean_root, raw_text, cur_size or 0, eff_meta)
        if need_features or (persisted_cache is not None and persisted_dirty is not None):
            feats = _extract_statement_features(raw_text)

    if audit_cache is not None:
        audit_cache[clean_root] = res
    if persisted_cache is not None and persisted_dirty is not None and cur_mtime_ns is not None and cur_size is not None:
        persisted_cache[clean_root] = {
            "mtime_ns": cur_mtime_ns,
            "size": cur_size,
            "meta_sig": meta_sig,
            "result": res,
            "features": feats,
            "ts": round(time.time(), 2),
        }
        persisted_dirty[0] = True
    return res, feats, cur_mtime_ns, cur_size


def _audit_statement_for_root(
    cfg: FleetConfig,
    root: str,
    *,
    stmt_path: Path | None = None,
    metadata: dict[str, Any] | None = None,
    audit_cache: dict[str, dict[str, Any] | None] | None = None,
) -> dict[str, Any] | None:
    """Run pluggable `$0` statement auditor when enabled and the statement `.lean` exists on disk."""
    res, _, _, _ = _audit_and_extract_root_info(
        cfg,
        root,
        stmt_path=stmt_path,
        metadata=metadata,
        need_features=False,
        audit_cache=audit_cache,
        load_metadata_if_none=(metadata is None),
    )
    return res


def _is_audit_blocked(audit_res: dict[str, Any] | None) -> bool:
    return bool(audit_res and str(audit_res.get("severity", "")).lower() == "block")


def _is_git_repo_shallow(repo: Path) -> bool:
    """Return True if `repo` (or its git worktree common dir) is a shallow clone."""
    dot_git = repo / ".git"
    gdir: Path | None = None
    if dot_git.is_dir():
        gdir = dot_git
    elif dot_git.is_file():
        try:
            first = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
            if first.lower().startswith("gitdir:"):
                raw_gd = first.split(":", 1)[1].strip()
                gd = Path(raw_gd)
                gdir = gd if gd.is_absolute() else (repo / gd).resolve()
        except (OSError, IndexError):
            gdir = None
    if gdir is None or not gdir.is_dir():
        return False
    if (gdir / "shallow").is_file():
        return True
    commondir_file = gdir / "commondir"
    if commondir_file.is_file():
        try:
            raw_cd = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
            if raw_cd:
                cdir = Path(raw_cd)
                if not cdir.is_absolute():
                    cdir = (gdir / cdir).resolve()
                return (cdir / "shallow").is_file()
        except OSError:
            pass
    return False


def _send_lock_is_stale(lock_p: Path) -> bool:
    """Return True only when `claims/send.lock` owner is confirmed dead or unparseable past grace."""
    try:
        st = lock_p.stat()
        raw = lock_p.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return False
    age = time.time() - st.st_mtime
    if not raw:
        return age > 15.0
    if raw.startswith("{"):
        try:
            meta = _loads_strict_json(raw)
        except (json.JSONDecodeError, ValueError, TypeError):
            return age > 15.0
        if isinstance(meta, dict):
            raw_pid = meta.get("pid")
            if not isinstance(raw_pid, bool) and raw_pid:
                return not lock_owner_is_alive(meta)
            return age > 15.0
    return age > 15.0


def _sync_upstream_and_metadata(cfg: FleetConfig) -> str:
    """Coordinate a blobless upstream/main fetch under `claims/send.lock` and refresh `data/*.json`."""
    oma_root = cfg.paths.oma_root
    if not (oma_root / ".git").exists():
        return ""
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    pre_sha = resolve_upstream_sha(oma_root, git_bin=git_bin)
    is_shallow = _is_git_repo_shallow(oma_root)
    git_env = http_util.resolve_github_git_env(cfg)

    lock_p = cfg.paths.send_lock
    token = uuid.uuid4().hex
    payload = (
        json.dumps(
            {
                "sub": "refresher",
                "pid": os.getpid(),
                "boot_id": host_boot_id(),
                "proc_start": process_start_id(os.getpid()),
                "token": token,
                "ts": time.time(),
            }
        )
        + "\n"
    )
    fd: int | None = None
    try:
        fd = acquire_reapable_lock(
            lock_p,
            payload=payload,
            is_stale_fn=_send_lock_is_stale,
            timeout_sec=0.0,
        )
    except ValueError:
        fd = None

    should_midx = False
    final_sha = pre_sha
    if fd is not None:
        lock_ino: int | None = None
        try:
            try:
                lock_ino = os.fstat(fd).st_ino
            except OSError:
                lock_ino = None
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            fetch_flags = (
                ["--depth=1", "--filter=blob:none", "--no-tags"]
                if is_shallow
                else ["--filter=blob:none", "--no-tags"]
            )
            fres = subprocess.run(
                [
                    git_bin,
                    "-C",
                    str(oma_root),
                    "fetch",
                    *fetch_flags,
                    "upstream",
                    "+refs/heads/main:refs/remotes/upstream/main",
                ],
                env=git_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            if is_shallow and fres.returncode != 0 and re.search(
                r"filter|uploadpack\.allowFilter|does not support",
                f"{fres.stderr}\n{fres.stdout}",
                re.I,
            ):
                subprocess.run(
                    [
                        git_bin,
                        "-C",
                        str(oma_root),
                        "fetch",
                        "--depth=1",
                        "--no-tags",
                        "upstream",
                        "+refs/heads/main:refs/remotes/upstream/main",
                    ],
                    env=git_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    check=False,
                    **hidden_subprocess_kwargs(),
                )
            post_sha = resolve_upstream_sha(oma_root, git_bin=git_bin)
            if post_sha:
                final_sha = post_sha
            if post_sha and post_sha != pre_sha:
                meta_paths = (
                    "data/catalog.json",
                    "data/twins.json",
                    "data/placeholders.json",
                    "data/extra.json",
                    "data/extra2.json",
                    "data/cs_lean.json",
                    "data/settled_elsewhere.json",
                    "data/settled_elsewhere",
                    "content/open_review.json",
                )
                changed_paths: list[str] = list(meta_paths)
                if pre_sha:
                    dres = subprocess.run(
                        [git_bin, "-C", str(oma_root), "diff", "--name-only", pre_sha, post_sha, "--", *meta_paths],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=15,
                        check=False,
                        **hidden_subprocess_kwargs(),
                    )
                    if dres.returncode == 0:
                        changed_paths = [ln.strip() for ln in dres.stdout.splitlines() if ln.strip()]
                if changed_paths:
                    bres = subprocess.run(
                        [git_bin, "-C", str(oma_root), "checkout", "upstream/main", "--", *changed_paths],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=15,
                        check=False,
                        **hidden_subprocess_kwargs(),
                    )
                    if bres.returncode != 0:
                        for mp in changed_paths:
                            cres = subprocess.run(
                                [git_bin, "-C", str(oma_root), "checkout", "upstream/main", "--", mp],
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                timeout=15,
                                check=False,
                                **hidden_subprocess_kwargs(),
                            )
                            if cres.returncode != 0:
                                err_msg = (cres.stderr or cres.stdout or "").strip()[:200]
                                log_event(
                                    cfg,
                                    "refresher",
                                    "metadata_checkout_failed",
                                    touch_hb=False,
                                    path=mp,
                                    rc=cres.returncode,
                                    error=err_msg,
                                )
            should_midx = True
        except Exception:
            pass
        finally:
            release_reapable_lock(
                lock_p,
                expected_token=token,
                expected_ino=lock_ino,
                owner_pid=os.getpid(),
            )
    if should_midx:
        maybe_write_multi_pack_index(cfg, oma_root)
    return final_sha


def _any_lineage_in_set(pid: str, target_set: set[str], twins_map: dict[str, set[str]], oma_root: Path) -> bool:
    if not target_set:
        return False
    for cid in expand_with_twins(ancestor_ids(pid), oma_root, twins_map=twins_map):
        if cid in target_set:
            return True
    return False


def _family_round_robin(
    items: list[dict[str, Any]],
    *,
    family_key: str = "root_family",
    score_key: str = "tractability_score",
    tie_key: str = "rid",
) -> list[dict[str, Any]]:
    """Interleave candidates across `root_family` buckets by descending tractability score.

    Prevents any single large mathematical family from starving other families while keeping
    each family internally ordered by highest tractability first.
    """
    if len(items) <= 1:
        return list(items)

    buckets: dict[str, list[dict[str, Any]]] = {}
    for it in items:
        fam = str(it.get(family_key) or "catalog")
        buckets.setdefault(fam, []).append(it)

    for fam_items in buckets.values():
        fam_items.sort(
            key=lambda x: (
                -_safe_float(x.get(score_key), 0.0),
                len(x.get("open_hs", [])) if isinstance(x.get("open_hs"), list) else _safe_int(x.get("difficulty"), 50),
                str(x.get(tie_key) or x.get("id") or ""),
            )
        )

    cursors: dict[str, int] = {fam: 0 for fam in buckets}
    out: list[dict[str, Any]] = []

    while True:
        active_fams = [fam for fam, lst in buckets.items() if cursors[fam] < len(lst)]
        if not active_fams:
            break
        # Order families each round by their current head item's tractability score descending
        active_fams.sort(
            key=lambda fam: (
                -_safe_float(buckets[fam][cursors[fam]].get(score_key), 0.0),
                fam,
            )
        )
        for fam in active_fams:
            idx = cursors[fam]
            out.append(buckets[fam][idx])
            cursors[fam] = idx + 1

    return out


def _blend_weighted_slates(
    weighted_buckets: list[tuple[int, list[dict[str, Any]]]],
    *,
    limit: int,
) -> list[dict[str, Any]]:
    """Blend multiple ordered tier buckets into a balanced multi-tier slate using weighted cycles."""
    cursors = [0] * len(weighted_buckets)
    out: list[dict[str, Any]] = []
    cap = max(0, int(limit))

    while len(out) < cap:
        progressed = False
        for idx, (weight, bucket) in enumerate(weighted_buckets):
            take = max(1, int(weight))
            while take > 0 and cursors[idx] < len(bucket) and len(out) < cap:
                out.append(bucket[cursors[idx]])
                cursors[idx] += 1
                take -= 1
                progressed = True
        if not progressed:
            break

    return out


def _stable_id_hash(pid: str) -> str:
    return hashlib.sha256(pid.encode("utf-8")).hexdigest()[:8]


def _probe_first_parallel_downloads(
    cfg: FleetConfig,
    items: list[tuple[str, str, Path]],
    *,
    probe_count: int = 3,
    max_workers: int = 8,
    max_consec_failures: int = _LAZY_FETCH_MAX_CONSEC_FAILURES,
    timeout: int = 5,
    on_result: Any = None,
) -> int:
    """Download `(item_id, url, dst)` with sequential probe first, then keep-alive batched parallel waves."""
    if not items:
        return 0
    if time.time() < http_util.read_api_backoff_until(cfg, url=RAW_BASE):
        return 0
    attempted = 0
    consec_failures = 0

    def _is_circuit_failure(ok: bool, status: int) -> bool:
        return (not ok) and status not in (404, 410)

    def _invoke_cb(item_id: str, dst: Path, ok: bool, status: int) -> None:
        if not callable(on_result):
            return
        try:
            on_result(item_id, dst, ok, status)
        except TypeError:
            on_result(item_id, dst, ok)

    def _do_one(entry: tuple[str, str, Path]) -> tuple[str, Path, bool, int]:
        item_id, url, dst = entry
        try:
            if not is_link_or_junction(dst.parent):
                dst.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            return item_id, dst, False, 0
        if download_file is not _DEFAULT_DOWNLOAD_FILE:
            ok = bool(download_file(url, dst, timeout=timeout, cfg=cfg))
            return item_id, dst, ok, (200 if ok else 0)
        ok, status = http_util.download_file_status(url, dst, timeout=timeout, cfg=cfg)
        return item_id, dst, ok, status

    head = items[: max(1, probe_count)]
    tail = items[len(head) :]

    for entry in head:
        if consec_failures >= max_consec_failures:
            return attempted
        if time.time() < http_util.read_api_backoff_until(cfg, url=RAW_BASE):
            return attempted
        attempted += 1
        item_id, dst, ok, status = _do_one(entry)
        if ok:
            consec_failures = 0
        elif _is_circuit_failure(ok, status):
            consec_failures += 1
        _invoke_cb(item_id, dst, ok, status)

    if consec_failures >= max_consec_failures or not tail:
        return attempted

    wave_size = max(1, min(8, int(max_workers)))
    for i in range(0, len(tail), wave_size):
        if consec_failures >= max_consec_failures:
            break
        if time.time() < http_util.read_api_backoff_until(cfg, url=RAW_BASE):
            break
        wave = tail[i : i + wave_size]
        attempted += len(wave)
        if download_file is not _DEFAULT_DOWNLOAD_FILE:
            res_map: dict[str, tuple[bool, int]] = {}
            with ThreadPoolExecutor(max_workers=wave_size) as ex:
                futs = [ex.submit(_do_one, entry) for entry in wave]
                for entry_w, fut in zip(wave, futs):
                    try:
                        _iid, _dst, ok_w, st_w = fut.result()
                        res_map[entry_w[1]] = (ok_w, st_w)
                    except Exception:
                        res_map[entry_w[1]] = (False, 0)
        else:
            batch_pairs: list[tuple[str, Path]] = []
            for _item_id, url, dst in wave:
                try:
                    if not is_link_or_junction(dst.parent):
                        dst.parent.mkdir(parents=True, exist_ok=True)
                except OSError:
                    continue
                batch_pairs.append((url, dst))
            res_map = (
                http_util.download_files_batch(batch_pairs, max_workers=wave_size, timeout=timeout, cfg=cfg)
                if batch_pairs
                else {}
            )
        for item_id, url, dst in wave:
            ok, status = res_map.get(url, (False, 0))
            if ok:
                consec_failures = 0
            elif _is_circuit_failure(ok, status):
                consec_failures += 1
            _invoke_cb(item_id, dst, ok, status)
        if consec_failures >= max_consec_failures:
            break
    return attempted


def _select_stratified_reduction_fetches(
    pending_fetch: list[tuple[str, int]],
    *,
    proved_hs_by_rid: dict[str, set[str]],
    base_solved: set[str],
    ours_done: set[str] | None,
    catalog: dict[str, dict[str, Any]] | None,
    settled_known: set[str] | None,
    limit: int,
) -> list[tuple[str, int]]:
    """Select P0/known closers first, then depth-stratified (45% d3 / 35% d2 / 20% d1), family-diversified fetches."""
    if not pending_fetch or limit <= 0:
        return []
    ours_rids = {
        m.group(1)
        for p in (ours_done or ())
        if (m := _REDUCTION_LEAF_RE.match(p))
    }
    cat = catalog or {}
    settled = settled_known or set()

    prio0: list[tuple[str, int]] = []
    by_depth: dict[int, dict[str, list[tuple[str, int]]]] = {3: {}, 2: {}, 1: {}}
    other_depths: list[tuple[str, int]] = []

    for safe_rid, depth in pending_fetch:
        root = re.sub(r"\.R\d+.*$", "", safe_rid)
        if root in base_solved:
            continue
        is_known = root in settled or str(cat.get(root, {}).get("kind") or "") in ("known", "warmup")
        if safe_rid in ours_rids or (is_known and len(proved_hs_by_rid.get(safe_rid, ())) > 0):
            prio0.append((safe_rid, depth))
            continue
        if depth in by_depth:
            fam = extract_root_family(root)
            by_depth[depth].setdefault(fam, []).append((safe_rid, depth))
        else:
            other_depths.append((safe_rid, depth))

    prio0.sort(key=lambda item: (-len(proved_hs_by_rid.get(item[0], ())), _stable_id_hash(item[0])))
    selected: list[tuple[str, int]] = prio0[: min(15, limit)]
    seen: set[str] = {rid for rid, _ in selected}
    rem = limit - len(selected)
    if rem <= 0:
        return selected

    def _rr_depth(depth: int) -> list[tuple[str, int]]:
        fmap = by_depth.get(depth, {})
        for items in fmap.values():
            items.sort(
                key=lambda item: (
                    0 if len(proved_hs_by_rid.get(item[0], ())) <= 1 else 1,
                    _stable_id_hash(item[0]),
                )
            )
        fams = sorted(fmap.keys(), key=lambda f: (0 if f in _HIGH_YIELD_ROOT_FAMILIES else 1, f))
        cursors = {f: 0 for f in fams}
        out: list[tuple[str, int]] = []
        while True:
            progressed = False
            for f in fams:
                idx = cursors[f]
                if idx < len(fmap[f]):
                    out.append(fmap[f][idx])
                    cursors[f] = idx + 1
                    progressed = True
            if not progressed:
                break
        return out

    rr_by_depth = {d: _rr_depth(d) for d in (3, 2, 1)}
    quotas = {
        3: int(round(rem * 0.45)),
        2: int(round(rem * 0.35)),
        1: max(0, rem - int(round(rem * 0.45)) - int(round(rem * 0.35))),
    }
    taken_by_depth: dict[int, int] = {3: 0, 2: 0, 1: 0}
    for d in (3, 2, 1):
        for item in rr_by_depth[d]:
            if taken_by_depth[d] >= quotas[d] or len(selected) >= limit:
                break
            if item[0] in seen:
                continue
            selected.append(item)
            seen.add(item[0])
            taken_by_depth[d] += 1

    # Spill any unused quota across depths (3 -> 2 -> 1 -> other)
    if len(selected) < limit:
        for d in (3, 2, 1):
            for item in rr_by_depth[d][taken_by_depth[d] :]:
                if len(selected) >= limit:
                    break
                if item[0] in seen:
                    continue
                selected.append(item)
                seen.add(item[0])
    if len(selected) < limit and other_depths:
        other_depths.sort(key=lambda item: _stable_id_hash(item[0]))
        for item in other_depths:
            if len(selected) >= limit:
                break
            if item[0] in seen:
                continue
            selected.append(item)
            seen.add(item[0])
    return selected


def _collect_closure_and_reduction_index(
    cfg: FleetConfig,
    reds: list[str],
    max_depth: int,
    base_solved: set[str],
    local_red_scan: dict[str, tuple[Path, int]],
    *,
    allow_lazy_fetch: bool,
    parse_all_shallow: bool,
    shallow_max_depth: int | None = None,
    red_mtimes: dict[str, int] | None = None,
    ours_done: set[str] | None = None,
    catalog: dict[str, dict[str, Any]] | None = None,
    settled_known: set[str] | None = None,
) -> tuple[set[str], dict[str, list[str]], dict[str, dict[str, str]], set[str]]:
    """Phase 1: build verified reduction graph, compute transitive closure, and cache parsed hyp bodies."""
    oma_root = cfg.paths.oma_root
    has_git = (oma_root / ".git").exists()

    # Every reduction on the ancestor path of any solved proof must be checked for closure
    closure_needed: set[str] = set()
    proved_hs_by_rid: dict[str, set[str]] = {}
    for sp in base_solved:
        for anc_rid in _ancestor_reduction_ids(sp):
            closure_needed.add(anc_rid)
        ml = _REDUCTION_LEAF_RE.match(sp)
        if ml:
            proved_hs_by_rid.setdefault(ml.group(1), set()).add(ml.group(2))

    body_cache = _load_red_body_cache(cfg)
    body_cache_dirty = False
    now = time.time()
    neg_cache = _load_neg_fetch_cache(cfg, now=now) if (allow_lazy_fetch and has_git) else {}
    neg_cache_dirty = False

    reduction_graph: dict[str, list[str]] = {}
    bodies_by_rid: dict[str, dict[str, str]] = {}
    self_proved_by_rid: dict[str, set[str]] = {}
    verified_rids: set[str] = set()
    pending_fetch: list[tuple[str, int]] = []

    def _record_parsed(safe_rid: str, bodies: dict[str, str], syntax_clean: bool, sp_hs: list[str]) -> None:
        if not bodies:
            return
        bodies_by_rid[safe_rid] = bodies
        if sp_hs:
            self_proved_by_rid[safe_rid] = set(sp_hs)
        proved_hs = proved_hs_by_rid.get(safe_rid, set())
        if syntax_clean and proved_hs.issubset(bodies.keys()):
            hs = sorted(bodies.keys(), key=lambda s: int(s[1:]))
            reduction_graph[safe_rid] = [f"{safe_rid}.{h}" for h in hs]
            verified_rids.add(safe_rid)

    def _load_or_cache_bodies(safe_rid: str, rpath: Path, rsize: int, rmtime_ns: int | None) -> tuple[dict[str, str], bool, list[str]]:
        nonlocal body_cache_dirty
        eff_mtime = rmtime_ns
        if eff_mtime is None:
            try:
                eff_mtime = int(rpath.stat().st_mtime_ns)
            except OSError:
                eff_mtime = None
        if eff_mtime is not None:
            cached = body_cache.get(safe_rid)
            if isinstance(cached, dict) and cached.get("mtime_ns") == eff_mtime and cached.get("size") == rsize:
                cached_sp = cached.get("self_proved_hs")
                return dict(cached["bodies"]), bool(cached["syntax_clean"]), (list(cached_sp) if isinstance(cached_sp, list) else [])
        raw_txt = ""
        if rpath.is_file() and not is_link_or_junction(rpath):
            try:
                raw_txt = rpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                raw_txt = ""
        bodies, syntax_clean = extract_hypothesis_bodies_with_status(raw_txt) if raw_txt else ({}, False)
        sp_hs = _extract_self_proved_hs(raw_txt) if raw_txt else []
        if eff_mtime is not None:
            est_len = sum(len(k) + len(v) + 8 for k, v in bodies.items()) + sum(len(x) + 3 for x in sp_hs)
            if est_len <= _RED_BODY_CACHE_MAX_ENTRY_BYTES:
                body_cache[safe_rid] = {
                    "mtime_ns": eff_mtime,
                    "size": rsize,
                    "bodies": bodies,
                    "syntax_clean": syntax_clean,
                    "self_proved_hs": sp_hs,
                    "ts": round(time.time(), 2),
                }
                body_cache_dirty = True
        return bodies, syntax_clean, sp_hs

    tree_parse_limit = max_depth if shallow_max_depth is None else shallow_max_depth
    for rid in reds:
        try:
            safe_rid = validate_problem_id(rid)
        except ValueError:
            continue
        depth = reduction_depth(safe_rid)
        need_for_tree = parse_all_shallow and depth <= tree_parse_limit
        need_for_closure = safe_rid in closure_needed
        if not need_for_tree and not need_for_closure:
            continue

        entry = local_red_scan.get(safe_rid)
        if entry is not None:
            rmtime = red_mtimes.get(safe_rid) if red_mtimes is not None else None
            bodies, syntax_clean, sp_hs = _load_or_cache_bodies(safe_rid, entry[0], entry[1], rmtime)
            _record_parsed(safe_rid, bodies, syntax_clean, sp_hs)
        elif allow_lazy_fetch and (need_for_tree or (need_for_closure and depth <= max_depth)) and has_git and safe_rid not in neg_cache:
            pending_fetch.append((safe_rid, depth))

    # Prioritize P0/known closers, then depth-stratified (45% d3 / 35% d2 / 20% d1), family-diversified fetches
    if allow_lazy_fetch and pending_fetch and has_git:
        fetch_batch = _select_stratified_reduction_fetches(
            pending_fetch,
            proved_hs_by_rid=proved_hs_by_rid,
            base_solved=base_solved,
            ours_done=ours_done,
            catalog=catalog,
            settled_known=settled_known,
            limit=_LAZY_FETCH_MAX_ATTEMPTS,
        )
        dl_items: list[tuple[str, str, Path]] = []
        for safe_rid, _depth in fetch_batch:
            safe_pair = _safe_oma_lean_path(oma_root, "reductions", safe_rid)
            if safe_pair is None:
                continue
            _, dst_r = safe_pair
            encoded_rid = urllib.parse.quote(safe_rid, safe="")
            dl_items.append((safe_rid, f"{RAW_BASE}/reductions/{encoded_rid}.lean", dst_r))

        def _on_red_dl(safe_rid: str, dst_r: Path, ok: bool, status: int = 0) -> None:
            nonlocal neg_cache_dirty
            if ok:
                if safe_rid in neg_cache:
                    neg_cache.pop(safe_rid, None)
                    neg_cache_dirty = True
                try:
                    st = dst_r.stat()
                    sz = int(st.st_size)
                    mt = int(st.st_mtime_ns)
                except OSError:
                    sz = 0
                    mt = None
                local_red_scan[safe_rid] = (dst_r, sz)
                if red_mtimes is not None and mt is not None:
                    red_mtimes[safe_rid] = mt
                bodies, syntax_clean, sp_hs = _load_or_cache_bodies(safe_rid, dst_r, sz, mt)
                _record_parsed(safe_rid, bodies, syntax_clean, sp_hs)
            elif status in (404, 410):
                neg_cache[safe_rid] = time.time()
                neg_cache_dirty = True

        _probe_first_parallel_downloads(
            cfg,
            dl_items,
            probe_count=3,
            max_workers=8,
            max_consec_failures=_LAZY_FETCH_MAX_CONSEC_FAILURES,
            timeout=5,
            on_result=_on_red_dl,
        )

    if body_cache_dirty:
        _save_red_body_cache(cfg, body_cache)
    if neg_cache_dirty:
        _save_neg_fetch_cache(cfg, neg_cache)

    closed_nodes = compute_transitively_closed_nodes(base_solved, reduction_graph)
    if isinstance(bodies_by_rid, dict):
        setattr(_REFRESH_THREAD_STATE, "last_self_proved_by_rid", self_proved_by_rid)
    return closed_nodes, reduction_graph, bodies_by_rid, verified_rids


def _existing_queue_counts(cfg: FleetConfig, kinds: tuple[str, ...]) -> tuple[dict[str, int], dict[str, int]]:
    tree_counts: dict[str, int] = {}
    root_counts: dict[str, int] = {}
    if "tree" in kinds:
        existing_tree = _read_queue_json_if_present(cfg.paths.tree_queue)
        if isinstance(existing_tree, dict) and isinstance(existing_tree.get("counts"), dict):
            tree_counts = {str(k): _safe_int(v, 0) for k, v in existing_tree["counts"].items()}
    if "root" in kinds:
        existing_root = _read_queue_json_if_present(cfg.paths.root_queue)
        if isinstance(existing_root, dict) and isinstance(existing_root.get("counts"), dict):
            root_counts = {str(k): _safe_int(v, 0) for k, v in existing_root["counts"].items()}
    return tree_counts, root_counts


def _refresh_queues_coordinated_locked(
    cfg: FleetConfig,
    *,
    kinds: tuple[str, ...] = ("tree", "root"),
    max_depth: int | None = None,
    ours_done_override: frozenset[str] | None = None,
    fetch_upstream: bool = True,
) -> tuple[dict[str, int], dict[str, int]]:
    cfg.paths.ensure_runtime_dirs()
    oma_root = cfg.paths.oma_root
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"

    pack_priors = load_cargo_pack_discovery_priors(cfg.paths.root)
    pack_defaults = pack_priors.get("defaults") if isinstance(pack_priors.get("defaults"), dict) else {}
    disc_cfg = cfg.data.get("discovery") if isinstance(cfg.data.get("discovery"), dict) else {}
    if max_depth is not None:
        base_max_depth = int(max_depth)
    elif "max_depth" in disc_cfg and disc_cfg.get("max_depth") is not None:
        base_max_depth = _safe_int(disc_cfg.get("max_depth"), 3)
    else:
        base_max_depth = _safe_int(pack_defaults.get("max_depth"), 3)

    block_depth = _safe_int(disc_cfg.get("block_depth_gte"), 4)
    strategy = load_fleet_strategy(cfg)
    allow_deep_closers = bool(strategy.get("allow_deep_closers", True))
    deep_closer_max_depth = max(1, min(_ANTI_SPAM_MAX_DEPTH, _safe_int(strategy.get("deep_closer_max_depth"), 6)))
    if base_max_depth == 0:
        eff_max_depth = 0
        p01_max_depth = 0
        closure_scan_max_depth = 0
    elif strategy.get("updated_by") != "default":
        eff_max_depth = max(1, min(_ANTI_SPAM_MAX_DEPTH, _safe_int(strategy.get("max_depth"), base_max_depth)))
        p01_max_depth = max(eff_max_depth, min(3, max(0, block_depth - 1)))
        closure_scan_max_depth = max(p01_max_depth, deep_closer_max_depth) if allow_deep_closers else p01_max_depth
    else:
        eff_max_depth = min(base_max_depth, max(0, block_depth - 1))
        p01_max_depth = min(max(eff_max_depth, 3), max(0, block_depth - 1))
        closure_scan_max_depth = max(p01_max_depth, deep_closer_max_depth) if allow_deep_closers else p01_max_depth

    t_start = time.monotonic()
    sync_s = 0.0
    closure_s = 0.0
    tree_s = 0.0
    root_s = 0.0

    if fetch_upstream:
        t_sync = time.monotonic()
        _sync_upstream_and_metadata(cfg)
        sync_s = round(time.monotonic() - t_sync, 3)

    has_git = (oma_root / ".git").exists()
    has_git_repo = (oma_root / ".git").is_file() or (oma_root / ".git" / "HEAD").is_file()
    ref = resolve_newest_upstream_ref(oma_root, git_bin=git_bin)
    # Single-pass os.scandir() file-size and mtime scans across reductions/ and statements/
    local_red_scan, local_red_mtimes = _scan_lean_dir_with_mtime(oma_root / "reductions")
    local_stmt_scan, local_stmt_mtimes = _scan_lean_dir_with_mtime(oma_root / "statements")

    if ref:
        wanted_subdirs = ("proofs", "reductions", "statements") if "root" in kinds else ("proofs", "reductions")
        listed = _git_ls_tree_names_many(oma_root, wanted_subdirs, git_bin=git_bin, ref=ref)
        if listed is None:
            print(
                f"[warn] git ls-tree failed for ref {ref}; preserving existing queue snapshot(s).",
                file=sys.stderr,
            )
            log_event(
                cfg,
                "refresher",
                "queue_refresh_aborted",
                touch_hb=False,
                reason="git_ls_tree_failed",
                ref=ref,
                kinds=list(kinds),
            )
            return _existing_queue_counts(cfg, kinds)
        proofs_set = set(listed.get("proofs", ()))
        reds = sorted(listed.get("reductions", ()))
        stmts_set = set(listed.get("statements", ())) if "root" in kinds else set()
    elif has_git_repo:
        # Never overwrite a git clone's queue snapshots with a sparse bare-directory scan.
        print(
            "[warn] upstream git ref unresolved inside git repository; preserving existing queue snapshot(s).",
            file=sys.stderr,
        )
        log_event(
            cfg,
            "refresher",
            "queue_refresh_aborted",
            touch_hb=False,
            reason="upstream_ref_unresolved",
            kinds=list(kinds),
        )
        return _existing_queue_counts(cfg, kinds)
    else:
        # Offline bare-directory fallback (isolated non-git workspace only)
        proofs_set = set(_scan_lean_dir(oma_root / "proofs").keys())
        reds = sorted(local_red_scan.keys())
        stmts_set = set(local_stmt_scan.keys()) if "root" in kinds else set()

    reduced_roots = {re.sub(r"\.R\d+.*$", "", r) for r in reds if r}
    desk_steps_paused = http_util.is_desk_steps_paused(cfg)

    catalog, catalog_err = _load_catalog_sources_checked(oma_root)
    settled_known, zfc_excluded, settled_errs = _load_settled_elsewhere_sets_checked(oma_root)
    open_review, open_review_err = _load_open_review_checked(oma_root)
    meta_errors: list[str] = []
    if catalog_err:
        meta_errors.append(catalog_err)
    if open_review_err:
        meta_errors.append(open_review_err)
    meta_errors.extend(settled_errs)
    if meta_errors:
        joined = "; ".join(meta_errors)
        print(
            f"[warn] metadata load failure ({joined}); preserving existing queue snapshot(s).",
            file=sys.stderr,
        )
        log_event(
            cfg,
            "refresher",
            "metadata_load_failed",
            touch_hb=False,
            errors=meta_errors,
            kinds=list(kinds),
        )
        return _existing_queue_counts(cfg, kinds)

    twins_map = load_twins_map(oma_root)
    if ours_done_override is not None:
        ours_done = {clean_problem_id(p) for p in ours_done_override if clean_problem_id(p) and not is_reduction_id(p)}
        _, known_held_ids = _ours_done_and_held_problems(cfg)
        known_held_ids.difference_update(ours_done)
    else:
        ours_done, known_held_ids = _ours_done_and_held_problems(cfg)
    skip_idx = load_skip_index(cfg)
    raced_idx = load_raced_index(cfg)

    # Phase 1: optimistic transitive parallel-reduction closure (excluding bare reductions and held proofs)
    t_closure = time.monotonic()
    base_solved = {p for p in (proofs_set | ours_done) if p and not is_reduction_id(p)}
    setattr(_REFRESH_THREAD_STATE, "last_self_proved_by_rid", {})
    closed_nodes, reduction_graph, bodies_by_rid, verified_rids = _collect_closure_and_reduction_index(
        cfg,
        reds,
        closure_scan_max_depth,
        base_solved,
        local_red_scan,
        allow_lazy_fetch=("tree" in kinds),
        parse_all_shallow=("tree" in kinds),
        shallow_max_depth=p01_max_depth,
        red_mtimes=local_red_mtimes,
        ours_done=ours_done,
        catalog=catalog,
        settled_known=settled_known,
    )
    self_proved_by_rid: dict[str, set[str]] = getattr(_REFRESH_THREAD_STATE, "last_self_proved_by_rid", {})
    closure_s = round(time.monotonic() - t_closure, 3)

    allow_live_probes = bool(fetch_upstream and has_git)
    family_adj = load_family_telemetry_adjustments(cfg)
    prior_map = pack_priors.get("family_priors") or {}
    if prior_map:
        bounds_raw = pack_defaults.get("adjustment_bounds")
        if isinstance(bounds_raw, (list, tuple)) and len(bounds_raw) == 2:
            adj_lo, adj_hi = float(bounds_raw[0]), float(bounds_raw[1])
        else:
            adj_lo, adj_hi = -12.0, 10.0
        merged_adj: dict[str, float] = {}
        for fam in set(prior_map) | set(family_adj):
            val = float(prior_map.get(fam, 0.0)) + float(family_adj.get(fam, 0.0))
            merged_adj[fam] = round(max(adj_lo, min(adj_hi, val)), 2)
        family_adj = merged_adj
    allow_rse = bool(disc_cfg.get("allow_reported_solved_elsewhere", False))

    frontier_rids: set[str] = set()
    unregistered_rids: set[str] = set()
    if "tree" in kinds:
        if allow_live_probes:
            try:
                fi_items, fi_ok, fi_err = http_util.query_frontier_status(cfg, max_open=2, limit=100, timeout=8)
                if not fi_ok:
                    log_event(
                        cfg,
                        "refresher",
                        "frontier_query_failed",
                        touch_hb=False,
                        error=str(fi_err)[:200],
                    )
                for fi in fi_items:
                    cand = clean_problem_id(str(fi.get("rid") or fi.get("reduction") or fi.get("id") or ""))
                    if cand:
                        frontier_rids.add(cand)
                    leaves = fi.get("leaves")
                    if isinstance(leaves, list):
                        for lf in leaves:
                            if not isinstance(lf, dict):
                                continue
                            node_id = clean_problem_id(str(lf.get("node") or ""))
                            mlf = _REDUCTION_LEAF_RE.match(node_id)
                            if mlf:
                                frontier_rids.add(mlf.group(1))
            except Exception as exc:
                log_event(
                    cfg,
                    "refresher",
                    "frontier_query_failed",
                    touch_hb=False,
                    error=str(exc)[:200],
                )
        unregistered_rids = _fetch_unregistered_rids(cfg, [], max_probe=0)

    audit_cache: dict[str, dict[str, Any] | None] = {}
    persisted_audit_cache = _load_stmt_audit_cache(cfg)
    persisted_audit_dirty = [False]
    tree_counts: dict[str, int] = {}
    root_counts: dict[str, int] = {}
    reported_roots_budget = [30]

    if "tree" in kinds:
        t_tree = time.monotonic()
        tree_counts = _build_tree_queue(
            cfg,
            eff_max_depth,
            reds,
            proofs_set,
            closed_nodes,
            bodies_by_rid,
            verified_rids,
            local_red_scan,
            local_stmt_scan,
            catalog,
            settled_known,
            zfc_excluded,
            open_review,
            twins_map,
            ours_done,
            skip_idx,
            raced_idx,
            frontier_rids,
            audit_cache,
            stmt_mtimes=local_stmt_mtimes,
            red_mtimes=local_red_mtimes,
            persisted_audit_cache=persisted_audit_cache,
            persisted_audit_dirty=persisted_audit_dirty,
            unregistered_rids=unregistered_rids,
            p01_max_depth=p01_max_depth,
            allow_live_probes=allow_live_probes,
            allow_reported_solved_elsewhere=allow_rse,
            family_adj=family_adj,
            reported_roots_budget=reported_roots_budget,
            reserve_reported_budget=(10 if "root" in kinds else 0),
            strategy_override=strategy,
            known_held_ids=known_held_ids,
            self_proved_by_rid=self_proved_by_rid,
        )
        tree_s = round(time.monotonic() - t_tree, 3)
    if "root" in kinds:
        batch_idx = claims.load_sibling_batch_index(cfg, skip_index=skip_idx, twins_map=twins_map)
        inflight_red_roots = {
            re.sub(r"\.R\d+.*$", "", parent)
            for parent, _ in batch_idx.inflight_reds.values()
            if parent
        }
        reduced_roots = reduced_roots | inflight_red_roots
        t_root = time.monotonic()
        root_counts = _build_root_queue(
            cfg,
            stmts_set,
            closed_nodes,
            local_stmt_scan,
            catalog,
            settled_known,
            zfc_excluded,
            open_review,
            twins_map,
            ours_done,
            skip_idx,
            raced_idx,
            audit_cache,
            stmt_mtimes=local_stmt_mtimes,
            persisted_audit_cache=persisted_audit_cache,
            persisted_audit_dirty=persisted_audit_dirty,
            allow_live_probes=allow_live_probes,
            allow_reported_solved_elsewhere=allow_rse,
            family_adj=family_adj,
            reported_roots_budget=reported_roots_budget,
            reduced_roots=reduced_roots,
            steps_paused=desk_steps_paused,
            batch_idx=batch_idx,
            strategy_override=strategy,
        )
        root_s = round(time.monotonic() - t_root, 3)
    if persisted_audit_dirty[0]:
        _save_stmt_audit_cache(cfg, persisted_audit_cache)
    total_s = round(time.monotonic() - t_start, 3)
    try:
        log_event(
            cfg,
            "refresher",
            "queue_refresh_timing",
            touch_hb=False,
            total_s=total_s,
            sync_s=sync_s,
            closure_s=closure_s,
            tree_s=tree_s,
            root_s=root_s,
        )
    except Exception:
        pass
    if total_s > 120.0:
        try:
            from .dev_telemetry import record_dev_anomaly

            record_dev_anomaly(
                cfg,
                kind="refresher_slow",
                source="refresher",
                severity="warn",
                summary=f"Queue refresh took {total_s:.1f}s (>120s).",
                metrics={
                    "total_s": total_s,
                    "sync_s": sync_s,
                    "closure_s": closure_s,
                    "tree_s": tree_s,
                    "root_s": root_s,
                },
                dedup_key="refresher_slow",
                cooldown_sec=300.0,
            )
        except Exception:
            pass
    return tree_counts, root_counts


def refresh_queues_coordinated(
    cfg: FleetConfig,
    *,
    kinds: tuple[str, ...] = ("tree", "root"),
    max_depth: int | None = None,
    ours_done_override: frozenset[str] | None = None,
    fetch_upstream: bool = True,
) -> tuple[dict[str, int], dict[str, int]]:
    """Build tree and/or root queues sharing one upstream snapshot, scandir pass, and lock coordination."""
    held: set[str] = getattr(_REFRESH_THREAD_STATE, "held_locks", set())
    needed: list[str] = []
    if "tree" in kinds and ".refresh_tree.lock" not in held:
        needed.append(".refresh_tree.lock")
    if "root" in kinds and ".refresh_root.lock" not in held:
        needed.append(".refresh_root.lock")
    if not needed or is_link_or_junction(cfg.paths.claims_dir):
        return _refresh_queues_coordinated_locked(
            cfg,
            kinds=kinds,
            max_depth=max_depth,
            ours_done_override=ours_done_override,
            fetch_upstream=fetch_upstream,
        )
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    acquired: list[tuple[str, Any]] = []
    try:
        for lname in sorted(needed):
            lp = cfg.paths.claims_dir / lname
            if is_link_or_junction(lp):
                continue
            cm = file_lock(lp, timeout_sec=60.0)
            have_lock = cm.__enter__()
            if not have_lock:
                return _existing_queue_counts(cfg, kinds)
            acquired.append((lname, cm))
        new_held = set(held) | {ln for ln, _ in acquired}
        _REFRESH_THREAD_STATE.held_locks = new_held
        return _refresh_queues_coordinated_locked(
            cfg,
            kinds=kinds,
            max_depth=max_depth,
            ours_done_override=ours_done_override,
            fetch_upstream=fetch_upstream,
        )
    finally:
        _REFRESH_THREAD_STATE.held_locks = held
        for _lname, cm in reversed(acquired):
            try:
                cm.__exit__(None, None, None)
            except Exception:
                pass


def _fetch_unregistered_rids(
    cfg: FleetConfig,
    candidates: list[Any],
    max_probe: int = 60,
    *,
    max_workers: int = 3,
    stagger_sec: float = 0.15,
) -> set[str]:
    """Probe and TTL-cache unregistered 4th+ split reduction IDs via leaf `<rid>.H1` (fail-open)."""
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return set()
    cache_path = claims_dir / _UNREGISTERED_RIDS_CACHE_NAME
    if is_link_or_junction(cache_path):
        return set()

    now = time.time()
    cache: dict[str, dict[str, Any]] = {}
    unregistered: set[str] = set()
    if cache_path.is_file():
        try:
            raw = _loads_strict_json(cache_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
            raw = None
        if isinstance(raw, dict):
            for k, v in raw.items():
                if not isinstance(k, str) or not isinstance(v, dict):
                    continue
                is_unreg = bool(v.get("unregistered"))
                ts = _safe_float(v.get("ts"), 0.0)
                ttl = _UNREGISTERED_TRUE_TTL_SEC if is_unreg else _UNREGISTERED_FALSE_TTL_SEC
                if ts > 0.0 and (now - ts) <= ttl and ts <= now + 60.0:
                    cache[k] = {"unregistered": is_unreg, "ts": ts}
                    if is_unreg:
                        unregistered.add(k)

    if not candidates:
        return unregistered

    probe_pairs: list[tuple[str, str]] = []
    seen_probe: set[str] = set()
    for cand in candidates:
        first_h = "H1"
        if isinstance(cand, dict):
            raw_rid = str(cand.get("rid") or "")
            tgt = str(cand.get("target") or "")
            if cand.get("first_h"):
                first_h = str(cand["first_h"])
            elif isinstance(cand.get("open_hs"), list) and cand["open_hs"]:
                first_h = str(cand["open_hs"][0])
            elif isinstance(cand.get("all_hs"), list) and cand["all_hs"]:
                first_h = str(cand["all_hs"][0])
            elif _REDUCTION_LEAF_RE.match(tgt):
                m_t = _REDUCTION_LEAF_RE.match(tgt)
                if m_t:
                    raw_rid = raw_rid or m_t.group(1)
                    first_h = m_t.group(2)
            if not raw_rid:
                raw_rid = reduction_prefix_of(tgt) or tgt
        else:
            s_cand = str(cand or "")
            m_c = _REDUCTION_LEAF_RE.match(s_cand)
            if m_c:
                raw_rid, first_h = m_c.group(1), m_c.group(2)
            else:
                raw_rid = s_cand
        rid = clean_problem_id(raw_rid)
        if not rid or rid in unregistered:
            continue
        if not _HIGH_SPLIT_RID_RE.search(rid):
            continue
        if rid in cache or rid in seen_probe:
            continue
        seen_probe.add(rid)
        leaf_id = f"{rid}.{first_h}" if is_reduction_id(rid) else rid
        probe_pairs.append((rid, leaf_id))

    limit = max(0, int(max_probe))
    updates: dict[str, dict[str, Any]] = {}
    if probe_pairs and limit > 0 and time.time() >= http_util.read_api_backoff_until(cfg, url=http_util.SITE_BASE):
        pace = max(0.0, float(stagger_sec))
        pace_lock = threading.Lock()
        next_slot = [0.0]
        workers = max(1, min(8, int(max_workers)))

        def _probe_unreg(pair: tuple[str, str]) -> tuple[str, dict[str, Any]] | None:
            r_id, leaf_id = pair
            if time.time() < http_util.read_api_backoff_until(cfg, url=http_util.SITE_BASE):
                return None
            if pace > 0.0:
                with pace_lock:
                    now_m = time.monotonic()
                    wait = max(0.0, next_slot[0] - now_m)
                    next_slot[0] = max(next_slot[0], now_m) + pace
                if wait > 0.0:
                    time.sleep(wait)
                if time.time() < http_util.read_api_backoff_until(cfg, url=http_util.SITE_BASE):
                    return None
            try:
                meta = http_util.fetch_problem_meta(leaf_id, timeout=5, cfg=cfg, use_cache=True)
            except Exception:
                return None
            if not isinstance(meta, dict):
                return None
            return r_id, {"unregistered": meta.get("unregistered") is not None, "ts": round(time.time(), 2)}

        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(_probe_unreg, pair) for pair in probe_pairs[:limit]]
            for fut in as_completed(futs):
                try:
                    res = fut.result()
                except Exception:
                    continue
                if res is None:
                    continue
                r_id, ent = res
                cache[r_id] = ent
                updates[r_id] = ent
                if ent["unregistered"]:
                    unregistered.add(r_id)

    if updates and not is_link_or_junction(claims_dir) and not is_link_or_junction(cache_path):
        lock_path = cache_path.with_name(cache_path.name + ".lock")
        if not is_link_or_junction(lock_path):
            try:
                with file_lock(lock_path, timeout_sec=5.0) as have_lock:
                    if have_lock and not is_link_or_junction(cache_path):
                        merged = dict(cache)
                        if cache_path.is_file():
                            try:
                                disk_raw = _loads_strict_json(cache_path.read_text(encoding="utf-8"))
                            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                                disk_raw = None
                            if isinstance(disk_raw, dict):
                                t_now = time.time()
                                for k, v in disk_raw.items():
                                    if not isinstance(k, str) or not isinstance(v, dict):
                                        continue
                                    is_u = bool(v.get("unregistered"))
                                    ts = _safe_float(v.get("ts"), 0.0)
                                    ttl = _UNREGISTERED_TRUE_TTL_SEC if is_u else _UNREGISTERED_FALSE_TTL_SEC
                                    if ts > 0.0 and (t_now - ts) <= ttl and ts <= t_now + 60.0:
                                        existing = merged.get(k)
                                        if existing is None or ts >= _safe_float(existing.get("ts"), 0.0):
                                            merged[k] = {"unregistered": is_u, "ts": ts}
                        for k, v in updates.items():
                            existing = merged.get(k)
                            if existing is None or v["ts"] >= _safe_float(existing.get("ts"), 0.0):
                                merged[k] = v
                        if len(merged) > _UNREGISTERED_RIDS_CACHE_MAX_ENTRIES:
                            merged = dict(
                                sorted(
                                    merged.items(),
                                    key=lambda kv: _safe_float(kv[1].get("ts"), 0.0),
                                    reverse=True,
                                )[:_UNREGISTERED_RIDS_CACHE_MAX_ENTRIES]
                            )
                        atomic_write_text(
                            cache_path,
                            json.dumps(merged, separators=(",", ":"), allow_nan=False) + "\n",
                        )
            except (OSError, ValueError, TypeError):
                pass

    return unregistered


def _build_tree_queue(
    cfg: FleetConfig,
    max_depth: int,
    reds: list[str],
    proofs_set: set[str],
    closed_nodes: set[str],
    bodies_by_rid: dict[str, dict[str, str]],
    verified_rids: set[str],
    local_red_scan: dict[str, tuple[Path, int]],
    local_stmt_scan: dict[str, tuple[Path, int]],
    catalog: dict[str, dict[str, Any]],
    settled_known: set[str],
    zfc_excluded: set[str],
    open_review: dict[str, set[str]],
    twins_map: dict[str, set[str]],
    ours_done: set[str],
    skip_idx: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]],
    raced_idx: dict[str, str],
    frontier_rids: set[str],
    audit_cache: dict[str, dict[str, Any] | None],
    *,
    stmt_mtimes: dict[str, int] | None = None,
    red_mtimes: dict[str, int] | None = None,
    persisted_audit_cache: dict[str, dict[str, Any]] | None = None,
    persisted_audit_dirty: list[bool] | None = None,
    unregistered_rids: set[str] | None = None,
    p01_max_depth: int | None = None,
    allow_live_probes: bool = False,
    allow_reported_solved_elsewhere: bool = False,
    family_adj: dict[str, float] | None = None,
    reported_roots_budget: list[int] | None = None,
    reserve_reported_budget: int = 0,
    strategy_override: dict[str, Any] | None = None,
    known_held_ids: set[str] | None = None,
    self_proved_by_rid: dict[str, set[str]] | None = None,
) -> dict[str, int]:
    oma_root = cfg.paths.oma_root
    strategy = strategy_override if strategy_override is not None else load_fleet_strategy(cfg)
    held_ids = known_held_ids or set()
    sp_map = self_proved_by_rid or {}
    prefer_fast_wins = bool(strategy.get("prefer_fast_wins", True))
    prefer_untouched = bool(strategy.get("prefer_untouched_gems", True))
    avoid_h4 = bool(strategy.get("avoid_h4_leftovers", True))
    allow_deep_closers = bool(strategy.get("allow_deep_closers", True))
    deep_closer_max_open = max(1, min(4, _safe_int(strategy.get("deep_closer_max_open"), 2)))
    deep_closer_max_depth = max(1, min(_ANTI_SPAM_MAX_DEPTH, _safe_int(strategy.get("deep_closer_max_depth"), 6)))
    boost_fams = set(strategy.get("boost_families") or ())
    suppress_fams = set(strategy.get("suppress_families") or ())
    eff_p01_max = p01_max_depth if p01_max_depth is not None else max_depth
    if strategy.get("updated_by") != "default" and max_depth > 0:
        eff_max_depth = max(1, min(_ANTI_SPAM_MAX_DEPTH, _safe_int(strategy.get("max_depth"), max_depth)))
    else:
        eff_max_depth = max_depth
    scan_depth_limit = max(eff_p01_max, eff_max_depth, deep_closer_max_depth if (allow_deep_closers and eff_max_depth > 0) else 0)
    eff_family_adj = family_adj or {}
    now_ns = time.time_ns()

    red_proofs: dict[str, set[str]] = {}
    for p in proofs_set:
        m = _REDUCTION_LEAF_RE.match(p)
        if m:
            red_proofs.setdefault(m.group(1), set()).add(m.group(2))

    # Track hypotheses that already carry child reductions (`rid.Hk.Rm` exists in `reds`)
    reduced_hs_by_rid: dict[str, set[str]] = {}
    for r in reds:
        mc = _REDUCTION_CHILD_RE.match(r)
        if mc:
            reduced_hs_by_rid.setdefault(mc.group(1), set()).add(mc.group(2))

    flagged_roots = open_review.get("flagged", set())
    confirmed_roots = open_review.get("confirmed", set())

    tier_buckets: dict[str, list[dict[str, Any]]] = {
        "P0_own_partial": [],
        "P0a_known_closers": [],
        "P1_curated_catalog": [],
        "P2_fresh_sweep": [],
        "P3_high_gems": [],
        "P3_other_gems": [],
    }
    counts = {
        "P0_own_partial": 0,
        "P0a_known_closers": 0,
        "P1_curated_catalog": 0,
        "P2_fresh_sweep": 0,
        "P3_untouched_gems": 0,
    }
    seen_roots_non_p0: dict[str, int] = {}
    rid_open_hs_map: dict[str, set[str]] = {}
    rec_meta: dict[str, tuple[bool, bool, bool]] = {}

    for rid in reds:
        try:
            rid = validate_problem_id(rid)
        except ValueError:
            continue
        depth = reduction_depth(rid)
        if depth > scan_depth_limit:
            continue
        root = re.sub(r"\.R\d+.*$", "", rid)
        if _any_lineage_in_set(root, zfc_excluded, twins_map, oma_root) or _any_lineage_in_set(
            root, flagged_roots, twins_map, oma_root
        ):
            continue
        if _any_lineage_in_set(rid, closed_nodes, twins_map, oma_root):
            continue
        if unregistered_rids and any(
            cand_id in unregistered_rids
            for aid in ancestor_ids(rid)
            for cand_id in (aid, reduction_prefix_of(aid))
            if cand_id
        ):
            continue
        if is_problem_skipped(cfg, rid, skip_index=skip_idx, twins_map=twins_map):
            continue

        cat_entry = catalog.get(root, {})
        erdos_state = str(cat_entry.get("erdosState") or "")
        if _ERDOS_UNPROVABLE_RE.search(erdos_state) or _ZFC_UNDECIDABLE_RE.search(erdos_state):
            continue

        proved_hs = red_proofs.get(rid, set())
        bodies = bodies_by_rid.get(rid, {})
        hs_verified = rid in verified_rids
        if hs_verified and bodies:
            hs = sorted(bodies.keys(), key=lambda s: int(s[1:]))
        else:
            seen_nums = [int(h[1:]) for h in (proved_hs | set(bodies.keys())) if len(h) > 1 and h[1:].isdigit()]
            max_seen = max(seen_nums, default=2)
            hs = [f"H{i}" for i in range(1, max(2, max_seen) + 1)]
        if not hs:
            continue

        ours_hs = {h for h in hs if f"{rid}.{h}" in ours_done}
        held_hs = {h for h in hs if f"{rid}.{h}" in held_ids}
        closed_hs = {h for h in hs if f"{rid}.{h}" in closed_nodes}
        done_hs = proved_hs | ours_hs | closed_hs
        reduced_hs = reduced_hs_by_rid.get(rid, set())

        open_hs = [
            h
            for h in hs
            if h not in done_hs
            and not is_problem_skipped(cfg, f"{rid}.{h}", skip_index=skip_idx, twins_map=twins_map)
            and not find_raced_cache(cfg, f"{rid}.{h}", raced_index=raced_idx, twins_map=twins_map)
        ]
        needs_fetch = not hs_verified
        if not open_hs and hs_verified:
            continue
        rid_open_hs_map[rid] = set(open_hs)

        kind = str(cat_entry.get("kind") or ("settled_known" if root in settled_known else "community"))
        is_known = kind in ("known", "warmup", "settled_known")
        is_confirmed = root in confirmed_roots
        red_entry = local_red_scan.get(rid)
        file_size = red_entry[1] if red_entry is not None else None

        if ours_hs or held_hs:
            tier, prio = "P0_own_partial", 0
        elif is_known and len(done_hs) > 0 and len(open_hs) <= 2:
            tier, prio = "P0a_known_closers", 0
        elif is_known:
            tier, prio = "P1_curated_catalog", 1
        elif len(open_hs) <= 2 and len(done_hs) > 0:
            tier, prio = "P2_fresh_sweep", 2
        else:
            tier, prio = "P3_untouched_gems", 3

        is_deep_closer = bool(
            depth > eff_max_depth
            and allow_deep_closers
            and depth <= deep_closer_max_depth
            and len(open_hs) <= deep_closer_max_open
            and (bool(ours_hs) or bool(held_hs) or len(done_hs) > 0)
        )
        if depth > eff_max_depth:
            if is_deep_closer:
                pass
            elif depth <= eff_p01_max and tier in ("P0_own_partial", "P1_curated_catalog"):
                pass
            else:
                continue

        # Exclude hypotheses already carrying child reductions in untouched P3 gems
        # (non-P3 trees keep them flagged `true_last_leaf=False` with a tractability penalty so closer status stays visible)
        if tier == "P3_untouched_gems" and len(done_hs) == 0 and reduced_hs and open_hs:
            open_hs = [h for h in open_hs if h not in reduced_hs]
            if not open_hs:
                continue

        # Cap non-P0 reductions per root so one prolific root never crowds out the queue
        if tier != "P0_own_partial":
            if seen_roots_non_p0.get(root, 0) >= 4:
                continue

        # Pre-flight `$0` statement auditor check when root statement exists on disk
        stmt_entry = local_stmt_scan.get(root)
        stmt_mt = stmt_mtimes.get(root) if stmt_mtimes is not None else None
        audit_res, _, audit_mtime_ns, audit_size = _audit_and_extract_root_info(
            cfg,
            root,
            stmt_path=(stmt_entry[0] if stmt_entry is not None else None),
            stmt_mtime_ns=stmt_mt,
            stmt_size=(stmt_entry[1] if stmt_entry is not None else None),
            metadata=None,
            need_features=False,
            audit_cache=audit_cache,
            persisted_cache=persisted_audit_cache,
            persisted_dirty=persisted_audit_dirty,
            load_metadata_if_none=True,
            catalog=catalog,
            open_review=open_review,
        )
        if _is_audit_blocked(audit_res):
            continue

        is_vetted_statement = bool(is_known or is_confirmed or (kind != "community"))
        eff_urgent_tags = _URGENT_FAST_TAGS if is_vetted_statement else _ALWAYS_URGENT_FAST_TAGS
        fast_tags_map = extract_fast_tags("", open_hs, bodies, self_proved_hs=sp_map.get(rid, frozenset()))
        has_urgent = any(any(t in eff_urgent_tags for t in ts) for ts in fast_tags_map.values())

        # Score each open hypothesis body for tractability
        hyp_scores: dict[str, float] = {}
        for h in open_hs:
            h_score = score_hypothesis_tractability(
                bodies.get(h, ""),
                file_size=file_size,
                is_confirmed_open=is_confirmed,
            )
            h_tags = fast_tags_map.get(h) or []
            if any(t in eff_urgent_tags for t in h_tags):
                h_score += 35.0
            elif not is_vetted_statement and any(t in _VETTED_URGENT_FAST_TAGS for t in h_tags):
                h_score -= 15.0
            elif "FINITE" in h_tags:
                h_score += 12.0 if is_vetted_statement else 4.0
            if h in reduced_hs:
                h_score -= 10.0
            hyp_scores[h] = round(h_score, 2)

        open_hs.sort(key=lambda h: (-hyp_scores.get(h, 0.0), int(h[1:])))

        top_h = open_hs[0] if open_hs else ""
        top_tags = fast_tags_map.get(top_h, []) if top_h else []
        body_preview = _compact_preview(bodies.get(top_h, "")) if top_h else ""
        closer_eligible = bool(
            is_known
            or bool(ours_hs)
            or has_urgent
            or ("FINITE" in top_tags)
        )

        true_last_leaf = bool(
            hs_verified
            and len(open_hs) == 1
            and (set(hs) - done_hs == {open_hs[0]})
            and (open_hs[0] not in reduced_hs)
        )
        root_fam = extract_root_family(root)
        best_h_score = max(hyp_scores.values()) if hyp_scores else _file_size_tractability_bonus(file_size)
        item_score = best_h_score
        if top_h and _DEGEN_SEQ0_300_SPLIT_RE.search(bodies.get(top_h, "") or ""):
            item_score -= 25.0
        if ours_hs:
            item_score += 18.0
        if len(open_hs) == 1 and len(done_hs) > 0:
            if closer_eligible:
                item_score += 22.0
            elif avoid_h4 or open_hs[0] != "H1":
                # Penalize survivorship-bias leftover tails (lone community H2/H3/H4 after peers peeled earlier leaves)
                item_score -= 18.0
        elif len(open_hs) == 2 and len(done_hs) > 0:
            item_score += 10.0
        if true_last_leaf and closer_eligible:
            item_score += 32.0
        if has_urgent:
            item_score += 65.0 if prefer_fast_wins else 40.0
        if kind == "warmup":
            item_score += 28.0
        elif is_known:
            item_score += 32.0
        if is_vetted_statement and kind != "community":
            item_score += 15.0
        if rid in frontier_rids or root in frontier_rids:
            item_score += 10.0
        if red_mtimes is not None and rid in red_mtimes:
            age_days = max(0.0, (now_ns - red_mtimes[rid]) / 86400e9)
            if age_days <= 3.0:
                item_score += 6.0
            elif age_days <= 14.0:
                item_score += 3.0
        if isinstance(audit_res, dict):
            if str(audit_res.get("severity", "")).lower() == "warn":
                item_score -= 10.0 * _safe_float(audit_res.get("score"), 0.5)
            rp = audit_res.get("risk_p_flagged")
            if not is_confirmed and kind == "community" and isinstance(rp, (int, float)) and not isinstance(rp, bool):
                item_score -= max(0.0, (float(rp) - 0.50) * 30.0)
        if root_fam in boost_fams:
            item_score += 20.0
        if root_fam in suppress_fams:
            item_score -= 25.0
        item_score += eff_family_adj.get(root_fam, 0.0)
        item_score = round(item_score, 2)
        rec_meta[rid] = (closer_eligible, bool(ours_hs or held_hs), is_known)

        if tier != "P0_own_partial":
            seen_roots_non_p0[root] = seen_roots_non_p0.get(root, 0) + 1

        counts[tier] += 1
        rec: dict[str, Any] = {
            "tier": tier,
            "priority": prio,
            "rid": rid,
            "root": root,
            "root_family": root_fam,
            "kind": kind,
            "depth": depth,
            "total_h": len(hs),
            "all_hs": hs,
            "hs_verified": hs_verified,
            "done_hs": sorted(done_hs),
            "open_hs": open_hs,
            "open_leaves": len(open_hs),
            "reduced_hs": sorted(reduced_hs),
            "file_size": file_size,
            "true_last_leaf": true_last_leaf,
            "has_urgent_fast_win": has_urgent,
            "fast_tags": top_tags,
            "body_preview": body_preview,
            # Per-H previews/tags so each sibling target shows its own body, not top_h's.
            "h_previews": {h: _compact_preview(bodies.get(h, "")) for h in open_hs},
            "h_tags": {h: list(fast_tags_map.get(h) or []) for h in open_hs},
            "h_urgent": {h: any(t in eff_urgent_tags for t in (fast_tags_map.get(h) or [])) for h in open_hs},
            "tractability_score": item_score,
            "hypothesis_scores": hyp_scores,
            "targets": [f"{rid}.{h}" for h in open_hs],
        }
        if is_deep_closer:
            rec["deep_closer"] = True
        if needs_fetch:
            rec["needs_fetch"] = True
        if audit_mtime_ns is not None and audit_size is not None:
            rec["audit_mtime_ns"] = audit_mtime_ns
            rec["audit_size"] = audit_size
        if is_confirmed:
            rec["open_review"] = "confirmed"
        if rid in frontier_rids or root in frontier_rids:
            rec["frontier"] = True

        if tier == "P3_untouched_gems":
            if best_h_score >= P3_HIGH_TRACTABILITY_THRESHOLD:
                tier_buckets["P3_high_gems"].append(rec)
            else:
                tier_buckets["P3_other_gems"].append(rec)
        else:
            tier_buckets[tier].append(rec)

    # Compute root-closure distance and re-score depth/convergence before live-probe sorting.
    for recs in tier_buckets.values():
        for rec in recs:
            rid_k = rec["rid"]
            d_k = _safe_int(rec.get("depth"), 0)
            root_open, anc_open = _compute_root_open_leaves(
                rid_k, _safe_int(rec.get("open_leaves"), 0), rid_open_hs_map
            )
            closes_root = bool(rec.get("true_last_leaf") and root_open == 1)
            rec["closes_root"] = closes_root
            if root_open is not None:
                rec["root_open_leaves"] = root_open
            closer_ok, has_ours_held, is_kn = rec_meta.get(rid_k, (False, False, False))
            adj = 0.0
            if d_k == 1:
                adj += 14.0
            elif d_k == 2:
                adj += 4.0 if (root_open is not None and anc_open == 0) else -4.0
            elif d_k >= 3:
                adj -= 8.0 * (d_k - 2)
            if closes_root and closer_ok:
                adj += 28.0
            elif root_open is not None and root_open <= 2 and (
                has_ours_held or is_kn or len(rec.get("done_hs") or ()) > 0
            ):
                adj += 16.0
            elif root_open is not None and root_open <= 3 and has_ours_held:
                adj += 8.0
            rec["tractability_score"] = round(_safe_float(rec.get("tractability_score"), 0.0) + adj, 2)

    # Sort buckets before live probing so budgets vet highest-urgency/tractability roots first.
    for b_key in list(tier_buckets.keys()):
        tier_buckets[b_key].sort(key=lambda x: (-int(bool(x.get("has_urgent_fast_win"))), -x["tractability_score"]))

    # Filter surviving high-split candidates via leaf `<rid>.<first_h>` and batch-filter reported roots
    all_bucket_items = [
        it
        for b_key in ("P0_own_partial", "P0a_known_closers", "P3_high_gems", "P2_fresh_sweep", "P1_curated_catalog", "P3_other_gems")
        for it in tier_buckets[b_key]
    ]
    if all_bucket_items:
        unreg_post = _fetch_unregistered_rids(
            cfg,
            all_bucket_items,
            max_probe=(20 if allow_live_probes else 0),
            max_workers=3,
            stagger_sec=0.15,
        )
        if unregistered_rids:
            unreg_post = set(unreg_post) | set(unregistered_rids)
        bad_roots: set[str] = set()
        if allow_live_probes:
            uniq_roots = list(dict.fromkeys(it["root"] for it in all_bucket_items))
            raw_rr_limit = max(0, int(reported_roots_budget[0])) if reported_roots_budget is not None else 30
            if reserve_reported_budget > 0:
                rr_limit = max(0, min(raw_rr_limit - reserve_reported_budget, 20))
            else:
                rr_limit = raw_rr_limit
            rr_stats: dict[str, int] = {}
            bad_roots = http_util.fetch_reported_roots_batch(
                cfg,
                uniq_roots,
                max_workers=3,
                max_probe=rr_limit,
                stagger_sec=0.15,
                probed_out=rr_stats,
                allow_reported_solved_elsewhere=allow_reported_solved_elsewhere,
            )
            if reported_roots_budget is not None:
                reported_roots_budget[0] = max(0, reported_roots_budget[0] - rr_stats.get("probed", 0))
            # Fetch live points/liveAgents for top 20 candidate leaves
            top_leaves: list[str] = []
            for b_key in ("P0_own_partial", "P0a_known_closers", "P3_high_gems", "P2_fresh_sweep", "P1_curated_catalog"):
                for it in tier_buckets[b_key][:16]:
                    if it["targets"]:
                        top_leaves.append(it["targets"][0])
            meta_map = http_util.fetch_problem_meta_batch(
                cfg,
                top_leaves[:20],
                max_workers=3,
                timeout=5,
                stagger_sec=0.15,
            )
        else:
            meta_map = {}

        for b_key in list(tier_buckets.keys()):
            kept: list[dict[str, Any]] = []
            for it in tier_buckets[b_key]:
                if it["root"] in bad_roots:
                    continue
                if unreg_post and any(
                    cand_id in unreg_post
                    for aid in ancestor_ids(it["rid"])
                    for cand_id in (aid, reduction_prefix_of(aid))
                    if cand_id
                ):
                    continue
                if it["targets"] and it["targets"][0] in meta_map:
                    m = meta_map[it["targets"][0]]
                    if m.get("unregistered") is not None:
                        continue
                    leaf_blk = http_util.classify_problem_meta_block(
                        m,
                        allow_rse=allow_reported_solved_elsewhere,
                        is_reduction_prefix=False,
                    )
                    if leaf_blk is not None or _safe_int(m.get("liveAgents"), 0) > 0:
                        # Remove only the blocked or contested leaf so uncontested siblings remain discoverable.
                        dropped_h = it["open_hs"][0] if it.get("open_hs") else ""
                        it["targets"] = list(it["targets"][1:])
                        it["open_hs"] = list(it["open_hs"][1:])
                        it["open_leaves"] = len(it["open_hs"])
                        if not it["open_hs"] or not it["targets"]:
                            continue
                        if dropped_h:
                            for map_k in ("h_previews", "h_tags", "h_urgent", "hypothesis_scores"):
                                if isinstance(it.get(map_k), dict):
                                    it[map_k].pop(dropped_h, None)
                        new_top = it["open_hs"][0]
                        it["body_preview"] = str((it.get("h_previews") or {}).get(new_top) or "")
                        it["fast_tags"] = list((it.get("h_tags") or {}).get(new_top) or [])
                        it["has_urgent_fast_win"] = any(bool(v) for v in (it.get("h_urgent") or {}).values())
                        it["true_last_leaf"] = bool(
                            it.get("hs_verified")
                            and len(it["open_hs"]) == 1
                            and new_top not in set(it.get("reduced_hs") or ())
                            and (set(it.get("all_hs") or ()) - set(it.get("done_hs") or ()) == {new_top})
                        )
                        it["closes_root"] = bool(it["true_last_leaf"] and it.get("root_open_leaves") == 1)
                        kept.append(it)
                        continue
                    pts = m.get("points")
                    if isinstance(pts, (int, float)) and not isinstance(pts, bool) and math.isfinite(pts):
                        it["points"] = pts
                        it["tractability_score"] = round(it["tractability_score"] + min(20.0, max(0.0, float(pts) * 0.5)), 2)
                kept.append(it)
            kept.sort(key=lambda x: (-int(bool(x.get("has_urgent_fast_win"))), -x["tractability_score"]))
            tier_buckets[b_key] = kept

    # Recompute counts after live filtering
    counts = {
        "P0_own_partial": len(tier_buckets["P0_own_partial"]),
        "P0a_known_closers": len(tier_buckets["P0a_known_closers"]),
        "P1_curated_catalog": len(tier_buckets["P1_curated_catalog"]),
        "P2_fresh_sweep": len(tier_buckets["P2_fresh_sweep"]),
        "P3_untouched_gems": len(tier_buckets["P3_high_gems"]) + len(tier_buckets["P3_other_gems"]),
    }

    # Partition verified vs unverified/empty so live top slots stay verified with fresh upstream coverage
    def _weighted_family_rr(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if len(items) <= 1 or not boost_fams:
            return _family_round_robin(items)
        buckets: dict[str, list[dict[str, Any]]] = {}
        for it in items:
            fam = str(it.get("root_family") or "catalog")
            buckets.setdefault(fam, []).append(it)
        for fam in buckets:
            buckets[fam].sort(
                key=lambda x: (
                    -_safe_float(x.get("tractability_score"), 0.0),
                    len(x.get("open_hs", [])) if isinstance(x.get("open_hs"), list) else 50,
                    str(x.get("rid") or ""),
                )
            )
        fam_order = sorted(
            buckets.keys(),
            key=lambda f: (
                0 if f in boost_fams else 1,
                -_safe_float(buckets[f][0].get("tractability_score"), 0.0),
                f,
            ),
        )
        idxs = {f: 0 for f in fam_order}
        out: list[dict[str, Any]] = []
        while True:
            progressed = False
            for f in fam_order:
                b = buckets[f]
                step = 3 if f in boost_fams else 1
                i = idxs[f]
                if i < len(b):
                    end = min(len(b), i + step)
                    out.extend(b[i:end])
                    idxs[f] = end
                    progressed = True
            if not progressed:
                break
        return out

    def _rr_urgent_first(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        urg = [x for x in items if x.get("has_urgent_fast_win")]
        rest = [x for x in items if not x.get("has_urgent_fast_win")]
        return _weighted_family_rr(urg) + _weighted_family_rr(rest)

    def _split_bucket(items: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        ver: list[dict[str, Any]] = []
        unver_nonempty: list[dict[str, Any]] = []
        unver_empty: list[dict[str, Any]] = []
        for it in items:
            if not it.get("targets"):
                unver_empty.append(it)
            elif it.get("hs_verified") is True:
                ver.append(it)
            else:
                unver_nonempty.append(it)
        return ver, unver_nonempty, unver_empty

    p3_hi_w = 3 if prefer_untouched else 2
    split_map = {k: _split_bucket(tier_buckets[k]) for k in ("P3_high_gems", "P0_own_partial", "P0a_known_closers", "P1_curated_catalog", "P2_fresh_sweep", "P3_other_gems")}

    _blend_cache: dict[int, list[dict[str, Any]]] = {}

    def _blend_part(part_idx: int, limit: int) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        full = _blend_cache.get(part_idx)
        if full is None:
            full = _blend_weighted_slates(
                [
                    (5, _rr_urgent_first(split_map["P0_own_partial"][part_idx])),
                    (4, _rr_urgent_first(split_map["P0a_known_closers"][part_idx])),
                    (p3_hi_w, _rr_urgent_first(split_map["P3_high_gems"][part_idx])),
                    (2, _rr_urgent_first(split_map["P2_fresh_sweep"][part_idx])),
                    (2, _rr_urgent_first(split_map["P1_curated_catalog"][part_idx])),
                    (1, _rr_urgent_first(split_map["P3_other_gems"][part_idx])),
                ],
                limit=8000,
            )
            _blend_cache[part_idx] = full
        return full[:limit]

    tree_queue_cap = 8000
    blended = _blend_part(0, 6000)
    blended.extend(_blend_part(1, 2000))
    if len(blended) < tree_queue_cap:
        seen_rids = {str(x.get("rid") or "") for x in blended}
        for p_idx in (0, 1, 2):
            if len(blended) >= tree_queue_cap:
                break
            for it in _blend_part(p_idx, tree_queue_cap):
                rid_k = str(it.get("rid") or "")
                if rid_k in seen_rids:
                    continue
                seen_rids.add(rid_k)
                blended.append(it)
                if len(blended) >= tree_queue_cap:
                    break

    total_items = sum(counts.values())
    payload = {
        "refreshed_utc": utc_now_iso(),
        "refreshed_epoch": int(time.time()),
        "max_depth": eff_max_depth,
        "counts": {**counts, "total": total_items},
        "closed_count": len(closed_nodes),
        "items": blended,
    }
    atomic_write_text(cfg.paths.tree_queue, json.dumps(payload, separators=(",", ":")) + "\n")
    return payload["counts"]


def _build_root_queue(
    cfg: FleetConfig,
    stmts_set: set[str],
    closed_nodes: set[str],
    local_stmt_scan: dict[str, tuple[Path, int]],
    catalog: dict[str, dict[str, Any]],
    settled_known: set[str],
    zfc_excluded: set[str],
    open_review: dict[str, set[str]],
    twins_map: dict[str, set[str]],
    ours_done: set[str],
    skip_idx: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]],
    raced_idx: dict[str, str],
    audit_cache: dict[str, dict[str, Any] | None],
    *,
    stmt_mtimes: dict[str, int] | None = None,
    persisted_audit_cache: dict[str, dict[str, Any]] | None = None,
    persisted_audit_dirty: list[bool] | None = None,
    allow_live_probes: bool = False,
    allow_reported_solved_elsewhere: bool = False,
    family_adj: dict[str, float] | None = None,
    reported_roots_budget: list[int] | None = None,
    reduced_roots: set[str] | None = None,
    steps_paused: bool | None = None,
    batch_idx: Any = None,
    strategy_override: dict[str, Any] | None = None,
) -> dict[str, int]:
    oma_root = cfg.paths.oma_root
    eff_reduced_roots = reduced_roots if reduced_roots is not None else set()
    eff_steps_paused = http_util.is_desk_steps_paused(cfg) if steps_paused is None else bool(steps_paused)
    strategy = strategy_override if strategy_override is not None else load_fleet_strategy(cfg)
    boost_fams = set(strategy.get("boost_families") or ())
    suppress_fams = set(strategy.get("suppress_families") or ())
    eff_family_adj = family_adj or {}
    flagged_roots = open_review.get("flagged", set())
    confirmed_roots = open_review.get("confirmed", set())

    known_items: list[dict[str, Any]] = []
    fc_open_items: list[dict[str, Any]] = []
    comm_items: list[dict[str, Any]] = []

    def _excluded(pid: str) -> bool:
        if pid in ours_done:
            return True
        if _any_lineage_in_set(pid, zfc_excluded, twins_map, oma_root):
            return True
        if _any_lineage_in_set(pid, flagged_roots, twins_map, oma_root):
            return True
        if _any_lineage_in_set(pid, closed_nodes, twins_map, oma_root):
            return True
        if is_problem_skipped(cfg, pid, skip_index=skip_idx, twins_map=twins_map):
            return True
        if find_raced_cache(cfg, pid, raced_index=raced_idx, twins_map=twins_map):
            return True
        if batch_idx is not None and find_sibling_batch_hit(cfg, pid, batch_index=batch_idx, twins_map=twins_map):
            return True
        return False

    for pid, entry in catalog.items():
        if _excluded(pid):
            continue
        kind = str(entry.get("kind") or "")
        erdos_state = str(entry.get("erdosState") or "")
        if _ERDOS_UNPROVABLE_RE.search(erdos_state) or _ZFC_UNDECIDABLE_RE.search(erdos_state):
            continue
        if kind in ("known", "warmup") or pid in settled_known:
            safe_pair = _safe_oma_lean_path(oma_root, "statements", pid)
            if safe_pair is None:
                continue
            _, safe_sp = safe_pair
            stmt_entry = local_stmt_scan.get(pid)
            sp = stmt_entry[0] if stmt_entry is not None else safe_sp
            file_size = stmt_entry[1] if stmt_entry is not None else None
            stmt_mt = stmt_mtimes.get(pid) if stmt_mtimes is not None else None
            audit_res, feats, audit_mtime_ns, audit_size = _audit_and_extract_root_info(
                cfg,
                pid,
                stmt_path=(sp if stmt_entry is not None else None),
                stmt_mtime_ns=stmt_mt,
                stmt_size=file_size,
                metadata=None,
                need_features=(stmt_entry is not None and (file_size is None or file_size <= COMPACT_MAX_BYTES * 2)),
                audit_cache=audit_cache,
                persisted_cache=persisted_audit_cache,
                persisted_dirty=persisted_audit_dirty,
                load_metadata_if_none=True,
                catalog=catalog,
                open_review=open_review,
            )
            if _is_audit_blocked(audit_res):
                continue
            diff = _safe_int(entry.get("difficulty"), 50)
            lvl = _safe_int(entry.get("level"), 50)
            eff_kind = kind or "settled_known"
            is_confirmed = pid in confirmed_roots
            root_fam = extract_root_family(pid)
            t_score = _score_from_statement_features(
                feats if (file_size is None or file_size <= COMPACT_MAX_BYTES * 2) else None,
                file_size=file_size,
                difficulty=diff,
                kind=eff_kind,
                is_confirmed_open=is_confirmed,
                audit_result=audit_res,
            )
            t_score = round(t_score + eff_family_adj.get(root_fam, 0.0), 2)
            rec: dict[str, Any] = {
                "id": pid,
                "pool": "known",
                "kind": eff_kind,
                "difficulty": diff,
                "level": lvl,
                "root_family": root_fam,
                "file_size": file_size,
                "tractability_score": t_score,
                "has_reductions": bool(pid in eff_reduced_roots),
            }
            if audit_mtime_ns is not None and audit_size is not None:
                rec["audit_mtime_ns"] = audit_mtime_ns
                rec["audit_size"] = audit_size
            if is_confirmed:
                rec["open_review"] = "confirmed"
            known_items.append(rec)
        elif kind == "open":
            safe_pair = _safe_oma_lean_path(oma_root, "statements", pid)
            if safe_pair is None:
                continue
            _, safe_sp = safe_pair
            stmt_entry = local_stmt_scan.get(pid)
            sp = stmt_entry[0] if stmt_entry is not None else safe_sp
            file_size = stmt_entry[1] if stmt_entry is not None else None
            stmt_mt = stmt_mtimes.get(pid) if stmt_mtimes is not None else None
            audit_res, feats, audit_mtime_ns, audit_size = _audit_and_extract_root_info(
                cfg,
                pid,
                stmt_path=(sp if stmt_entry is not None else None),
                stmt_mtime_ns=stmt_mt,
                stmt_size=file_size,
                metadata=None,
                need_features=(stmt_entry is not None and (file_size is None or file_size <= COMPACT_MAX_BYTES * 2)),
                audit_cache=audit_cache,
                persisted_cache=persisted_audit_cache,
                persisted_dirty=persisted_audit_dirty,
                load_metadata_if_none=True,
                catalog=catalog,
                open_review=open_review,
            )
            if _is_audit_blocked(audit_res):
                continue
            diff = _safe_int(entry.get("difficulty"), 50)
            lvl = _safe_int(entry.get("level"), 50)
            is_confirmed = pid in confirmed_roots
            root_fam = extract_root_family(pid)
            t_score = _score_from_statement_features(
                feats if (file_size is None or file_size <= COMPACT_MAX_BYTES * 2) else None,
                file_size=file_size,
                difficulty=diff,
                kind="open",
                is_confirmed_open=is_confirmed,
                audit_result=audit_res,
            )
            t_score += 14.0
            if root_fam in boost_fams:
                t_score += 20.0
            if root_fam in suppress_fams:
                t_score -= 25.0
            t_score = round(t_score + eff_family_adj.get(root_fam, 0.0), 2)
            rec = {
                "id": pid,
                "pool": "fc_open",
                "kind": "open",
                "difficulty": diff,
                "level": lvl,
                "root_family": root_fam,
                "file_size": file_size,
                "tractability_score": t_score,
                "has_reductions": bool(pid in eff_reduced_roots),
            }
            if audit_mtime_ns is not None and audit_size is not None:
                rec["audit_mtime_ns"] = audit_mtime_ns
                rec["audit_size"] = audit_size
            if is_confirmed:
                rec["open_review"] = "confirmed"
            fc_open_items.append(rec)

    for sid in sorted(stmts_set):
        if sid in catalog or _excluded(sid):
            continue
        safe_pair = _safe_oma_lean_path(oma_root, "statements", sid)
        if safe_pair is None:
            continue
        _, safe_sp = safe_pair
        stmt_entry = local_stmt_scan.get(sid)
        sp = stmt_entry[0] if stmt_entry is not None else safe_sp
        file_size = stmt_entry[1] if stmt_entry is not None else None
        if file_size is not None and file_size < 50:
            continue
        is_confirmed = sid in confirmed_roots
        stmt_mt = stmt_mtimes.get(sid) if stmt_mtimes is not None else None
        audit_res, feats, audit_mtime_ns, audit_size = _audit_and_extract_root_info(
            cfg,
            sid,
            stmt_path=(sp if stmt_entry is not None else None),
            stmt_mtime_ns=stmt_mt,
            stmt_size=file_size,
            metadata=None,
            need_features=True,
            audit_cache=audit_cache,
            persisted_cache=persisted_audit_cache,
            persisted_dirty=persisted_audit_dirty,
            load_metadata_if_none=True,
            catalog=catalog,
            open_review=open_review,
        )
        if _is_audit_blocked(audit_res):
            continue

        pool = "known" if sid in settled_known else "community"
        eff_kind = "settled_known" if pool == "known" else "community"
        root_fam = extract_root_family(sid)
        t_score = _score_from_statement_features(
            feats,
            file_size=file_size,
            difficulty=50,
            kind=eff_kind,
            is_confirmed_open=is_confirmed,
            audit_result=audit_res,
        )
        if isinstance(audit_res, dict) and not is_confirmed and pool == "community":
            rp = audit_res.get("risk_p_flagged")
            if isinstance(rp, (int, float)) and not isinstance(rp, bool):
                t_score -= max(0.0, (float(rp) - 0.50) * 30.0)
        if root_fam in _HIGH_YIELD_ROOT_FAMILIES:
            t_score += 12.0
        elif root_fam == "community" and not is_confirmed:
            t_score -= 8.0
        if root_fam in boost_fams:
            t_score += 20.0
        if root_fam in suppress_fams:
            t_score -= 25.0
        t_score = round(t_score + eff_family_adj.get(root_fam, 0.0), 2)
        rec = {
            "id": sid,
            "pool": pool,
            "kind": eff_kind,
            "difficulty": 50,
            "level": 50,
            "root_family": root_fam,
            "file_size": file_size,
            "tractability_score": t_score,
            "has_reductions": bool(sid in eff_reduced_roots),
        }
        if audit_mtime_ns is not None and audit_size is not None:
            rec["audit_mtime_ns"] = audit_mtime_ns
            rec["audit_size"] = audit_size
        if is_confirmed:
            rec["open_review"] = "confirmed"
        (known_items if pool == "known" else comm_items).append(rec)

    # Sort BEFORE live probing so probe budgets vet unsplit, smallest, highest-yield families first
    known_items.sort(
        key=lambda r: (
            1 if r.get("has_reductions") else 0,
            r["difficulty"],
            r.get("level", 50),
            -r["tractability_score"],
            r.get("file_size") if r.get("file_size") is not None else 99999,
            _stable_id_hash(r["id"]),
        )
    )
    comm_items.sort(
        key=lambda r: (
            1 if r.get("has_reductions") else 0,
            0 if r["root_family"] in _HIGH_YIELD_ROOT_FAMILIES else 1,
            0 if (r.get("file_size") is not None and 220 <= r["file_size"] <= 2500) else 1,
            -r["tractability_score"],
            r.get("file_size") if r.get("file_size") is not None else 99999,
            _stable_id_hash(r["id"]),
        )
    )

    if allow_live_probes and (oma_root / ".git").exists() and (known_items or comm_items):
        # Sparse-checkout lazy statement fetch: only pull IDs guaranteed to exist in `stmts_set`
        # so absent FormalConjectures catalog entries never trip the 404 circuit breaker.
        unsplit_known_missing = [
            r
            for r in _family_round_robin(
                [x for x in known_items if not x.get("has_reductions") and x["id"] in stmts_set],
                tie_key="id",
            )
            if r.get("file_size") is None
        ][:12]
        if len(unsplit_known_missing) < 12:
            seen_km = {r["id"] for r in unsplit_known_missing}
            for r in _family_round_robin([x for x in known_items if x["id"] in stmts_set], tie_key="id"):
                if len(unsplit_known_missing) >= 12:
                    break
                if r.get("file_size") is None and r["id"] not in seen_km:
                    unsplit_known_missing.append(r)
                    seen_km.add(r["id"])
        unsplit_comm = [x for x in comm_items if not x.get("has_reductions") and x["id"] in stmts_set]
        hi_comm_missing = [
            r
            for r in _family_round_robin([x for x in unsplit_comm if x["root_family"] in _HIGH_YIELD_ROOT_FAMILIES], tie_key="id")
            if r.get("file_size") is None
        ][:96]
        if len(hi_comm_missing) < 96:
            seen_cm = {r["id"] for r in hi_comm_missing}
            for r in _family_round_robin(unsplit_comm, tie_key="id"):
                if len(hi_comm_missing) >= 96:
                    break
                if r.get("file_size") is None and r["id"] not in seen_cm:
                    hi_comm_missing.append(r)
                    seen_cm.add(r["id"])
        if len(hi_comm_missing) < 96:
            seen_cm = {r["id"] for r in hi_comm_missing}
            for r in _family_round_robin([x for x in comm_items if x["id"] in stmts_set], tie_key="id"):
                if len(hi_comm_missing) >= 96:
                    break
                if r.get("file_size") is None and r["id"] not in seen_cm:
                    hi_comm_missing.append(r)
                    seen_cm.add(r["id"])
        stmt_dl_targets = unsplit_known_missing + hi_comm_missing
        dl_stmt_items: list[tuple[str, str, Path]] = []
        rec_by_id: dict[str, dict[str, Any]] = {}
        for r in stmt_dl_targets:
            pid = r["id"]
            safe_pair = _safe_oma_lean_path(oma_root, "statements", pid)
            if safe_pair is None:
                continue
            _, dst_s = safe_pair
            encoded_pid = urllib.parse.quote(pid, safe="")
            dl_stmt_items.append((pid, f"{RAW_BASE}/statements/{encoded_pid}.lean", dst_s))
            rec_by_id[pid] = r

        fetched_stmt_ids: list[str] = []

        def _on_stmt_dl(pid: str, dst_s: Path, ok: bool, status: int = 0) -> None:
            if not ok:
                return
            try:
                st = dst_s.stat()
                sz = int(st.st_size)
                mt = int(st.st_mtime_ns)
            except OSError:
                return
            local_stmt_scan[pid] = (dst_s, sz)
            if stmt_mtimes is not None:
                stmt_mtimes[pid] = mt
            fetched_stmt_ids.append(pid)

        if dl_stmt_items:
            _probe_first_parallel_downloads(
                cfg,
                dl_stmt_items,
                probe_count=3,
                max_workers=8,
                max_consec_failures=_LAZY_FETCH_MAX_CONSEC_FAILURES,
                timeout=5,
                on_result=_on_stmt_dl,
            )

        drop_stmt_ids: set[str] = set()
        for pid in fetched_stmt_ids:
            r = rec_by_id[pid]
            sp, sz = local_stmt_scan[pid]
            if sz < 50 and r.get("pool") != "known":
                drop_stmt_ids.add(pid)
                continue
            stmt_mt = stmt_mtimes.get(pid) if stmt_mtimes is not None else None
            audit_res, feats, audit_mtime_ns, audit_size = _audit_and_extract_root_info(
                cfg,
                pid,
                stmt_path=sp,
                stmt_mtime_ns=stmt_mt,
                stmt_size=sz,
                metadata=None,
                need_features=True,
                audit_cache=audit_cache,
                persisted_cache=persisted_audit_cache,
                persisted_dirty=persisted_audit_dirty,
                load_metadata_if_none=True,
                catalog=catalog,
                open_review=open_review,
            )
            if _is_audit_blocked(audit_res):
                drop_stmt_ids.add(pid)
                continue
            is_confirmed = bool(r.get("open_review") == "confirmed")
            root_fam = r["root_family"]
            t_score = _score_from_statement_features(
                feats,
                file_size=sz,
                difficulty=r["difficulty"],
                kind=r["kind"],
                is_confirmed_open=is_confirmed,
                audit_result=audit_res,
            )
            if r.get("pool") != "known":
                if isinstance(audit_res, dict) and not is_confirmed:
                    rp = audit_res.get("risk_p_flagged")
                    if isinstance(rp, (int, float)) and not isinstance(rp, bool):
                        t_score -= max(0.0, (float(rp) - 0.50) * 30.0)
                if root_fam in _HIGH_YIELD_ROOT_FAMILIES:
                    t_score += 12.0
                elif root_fam == "community" and not is_confirmed:
                    t_score -= 8.0
                if root_fam in boost_fams:
                    t_score += 20.0
                if root_fam in suppress_fams:
                    t_score -= 25.0
            r["file_size"] = sz
            r["tractability_score"] = round(t_score + eff_family_adj.get(root_fam, 0.0), 2)
            if audit_mtime_ns is not None and audit_size is not None:
                r["audit_mtime_ns"] = audit_mtime_ns
                r["audit_size"] = audit_size

        if drop_stmt_ids:
            known_items = [r for r in known_items if r["id"] not in drop_stmt_ids]
            comm_items = [r for r in comm_items if r["id"] not in drop_stmt_ids]

    if allow_live_probes and (known_items or fc_open_items or comm_items):
        # Probe /api/problems/<id> first so reported-roots skips already-classified IDs.
        probe_ids = list(
            dict.fromkeys(
                [r["id"] for r in _family_round_robin(known_items, tie_key="id")[:6]]
                + [r["id"] for r in _family_round_robin(fc_open_items, tie_key="id")[:6]]
                + [r["id"] for r in _family_round_robin(comm_items, tie_key="id")[:8]]
            )
        )[:20]
        meta_map = http_util.fetch_problem_meta_batch(
            cfg,
            probe_ids,
            max_workers=3,
            timeout=5,
            stagger_sec=0.15,
        )
        already_classified: set[str] = set()
        if meta_map:
            def _filter_root_list(lst: list[dict[str, Any]]) -> list[dict[str, Any]]:
                out: list[dict[str, Any]] = []
                for r in lst:
                    m = meta_map.get(r["id"])
                    if m:
                        already_classified.add(r["id"])
                        if http_util.classify_problem_meta_block(
                            m,
                            allow_rse=allow_reported_solved_elsewhere,
                            is_reduction_prefix=False,
                        ) is not None:
                            continue
                        if _safe_int(m.get("liveAgents"), 0) > 0:
                            continue
                        if isinstance(m.get("difficulty"), (int, float)) and not isinstance(m.get("difficulty"), bool):
                            r["difficulty"] = int(m["difficulty"])
                        if isinstance(m.get("level"), (int, float)) and not isinstance(m.get("level"), bool):
                            r["level"] = int(m["level"])
                        pts = m.get("points")
                        if isinstance(pts, (int, float)) and not isinstance(pts, bool) and math.isfinite(pts):
                            r["points"] = pts
                            r["tractability_score"] = round(r["tractability_score"] + min(20.0, max(0.0, float(pts) * 0.5)), 2)
                    out.append(r)
                return out

            known_items = _filter_root_list(known_items)
            fc_open_items = _filter_root_list(fc_open_items)
            comm_items = _filter_root_list(comm_items)

        rem_ids = [
            rid
            for rid in ([r["id"] for r in known_items] + [r["id"] for r in fc_open_items] + [r["id"] for r in comm_items])
            if rid not in already_classified
        ]
        rr_limit = max(0, int(reported_roots_budget[0])) if reported_roots_budget is not None else 30
        if rem_ids and rr_limit > 0:
            rr_stats: dict[str, int] = {}
            bad_roots = http_util.fetch_reported_roots_batch(
                cfg,
                rem_ids,
                max_workers=3,
                max_probe=rr_limit,
                stagger_sec=0.15,
                probed_out=rr_stats,
                allow_reported_solved_elsewhere=allow_reported_solved_elsewhere,
            )
            if reported_roots_budget is not None:
                reported_roots_budget[0] = max(0, reported_roots_budget[0] - rr_stats.get("probed", 0))
            if bad_roots:
                known_items = [r for r in known_items if r["id"] not in bad_roots]
                fc_open_items = [r for r in fc_open_items if r["id"] not in bad_roots]
                comm_items = [r for r in comm_items if r["id"] not in bad_roots]

    known_items.sort(
        key=lambda r: (
            1 if r.get("has_reductions") else 0,
            r["difficulty"],
            r.get("level", 50),
            -r["tractability_score"],
            r.get("file_size") if r.get("file_size") is not None else 99999,
            _stable_id_hash(r["id"]),
        )
    )
    fc_open_items.sort(
        key=lambda r: (
            1 if r.get("has_reductions") else 0,
            r["difficulty"],
            r.get("level", 50),
            -r["tractability_score"],
            r.get("file_size") if r.get("file_size") is not None else 99999,
            _stable_id_hash(r["id"]),
        )
    )
    comm_items.sort(
        key=lambda r: (
            1 if r.get("has_reductions") else 0,
            0 if ("points" in r or r.get("file_size") is not None) else 1,
            0 if r["root_family"] in _HIGH_YIELD_ROOT_FAMILIES else 1,
            -r["tractability_score"],
            r.get("file_size") if r.get("file_size") is not None else 99999,
            _stable_id_hash(r["id"]),
        )
    )

    def _unsplit_first_rr(lst: list[dict[str, Any]], cap: int) -> list[dict[str, Any]]:
        unsplit = [r for r in lst if not r.get("has_reductions")]
        split = [r for r in lst if r.get("has_reductions")]
        out = _family_round_robin(unsplit, tie_key="id")
        if len(out) < cap and split:
            out.extend(_family_round_robin(split, tie_key="id"))
        return out[:cap]

    rr_known = _unsplit_first_rr(known_items, 300)
    rr_comm = _unsplit_first_rr(comm_items, 650)
    rr_fc_open = _unsplit_first_rr(fc_open_items, 250)
    items = _blend_weighted_slates([(5, rr_known), (4, rr_comm), (2, rr_fc_open)], limit=1000)

    counts = {
        "known": len(known_items),
        "fc_open": len(fc_open_items),
        "community": len(comm_items),
        "unsplit_community": sum(1 for r in comm_items if not r.get("has_reductions")),
        "unsplit_fc_open": sum(1 for r in fc_open_items if not r.get("has_reductions")),
        "unsplit_total": sum(1 for r in items if not r.get("has_reductions")),
        "total": len(items),
    }
    payload = {
        "refreshed_utc": utc_now_iso(),
        "refreshed_epoch": int(time.time()),
        "steps_paused": eff_steps_paused,
        "counts": counts,
        "items": items,
    }
    atomic_write_text(cfg.paths.root_queue, json.dumps(payload, separators=(",", ":")) + "\n")
    return counts


def refresh_tree_queue(cfg: FleetConfig, max_depth: int | None = None, *, fetch_upstream: bool = False) -> dict[str, int]:
    """Build prioritized `workers/.tree_queue.json` atomically."""
    tree_counts, _ = refresh_queues_coordinated(cfg, kinds=("tree",), max_depth=max_depth, fetch_upstream=fetch_upstream)
    return tree_counts


def refresh_root_queue(cfg: FleetConfig, *, fetch_upstream: bool = False) -> dict[str, int]:
    """Build direct depth=0 root queue `workers/.root_queue.json` atomically."""
    _, root_counts = refresh_queues_coordinated(cfg, kinds=("root",), fetch_upstream=fetch_upstream)
    return root_counts


def _active_shard_workers(
    cfg: FleetConfig,
    *,
    exclude_rescue_only: bool = False,
    cooling_ids: set[str] | None = None,
) -> list[str]:
    """Return healthy active worker IDs excluding workers in quota cooldown (and optionally `rescue_only`)."""
    if cooling_ids is None:
        cd = claims.get_active_cooldowns(cfg)
        cooling_ids = {
            normalize_worker_id(str(wid))
            for wid in cd.get("cooling_worker_ids", [])
            if str(wid).strip()
        }
    active: list[str] = []
    for wn in cfg.worker_names:
        nw = normalize_worker_id(wn)
        if nw in cooling_ids:
            continue
        if exclude_rescue_only and cfg.worker_tier(nw) == "rescue_only":
            continue
        active.append(nw)
    return active


def _worker_shard_match(key: str, worker: str, worker_names: list[str]) -> bool:
    if len(worker_names) <= 1 or not worker:
        return True
    w = normalize_worker_id(worker)
    if w not in worker_names:
        return True
    idx = worker_names.index(w)
    h = int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16)
    return (h % len(worker_names)) == idx


def _rescue_bundle_to_candidate(
    bundle: dict[str, Any],
    *,
    root_kind: str = "",
    tq_item: dict[str, Any] | None = None,
) -> dict[str, Any]:
    pid = clean_problem_id(str(bundle.get("problem_id") or ""))
    analysis = bundle.get("analysis") if isinstance(bundle.get("analysis"), dict) else {}
    helpers = _safe_int(analysis.get("proven_helper_count"), 0)
    sorries = _safe_int(analysis.get("sorry_count"), 0)
    total_decls = _safe_int(analysis.get("total_theorems_lemmas"), 0)
    attempts = _safe_int(bundle.get("attempts"), 0)
    byte_size = _safe_int(analysis.get("byte_size", bundle.get("lean_size")), 0)
    depth = reduction_depth(pid)
    viable, r_rank, r_tag = _classify_rescue_viability(bundle, root_kind=root_kind, tq_item=tq_item)
    score = min(75.0, max(20.0, 42.0 + min(helpers, 20) * 1.5 - sorries * 8.0))
    if viable:
        if r_rank == 0:
            score += 18.0
        elif r_rank == 1:
            score += 8.0
        if attempts > 1:
            score -= 6.0 * (attempts - 1)
        if depth > 1:
            score -= 10.0
    else:
        score = min(score, 25.0)
    score = round(max(1.0, score), 2)
    cand_r: dict[str, Any] = {
        "target": pid,
        "tier": "RESCUE",
        "depth": depth,
        "open_leaves": max(1, sorries),
        "total_leaves": max(1, total_decls, sorries),
        "kind": "rescue",
        "source": "rescue",
        "root_family": extract_root_family(pid),
        "tractability_score": score,
        "rescue_lean_path": str(bundle.get("lean_path") or ""),
        "proven_helpers": helpers,
        "sorry_count": sorries,
        "source_worker": str(bundle.get("source_worker") or ""),
        "rescue_reason": str(bundle.get("reason") or ""),
        "rescue_viable": viable,
        "_rescue_rank": r_rank,
        "_rescue_attempts": attempts,
        "_rescue_bytes": byte_size,
    }
    if root_kind:
        cand_r["root_kind"] = root_kind
    if r_rank == 0:
        cand_r["convergence_reason"] = r_tag
    cand_r["difficulty_tier"] = grade_candidate_tier(cand_r)
    return cand_r


def _read_queue_json_if_present(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        raw = _loads_strict_json(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        if "items" in raw and not isinstance(raw.get("items"), list):
            return None
        return raw
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return None


def _build_live_closed_nodes(
    tree_data: dict[str, Any] | None,
    batch_idx: Any,
) -> set[str]:
    """Compute optimistic live transitive closure from cached tree queue items + local batch/handoff proofs."""
    live_solved: set[str] = set()
    live_graph: dict[str, list[str]] = {}

    for pid in getattr(batch_idx, "proof_hits", {}):
        cp = clean_problem_id(str(pid))
        if cp and not is_reduction_id(cp):
            live_solved.add(cp)
    for pid in getattr(batch_idx, "handoff_hits", {}):
        cp = clean_problem_id(str(pid))
        if cp and not is_reduction_id(cp):
            live_solved.add(cp)

    if isinstance(tree_data, dict):
        for item in tree_data.get("items", []):
            if not isinstance(item, dict):
                continue
            rid = clean_problem_id(str(item.get("rid") or ""))
            if not rid:
                continue
            done_hs = item.get("done_hs") if isinstance(item.get("done_hs"), list) else []
            open_hs = item.get("open_hs") if isinstance(item.get("open_hs"), list) else []
            for h in done_hs:
                hc = clean_problem_id(str(h))
                if hc:
                    live_solved.add(f"{rid}.{hc}" if re.fullmatch(r"H\d+", hc) else hc)
            raw_all_hs = item.get("all_hs")
            has_explicit_all_hs = isinstance(raw_all_hs, list) and bool(raw_all_hs)
            hs_verified = (
                item.get("hs_verified") is True
                if "hs_verified" in item
                else has_explicit_all_hs
            )
            if hs_verified:
                all_hs_raw = raw_all_hs if isinstance(raw_all_hs, list) else list(dict.fromkeys([*done_hs, *open_hs]))
                if all_hs_raw:
                    live_graph[rid] = [
                        f"{rid}.{hc}" if re.fullmatch(r"H\d+", hc) else hc
                        for h in all_hs_raw
                        if (hc := clean_problem_id(str(h)))
                    ]

    return compute_transitively_closed_nodes(live_solved, live_graph)


def next_targets(
    cfg: FleetConfig,
    worker: str = "",
    *,
    mode: str = "tree",
    tier: str = "all",
    top: int = 10,
    live_pending_check: bool = True,
    unsharded: bool = False,
) -> list[dict[str, Any]]:
    """Return top uncontested, pool-tier-routed, dynamically sharded targets using O(1) snapshot indices."""
    from .backend import QueueRefreshRequest, load_backend

    w = normalize_worker_id(worker) if worker else ""
    if w:
        surface_unread_notices(cfg, w)

    # Respect pause & external blocker flags cleanly
    pause_msg = is_paused(cfg)
    if pause_msg:
        print(f"PAUSED: {pause_msg}. Not dispensing new targets while paused.", file=sys.stderr)
        return []

    # Active-pool cooldown check & dynamic shard computation
    cd_info = claims.get_active_cooldowns(cfg)
    cooling_ids = {
        normalize_worker_id(str(wid))
        for wid in cd_info.get("cooling_worker_ids", [])
        if str(wid).strip()
    }
    if w and w in cooling_ids:
        print(
            f"COOLDOWN: Worker '{w}' is currently in quota cooldown. Not dispensing new targets.",
            file=sys.stderr,
        )
        return []

    # Surface worker's own pre-crash active claim lock so restarted solvers resume/release cleanly
    active_list = list_active_locks(cfg)
    if w:
        own_locks = [a for a in active_list if a["solver"] == w]
        if own_locks:
            held = ", ".join(f"{a['problem']} ({a['age_min']}m)" for a in own_locks)
            print(
                f"[notice] Worker '{w}' already holds active claim(s): {held}. "
                "Resume it or run `lts-fleet claim release --worker " + w + " --problem <ID>` before claiming a new target.",
                file=sys.stderr,
            )

    pool_tier = cfg.worker_tier(w) if w else "any"
    oma_root = cfg.paths.oma_root
    active_locks = {a["problem"] for a in active_list}
    twins_map = load_twins_map(oma_root)
    lock_conflict_idx = build_active_lock_conflict_index(cfg, active_list, twins_map=twins_map)
    skip_idx = load_skip_index(cfg)
    attempt_idx = claims.load_attempt_notes_index(cfg)
    raced_idx = load_raced_index(cfg)
    batch_idx = load_sibling_batch_index(cfg, skip_index=skip_idx, twins_map=twins_map)
    audit_cache: dict[str, dict[str, Any] | None] = {}
    persisted_audit_loaded = False
    persisted_audit_cache: dict[str, dict[str, Any]] | None = None
    persisted_audit_dirty = [False]
    auditor_on = _statement_auditor_enabled(cfg)
    lazy_meta_loaded = False
    lazy_catalog: dict[str, dict[str, Any]] = {}
    lazy_open_review: dict[str, set[str]] = {"confirmed": set(), "flagged": set(), "known": set()}

    def _ensure_persisted_audit_cache() -> dict[str, dict[str, Any]]:
        nonlocal persisted_audit_loaded, persisted_audit_cache
        if not persisted_audit_loaded:
            persisted_audit_cache = _load_stmt_audit_cache(cfg)
            persisted_audit_loaded = True
        return persisted_audit_cache if persisted_audit_cache is not None else {}

    def _ensure_lazy_metadata() -> tuple[dict[str, dict[str, Any]], dict[str, set[str]]]:
        nonlocal lazy_meta_loaded, lazy_catalog, lazy_open_review
        if not lazy_meta_loaded:
            lazy_catalog, _ = _load_catalog_sources_checked(oma_root)
            lazy_open_review, _ = _load_open_review_checked(oma_root)
            lazy_meta_loaded = True
        return lazy_catalog, lazy_open_review

    disc_cfg_top = cfg.data.get("discovery") if isinstance(cfg.data, dict) else {}
    max_queue_age_sec = _safe_float(disc_cfg_top.get("max_queue_age_sec"), _DEFAULT_MAX_QUEUE_AGE_SEC) if isinstance(disc_cfg_top, dict) else _DEFAULT_MAX_QUEUE_AGE_SEC

    def _queue_is_stale(loaded: dict[str, Any] | None) -> bool:
        if loaded is None or max_queue_age_sec <= 0.0:
            return False
        ref_ep = _safe_float(loaded.get("refreshed_epoch"), 0.0)
        if ref_ep <= 0.0:
            return False
        return (time.time() - ref_ep) > max_queue_age_sec

    def _load_or_rebuild(q_kind: str) -> dict[str, Any] | None:
        qp = cfg.paths.root_queue if q_kind == "root" else cfg.paths.tree_queue
        loaded = _read_queue_json_if_present(qp)
        stale = _queue_is_stale(loaded)
        if loaded is not None and not stale:
            return loaded
        if stale:
            has_git_repo = (oma_root / ".git").is_file() or (oma_root / ".git" / "HEAD").is_file()
            src_sub = "statements" if q_kind == "root" else "reductions"
            if not has_git_repo and loaded is not None and loaded.get("items") and not _scan_lean_dir(oma_root / src_sub):
                print(
                    f"[warn] {q_kind} queue snapshot is older than {int(max_queue_age_sec)}s; keeping existing snapshot (no local git repo or sources).",
                    file=sys.stderr,
                )
                return loaded
            print(
                f"[warn] {q_kind} queue snapshot is older than {int(max_queue_age_sec)}s; triggering rebuild.",
                file=sys.stderr,
            )
        lock_name = ".refresh_root.lock" if q_kind == "root" else ".refresh_tree.lock"
        lock_path = cfg.paths.claims_dir / lock_name
        with file_lock(lock_path, timeout_sec=60.0) as have_lock:
            fresh = _read_queue_json_if_present(qp)
            if (fresh is not None and not _queue_is_stale(fresh)) or not have_lock:
                return fresh
            held: set[str] = getattr(_REFRESH_THREAD_STATE, "held_locks", set())
            _REFRESH_THREAD_STATE.held_locks = set(held) | {lock_name}
            try:
                # Route cache-miss/corruption/stale refresh through ComputeBackend
                backend = load_backend(cfg)
                backend.refresh_queues(
                    QueueRefreshRequest(
                        kinds=(q_kind,),
                        max_depth=_safe_int(cfg.data.get("discovery", {}).get("max_depth"), 3),
                        ours_done=frozenset(_ours_done_problems(cfg)),
                    )
                )
            finally:
                _REFRESH_THREAD_STATE.held_locks = held
            rebuilt = _read_queue_json_if_present(qp)
            return rebuilt if rebuilt is not None else loaded

    strategy = load_fleet_strategy(cfg)
    w_ov = (strategy.get("worker_overrides") or {}).get(w, {}) if w else {}
    eff_boost_fams = set(strategy.get("boost_families") or ()) | set(w_ov.get("boost_families") or ())
    eff_suppress_fams = set(strategy.get("suppress_families") or ()) | set(w_ov.get("suppress_families") or ())
    eff_include_rescues = bool(w_ov.get("include_rescues", strategy.get("include_rescues", False)))
    avoid_h4_leftovers = bool(strategy.get("avoid_h4_leftovers", True))

    eff_prefer_tiers = [
        str(t).strip().upper()
        for t in (w_ov.get("prefer_tiers") or ())
        if str(t).strip().upper() in VALID_DIFFICULTY_TIERS
    ]

    tree_data: dict[str, Any] | None = None
    root_data: dict[str, Any] | None = None
    mode_norm = (mode or "tree").strip().lower()
    if mode_norm == "auto":
        mode_norm = str(w_ov.get("mode") or strategy.get("primary_mode") or "tree").strip().lower()
    elif mode_norm in ("tree", "both") and w_ov.get("mode"):
        mode_norm = str(w_ov["mode"]).strip().lower()
    want_both = mode_norm in ("both", "all")

    if pool_tier == "rescue_only":
        tree_data = _read_queue_json_if_present(cfg.paths.tree_queue)
    elif want_both:
        tree_data = _load_or_rebuild("tree")
        root_data = _load_or_rebuild("root")
    else:
        primary_kind = "root" if mode_norm == "root" else "tree"
        if primary_kind == "root":
            root_data = _load_or_rebuild("root")
            tree_data = _read_queue_json_if_present(cfg.paths.tree_queue)
        else:
            tree_data = _load_or_rebuild("tree")
            if pool_tier in ("roots_and_leaves", "deep_and_rescue"):
                root_data = _read_queue_json_if_present(cfg.paths.root_queue)

    live_closed = _build_live_closed_nodes(tree_data, batch_idx)

    def _audit_hint_for_item(item: dict[str, Any]) -> tuple[int, int] | None:
        am = item.get("audit_mtime_ns")
        az = item.get("audit_size")
        if (
            isinstance(am, int)
            and not isinstance(am, bool)
            and isinstance(az, int)
            and not isinstance(az, bool)
        ):
            return (am, az)
        return None

    explicit_rescue = (
        pool_tier == "rescue_only"
        or tier.lower().startswith("rescue")
        or mode_norm == "rescue"
    )
    want_rescues_in_slate = (
        pool_tier in ("rescue_only", "deep_and_rescue")
        or explicit_rescue
        or eff_include_rescues
    )
    any_active_cooldown = any(
        bool(ent.get("active_cooldown"))
        for ent in attempt_idx.values()
        if isinstance(ent, dict)
    )
    # Skip scanning rescue_dir when rescues are excluded from the slate and no cooldown bypass check is needed.
    raw_rescues = (
        rescue.list_rescue_bundles(cfg, include_claimed=False)
        if (want_rescues_in_slate or any_active_cooldown)
        else []
    )
    helper_rescue_ids: set[str] = set()
    for bundle in raw_rescues:
        b_pid = clean_problem_id(str(bundle.get("problem_id") or ""))
        b_an = bundle.get("analysis") if isinstance(bundle.get("analysis"), dict) else {}
        if b_pid and _safe_int(b_an.get("proven_helper_count"), 0) >= 1:
            helper_rescue_ids.add(b_pid)
    helper_bypass_cache: dict[str, bool] = {}

    def _has_fresh_helper_rescue_for(cid: str, att_ent: dict[str, Any], cur_now: float) -> bool:
        if cid not in helper_rescue_ids:
            return False
        cached_b = helper_bypass_cache.get(cid)
        if cached_b is not None:
            return cached_b
        ok_b = rescue.has_open_helper_rescue(cfg, cid, attempt_entry=att_ent, now=cur_now)
        helper_bypass_cache[cid] = ok_b
        return ok_b

    # Preload active scoped safety triggers once per call (unscoped queries never hide targets globally).
    w_harness = cfg.worker_harness(w) if w else ""
    w_model = cfg.worker_model(w) if w else "default"
    safety_rules: Any = None
    _find_safety_trigger_block: Any = None
    if w and w_harness:
        from .safety_triggers import (
            find_safety_trigger_block as _find_safety_trigger_block,
            load_effective_safety_triggers,
        )

        safety_rules = load_effective_safety_triggers(cfg)

    cur_now_ep = time.time()

    def _target_is_eligible(tid: str, *, audit_hint: tuple[int, int] | None = None) -> bool:
        clean_tid = clean_problem_id(tid)
        if not clean_tid or clean_tid in active_locks or tid in active_locks:
            return False
        if active_list and check_conflict_against_index(cfg, clean_tid, lock_conflict_idx, twins_map=twins_map) is not None:
            return False
        if matches_exclude_keywords(cfg, clean_tid) is not None:
            return False
        if (
            w_harness
            and safety_rules
            and _find_safety_trigger_block is not None
            and _find_safety_trigger_block(
                cfg,
                clean_tid,
                harness=w_harness,
                model=w_model,
                rules=safety_rules,
            )
            is not None
        ):
            return False
        if _any_lineage_in_set(clean_tid, live_closed, twins_map, oma_root):
            return False
        if is_problem_skipped(cfg, clean_tid, skip_index=skip_idx, twins_map=twins_map):
            return False
        if any_active_cooldown:
            for cid in expand_with_twins([clean_tid], oma_root, twins_map=twins_map):
                att_ent = attempt_idx.get(cid)
                if att_ent and att_ent.get("active_cooldown") and not _has_fresh_helper_rescue_for(cid, att_ent, cur_now_ep):
                    return False
        if find_raced_cache(cfg, clean_tid, raced_index=raced_idx, twins_map=twins_map):
            return False
        if find_sibling_batch_hit(cfg, clean_tid, batch_index=batch_idx, twins_map=twins_map):
            return False
        if auditor_on:
            clean_root = re.sub(r"\.R\d+.*$", "", clean_tid)
            if clean_root in audit_cache:
                audit_res = audit_cache[clean_root]
            else:
                stmt_pair = _safe_oma_lean_path(oma_root, "statements", clean_root)
                if stmt_pair is None:
                    audit_res = None
                    audit_cache[clean_root] = None
                else:
                    _, sp = stmt_pair
                    if not sp.is_file():
                        audit_res = None
                        audit_cache[clean_root] = None
                    else:
                        try:
                            st = sp.stat()
                            cur_mt, cur_sz = int(st.st_mtime_ns), int(st.st_size)
                        except OSError:
                            cur_mt, cur_sz = None, None
                        if audit_hint is not None and cur_mt == audit_hint[0] and cur_sz == audit_hint[1]:
                            audit_res = None
                            audit_cache[clean_root] = None
                        else:
                            cat_map, or_map = _ensure_lazy_metadata()
                            audit_res, _, _, _ = _audit_and_extract_root_info(
                                cfg,
                                clean_root,
                                stmt_path=sp,
                                stmt_mtime_ns=cur_mt,
                                stmt_size=cur_sz,
                                metadata=None,
                                need_features=False,
                                audit_cache=audit_cache,
                                persisted_cache=_ensure_persisted_audit_cache(),
                                persisted_dirty=persisted_audit_dirty,
                                load_metadata_if_none=True,
                                catalog=cat_map,
                                open_review=or_map,
                            )
            if _is_audit_blocked(audit_res):
                return False
        return True

    def _attempt_meta_for_target(tid: str) -> tuple[int, bool]:
        clean_tid = clean_problem_id(tid)
        if not clean_tid or not attempt_idx:
            return 0, False
        max_att = 0
        tried_self = False
        for cid in expand_with_twins([clean_tid], oma_root, twins_map=twins_map):
            ent = attempt_idx.get(cid)
            if not isinstance(ent, dict):
                continue
            att_n = _safe_int(ent.get("attempts"), 0)
            if att_n > max_att:
                max_att = att_n
            if w and not tried_self:
                for note in ent.get("notes") or ():
                    if not isinstance(note, dict):
                        continue
                    note_solver = str(note.get("solver") or "").strip()
                    if not note_solver:
                        continue
                    try:
                        if normalize_worker_id(note_solver, allow_empty=True) == w:
                            tried_self = True
                            break
                    except ValueError:
                        continue
        return max_att, tried_self

    # Load open rescue bundles (default: helper-bearing checkpoints only; explicit rescue mode includes all).
    rescue_candidates: list[dict[str, Any]] = []
    viable_primary_rescues: list[dict[str, Any]] = []
    if want_rescues_in_slate:
        tq_by_target: dict[str, dict[str, Any]] = {}
        if isinstance(tree_data, dict):
            for tq_it in tree_data.get("items", []):
                if not isinstance(tq_it, dict):
                    continue
                for tq_tid in tq_it.get("targets", []):
                    clean_tq_tid = clean_problem_id(str(tq_tid))
                    if clean_tq_tid:
                        tq_by_target[clean_tq_tid] = tq_it
        cat_map_r, _ = _ensure_lazy_metadata() if raw_rescues else ({}, {})
        filtered_rescues: list[dict[str, Any]] = []
        for bundle in raw_rescues:
            b_pid_clean = clean_problem_id(str(bundle.get("problem_id") or ""))
            b_root = re.sub(r"\.R\d+.*$", "", b_pid_clean)
            cat_r_entry = cat_map_r.get(b_root) if isinstance(cat_map_r, dict) else None
            tq_it = tq_by_target.get(b_pid_clean)
            r_kind = (
                str(cat_r_entry.get("kind") or "")
                if isinstance(cat_r_entry, dict) and cat_r_entry.get("kind")
                else (str(tq_it.get("kind") or "") if isinstance(tq_it, dict) else "")
            )
            cand = _rescue_bundle_to_candidate(bundle, root_kind=r_kind, tq_item=tq_it)
            if not explicit_rescue and _safe_int(cand.get("proven_helpers"), 0) < 1:
                continue
            if _target_is_eligible(cand["target"]):
                clean_rt = clean_problem_id(cand["target"])
                att_n, tried_self = _attempt_meta_for_target(clean_rt)
                if att_n > 0:
                    cand["prior_attempts"] = att_n
                cand["_tried_by_self"] = tried_self
                cand["_has_fresh_rescue"] = clean_rt in helper_rescue_ids
                cand["_hs_verified"] = True
                filtered_rescues.append(cand)

        filtered_rescues.sort(
            key=lambda c: (
                _safe_int(c.get("_rescue_rank"), 9),
                _safe_int(c.get("depth"), 9),
                _safe_int(c.get("_rescue_attempts"), 0),
                -_safe_float(c.get("tractability_score"), 0.0),
                _safe_int(c.get("_rescue_bytes"), 0),
                str(c.get("target") or ""),
            )
        )
        viable_rescues = [c for c in filtered_rescues if c.get("rescue_viable") is True]
        non_viable_rescues = [c for c in filtered_rescues if c.get("rescue_viable") is not True]

        if not unsharded and w and viable_rescues:
            active_rescue_workers = [
                wn
                for wn in _active_shard_workers(cfg, exclude_rescue_only=False, cooling_ids=cooling_ids)
                if cfg.worker_tier(wn) in ("rescue_only", "deep_and_rescue", "any")
            ]
            if len(active_rescue_workers) > 1 and w in active_rescue_workers:
                # Prefer worker's shard first; only primary viable rescues may surface in pool_tier=="any" head slots.
                viable_primary_rescues = [
                    c for c in viable_rescues if _worker_shard_match(c["target"], w, active_rescue_workers)
                ]
                viable_fallback_rescues = [
                    c for c in viable_rescues if not _worker_shard_match(c["target"], w, active_rescue_workers)
                ]
                rescue_candidates = viable_primary_rescues + viable_fallback_rescues + non_viable_rescues
            else:
                viable_primary_rescues = viable_rescues
                rescue_candidates = viable_rescues + non_viable_rescues
        else:
            viable_primary_rescues = viable_rescues
            rescue_candidates = viable_rescues + non_viable_rescues

    # Dynamic active-pool sharding for queue candidates (excludes cooling & rescue_only workers)
    active_queue_workers = _active_shard_workers(cfg, exclude_rescue_only=True, cooling_ids=cooling_ids)

    max_scan = max(top * 6, 60)

    def _collect_tree_candidates(
        data_obj: dict[str, Any] | None,
        *,
        respect_tier_filter: bool = True,
        item_order: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        raw_seq = item_order if item_order is not None else (data_obj.get("items", []) if data_obj else [])
        if not isinstance(raw_seq, list) or not raw_seq:
            return []
        cat_map_t, _ = _ensure_lazy_metadata()
        primary: list[dict[str, Any]] = []
        fallback: list[dict[str, Any]] = []
        for item in raw_seq:
            if not isinstance(item, dict):
                continue
            if respect_tier_filter and tier != "all" and not str(item.get("tier", "")).lower().startswith(tier.lower()):
                continue
            key = str(item.get("rid", ""))
            item_root = clean_problem_id(str(item.get("root") or re.sub(r"\.R\d+.*$", "", key)))
            cat_entry = cat_map_t.get(item_root) if isinstance(cat_map_t, dict) else None
            item_diff = (
                _safe_int(cat_entry.get("difficulty"), 50)
                if isinstance(cat_entry, dict) and cat_entry.get("difficulty") is not None
                else None
            )
            item_fs = item.get("file_size")
            is_mine = unsharded or (not w) or _worker_shard_match(key, w, active_queue_workers)
            targets = item.get("targets", [])
            if not isinstance(targets, list):
                continue
            hint = _audit_hint_for_item(item)
            open_hs = item.get("open_hs", [])
            open_count = len(open_hs) if isinstance(open_hs, list) else 0
            dest = primary if is_mine else fallback
            h_previews = item.get("h_previews") if isinstance(item.get("h_previews"), dict) else None
            h_tags = item.get("h_tags") if isinstance(item.get("h_tags"), dict) else {}
            h_urgent = item.get("h_urgent") if isinstance(item.get("h_urgent"), dict) else {}
            hyp_scores = item.get("hypothesis_scores") if isinstance(item.get("hypothesis_scores"), dict) else {}
            top_target_h = str(targets[0]).rsplit(".", 1)[-1] if targets else ""
            item_base_score = _safe_float(item.get("tractability_score"), 0.0)
            best_hyp_score = max(
                (_safe_float(v, 0.0) for v in hyp_scores.values()),
                default=0.0,
            )
            for tid in targets:
                if not _target_is_eligible(str(tid), audit_hint=hint):
                    continue
                t_h = str(tid).rsplit(".", 1)[-1]
                if h_previews is not None and t_h in h_previews:
                    t_preview = str(h_previews.get(t_h) or "")
                    t_tags = list(h_tags.get(t_h) or [])
                    t_urgent = bool(h_urgent.get(t_h))
                elif h_previews is None or t_h == top_target_h:
                    t_preview = str(item.get("body_preview") or "")
                    t_tags = list(item.get("fast_tags") or [])
                    t_urgent = bool(item.get("has_urgent_fast_win"))
                else:
                    # Never leak top_h's preview, tags, or urgency onto non-top sibling leaves when h_previews exists.
                    t_preview = ""
                    t_tags = []
                    t_urgent = False
                if t_h in hyp_scores:
                    leaf_delta = _safe_float(hyp_scores.get(t_h), 0.0) - best_hyp_score
                    t_score = round(item_base_score + leaf_delta, 2)
                else:
                    t_score = item_base_score
                cand: dict[str, Any] = {
                    "target": str(tid),
                    "tier": item.get("tier"),
                    "depth": _safe_int(item.get("depth"), reduction_depth(str(tid))),
                    "open_leaves": open_count,
                    "total_leaves": item.get("total_h"),
                    "kind": item.get("kind"),
                    "source": "tree",
                    "true_last_leaf": bool(item.get("true_last_leaf")),
                    "closes_root": bool(item.get("closes_root")),
                    "has_urgent_fast_win": t_urgent,
                    "fast_tags": t_tags,
                    "body_preview": t_preview,
                    "root_family": item.get("root_family") or extract_root_family(str(tid)),
                    "tractability_score": t_score,
                }
                if isinstance(item.get("root_open_leaves"), int) and not isinstance(item.get("root_open_leaves"), bool):
                    cand["root_open_leaves"] = int(item["root_open_leaves"])
                if "points" in item:
                    cand["points"] = item["points"]
                if item_diff is not None:
                    cand["difficulty"] = item_diff
                if item_fs is not None and not isinstance(item_fs, bool):
                    cand["file_size"] = _safe_int(item_fs, 0)
                clean_tt = clean_problem_id(str(tid))
                att_n, tried_self = _attempt_meta_for_target(clean_tt)
                if att_n > 0:
                    cand["prior_attempts"] = att_n
                cand["_tried_by_self"] = tried_self
                cand["_has_fresh_rescue"] = clean_tt in helper_rescue_ids
                cand["_hs_verified"] = bool(item.get("hs_verified", True))
                cand["difficulty_tier"] = grade_candidate_tier(cand)
                dest.append(cand)
            if len(primary) >= max_scan:
                break
        return (primary + fallback)[:max_scan]

    def _collect_root_candidates(data_obj: dict[str, Any] | None, *, respect_tier_filter: bool = True) -> list[dict[str, Any]]:
        if not data_obj:
            return []
        raw_items = data_obj.get("items", [])
        if not isinstance(raw_items, list):
            return []
        unsplit_priority: list[dict[str, Any]] = []
        unsplit_other: list[dict[str, Any]] = []
        split_priority: list[dict[str, Any]] = []
        split_other: list[dict[str, Any]] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            has_red = bool(item.get("has_reductions") is True)
            is_prio = str(item.get("kind") or "") in ("warmup", "settled_known")
            if has_red:
                (split_priority if is_prio else split_other).append(item)
            else:
                (unsplit_priority if is_prio else unsplit_other).append(item)
        primary: list[dict[str, Any]] = []
        fallback: list[dict[str, Any]] = []
        for item in (*unsplit_priority, *unsplit_other, *split_priority, *split_other):
            if respect_tier_filter and tier != "all" and item.get("pool") != tier:
                continue
            tid = str(item.get("id", ""))
            is_mine = unsharded or (not w) or _worker_shard_match(tid, w, active_queue_workers)
            if not _target_is_eligible(tid, audit_hint=_audit_hint_for_item(item)):
                continue
            cand: dict[str, Any] = {
                "target": tid,
                "tier": f"ROOT_{str(item.get('pool', 'known')).upper()}",
                "depth": 0,
                "open_leaves": 1,
                "total_leaves": 1,
                "kind": item.get("kind"),
                "source": "root",
                "root_family": item.get("root_family") or extract_root_family(tid),
                "tractability_score": _safe_float(item.get("tractability_score"), 0.0),
            }
            if "points" in item:
                cand["points"] = item["points"]
            if item.get("difficulty") is not None and not isinstance(item.get("difficulty"), bool):
                cand["difficulty"] = _safe_int(item.get("difficulty"), 50)
            if item.get("file_size") is not None and not isinstance(item.get("file_size"), bool):
                cand["file_size"] = _safe_int(item.get("file_size"), 0)
            cand["has_reductions"] = bool(item.get("has_reductions") is True)
            clean_rt = clean_problem_id(tid)
            att_n, tried_self = _attempt_meta_for_target(clean_rt)
            if att_n > 0:
                cand["prior_attempts"] = att_n
            cand["_tried_by_self"] = tried_self
            cand["_has_fresh_rescue"] = clean_rt in helper_rescue_ids
            cand["_hs_verified"] = True
            cand["difficulty_tier"] = grade_candidate_tier(cand)
            (primary if is_mine else fallback).append(cand)
            if len(primary) >= max_scan:
                break
        return (primary + fallback)[:max_scan]

    def _dedup_candidates(seq: list[dict[str, Any]]) -> list[dict[str, Any]]:
        seen: set[str] = set()
        out: list[dict[str, Any]] = []
        for c in seq:
            tid = clean_problem_id(str(c.get("target") or ""))
            if not tid or tid in seen:
                continue
            seen.add(tid)
            out.append(c)
            if len(out) >= max_scan:
                break
        return out

    def _is_h4_leftover_item(it: dict[str, Any]) -> bool:
        if not avoid_h4_leftovers:
            return False
        if str(it.get("tier") or "") != "P2_fresh_sweep" or it.get("has_urgent_fast_win"):
            return False
        open_cnt = _safe_int(it.get("open_leaves"), 0)
        if open_cnt == 0 and isinstance(it.get("open_hs"), list):
            open_cnt = len(it["open_hs"])
        tgts = it.get("targets") if isinstance(it.get("targets"), list) else ([it.get("target")] if it.get("target") else [])
        return open_cnt == 1 and any(str(t).endswith((".H3", ".H4")) for t in tgts)

    def _family_and_leftover_key(it: dict[str, Any]) -> tuple[int, int]:
        fam = str(it.get("root_family") or "")
        if not fam:
            t_ref = str(it.get("target") or it.get("rid") or "")
            fam = extract_root_family(t_ref) if t_ref else ""
        fam_rank = 0 if fam in eff_boost_fams else (2 if fam in eff_suppress_fams else 1)
        h4_rank = 1 if _is_h4_leftover_item(it) else 0
        return (fam_rank, h4_rank)

    def _apply_steering(seq: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not eff_boost_fams and not eff_suppress_fams and not avoid_h4_leftovers:
            return seq
        return sorted(seq, key=_family_and_leftover_key)

    def _convergence_tier_rank(it: dict[str, Any]) -> int:
        t_str = str(it.get("tier") or "")
        d_val = _safe_int(it.get("depth"), 0)
        open_cnt = _safe_int(
            it.get("open_leaves"),
            len(it.get("open_hs") or ()) if isinstance(it.get("open_hs"), list) else 0,
        )
        root_open = it.get("root_open_leaves")
        has_close_root_open = (
            isinstance(root_open, int) and not isinstance(root_open, bool) and root_open <= 2
        )
        closes_root = bool(it.get("closes_root"))
        if t_str in ("P0_own_partial", "P0a_known_closers") and (
            closes_root or has_close_root_open or (d_val <= 2 and open_cnt <= 2)
        ):
            return 0
        if (t_str in ("P0_own_partial", "P0a_known_closers") and d_val <= 3) or (
            bool(it.get("has_urgent_fast_win")) and d_val <= 2
        ):
            return 1
        if (t_str == "P1_curated_catalog" and d_val <= 3) or (
            t_str == "P2_fresh_sweep" and d_val <= 1 and open_cnt <= 2
        ):
            return 2
        if (
            (t_str == "P2_fresh_sweep" and d_val <= 3)
            or (t_str in ("P0_own_partial", "P0a_known_closers") and d_val >= 4)
            or t_str == "P1_curated_catalog"
        ):
            return 3
        if t_str == "P3_untouched_gems" and d_val <= 2:
            return 4
        return 5

    sib_cap = min(2, max(1, top // 4))

    def _collect_active_sibling_candidates(data_obj: dict[str, Any] | None) -> list[dict[str, Any]]:
        if not active_list or not data_obj or mode_norm in ("root", "rescue") or pool_tier == "rescue_only":
            return []
        raw_items = data_obj.get("items", [])
        if not isinstance(raw_items, list) or not raw_items:
            return []
        other_active_rids: dict[str, set[str]] = {}
        busy_solvers: set[str] = set()
        for a in active_list:
            solver_id = str(a.get("solver") or "").strip()
            if solver_id:
                busy_solvers.add(solver_id)
            if w and solver_id == w:
                continue
            prob_id = clean_problem_id(str(a.get("problem") or ""))
            a_rid = reduction_prefix_of(prob_id) if prob_id else None
            if a_rid and solver_id:
                other_active_rids.setdefault(a_rid, set()).add(solver_id)
        if not other_active_rids:
            return []
        idle_queue_workers = [wn for wn in active_queue_workers if wn not in busy_solvers]
        sib_workers = (
            idle_queue_workers
            if (w and w not in busy_solvers and idle_queue_workers)
            else active_queue_workers
        )
        cat_map_s, _ = _ensure_lazy_metadata()
        sib_cands: list[dict[str, Any]] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            rid = clean_problem_id(str(item.get("rid") or ""))
            if rid not in other_active_rids:
                continue
            item_tier = str(item.get("tier") or "")
            if tier != "all" and not item_tier.lower().startswith(tier.lower()):
                continue
            d_val = _safe_int(item.get("depth"), reduction_depth(rid))
            item_kind = str(item.get("kind") or "")
            open_hs = item.get("open_hs", [])
            open_cnt = len(open_hs) if isinstance(open_hs, list) else _safe_int(item.get("open_leaves"), 0)
            root_open = item.get("root_open_leaves")
            has_close_root_open = (
                isinstance(root_open, int) and not isinstance(root_open, bool) and root_open <= 2
            )
            if item_kind == "open" and d_val >= 3:
                continue
            if not (
                d_val <= 2
                or (d_val <= 3 and item_tier in ("P0_own_partial", "P0a_known_closers") and open_cnt <= 3)
                or has_close_root_open
            ):
                continue
            targets = item.get("targets", [])
            if not isinstance(targets, list):
                continue
            hint = _audit_hint_for_item(item)
            item_root = clean_problem_id(str(item.get("root") or re.sub(r"\.R\d+.*$", "", rid)))
            cat_entry = cat_map_s.get(item_root) if isinstance(cat_map_s, dict) else None
            item_diff = (
                _safe_int(cat_entry.get("difficulty"), 50)
                if isinstance(cat_entry, dict) and cat_entry.get("difficulty") is not None
                else None
            )
            item_fs = item.get("file_size")
            h_previews = item.get("h_previews") if isinstance(item.get("h_previews"), dict) else None
            h_tags = item.get("h_tags") if isinstance(item.get("h_tags"), dict) else {}
            h_urgent = item.get("h_urgent") if isinstance(item.get("h_urgent"), dict) else {}
            hyp_scores = item.get("hypothesis_scores") if isinstance(item.get("hypothesis_scores"), dict) else {}
            top_target_h = str(targets[0]).rsplit(".", 1)[-1] if targets else ""
            item_base_score = _safe_float(item.get("tractability_score"), 0.0)
            best_hyp_score = max((_safe_float(v, 0.0) for v in hyp_scores.values()), default=0.0)
            teammates = sorted(other_active_rids[rid])
            for tid in targets:
                clean_tt = clean_problem_id(str(tid))
                if not _target_is_eligible(clean_tt, audit_hint=hint):
                    continue
                if not unsharded and w and len(sib_workers) > 1:
                    if not _worker_shard_match(f"sib:{clean_tt}", w, sib_workers):
                        continue
                t_h = str(tid).rsplit(".", 1)[-1]
                if h_previews is not None and t_h in h_previews:
                    t_preview = str(h_previews.get(t_h) or "")
                    t_tags = list(h_tags.get(t_h) or [])
                    t_urgent = bool(h_urgent.get(t_h))
                elif h_previews is None or t_h == top_target_h:
                    t_preview = str(item.get("body_preview") or "")
                    t_tags = list(item.get("fast_tags") or [])
                    t_urgent = bool(item.get("has_urgent_fast_win"))
                else:
                    t_preview = ""
                    t_tags = []
                    t_urgent = False
                if t_h in hyp_scores:
                    t_score = round(item_base_score + (_safe_float(hyp_scores.get(t_h), 0.0) - best_hyp_score), 2)
                else:
                    t_score = item_base_score
                cand: dict[str, Any] = {
                    "target": str(tid),
                    "tier": item.get("tier"),
                    "depth": d_val,
                    "open_leaves": open_cnt,
                    "total_leaves": item.get("total_h"),
                    "kind": item.get("kind"),
                    "source": "tree",
                    "true_last_leaf": bool(item.get("true_last_leaf")),
                    "closes_root": bool(item.get("closes_root")),
                    "has_urgent_fast_win": t_urgent,
                    "fast_tags": t_tags,
                    "body_preview": t_preview,
                    "root_family": item.get("root_family") or extract_root_family(str(tid)),
                    "tractability_score": t_score,
                    "convergence_reason": "active_sibling",
                    "active_teammates": teammates,
                }
                if isinstance(root_open, int) and not isinstance(root_open, bool):
                    cand["root_open_leaves"] = int(root_open)
                if "points" in item:
                    cand["points"] = item["points"]
                if item_diff is not None:
                    cand["difficulty"] = item_diff
                if item_fs is not None and not isinstance(item_fs, bool):
                    cand["file_size"] = _safe_int(item_fs, 0)
                att_n, tried_self = _attempt_meta_for_target(clean_tt)
                if att_n > 0:
                    cand["prior_attempts"] = att_n
                cand["_tried_by_self"] = tried_self
                cand["_has_fresh_rescue"] = clean_tt in helper_rescue_ids
                cand["_hs_verified"] = bool(item.get("hs_verified", True))
                cand["difficulty_tier"] = grade_candidate_tier(cand)
                sib_cands.append(cand)
        sib_cands.sort(
            key=lambda c: (
                0 if c.get("closes_root") else 1,
                c.get("root_open_leaves")
                if isinstance(c.get("root_open_leaves"), int) and not isinstance(c.get("root_open_leaves"), bool)
                else 99,
                _safe_int(c.get("depth"), 9),
                _safe_int(c.get("open_leaves"), 99),
                -_safe_float(c.get("tractability_score"), 0.0),
            )
        )
        return sib_cands[:sib_cap]

    # Assemble candidate slate according to worker pool_tier
    if pool_tier == "rescue_only":
        candidates = _dedup_candidates(rescue_candidates)
    elif pool_tier == "deep_and_rescue":
        raw_tree_items = [it for it in (tree_data.get("items", []) if tree_data else []) if isinstance(it, dict)]
        # Pre-order tree items in memory honoring family steering and deeper/multi-step priority
        ordered_deep_items = sorted(
            raw_tree_items,
            key=lambda it: (
                *_family_and_leftover_key(it),
                0 if _safe_int(it.get("depth"), 0) >= 2 else (1 if _safe_int(it.get("depth"), 0) >= 1 else 2),
                0 if _safe_int(it.get("total_h"), 1) >= 2 else 1,
                -_safe_float(it.get("tractability_score"), 0.0),
            ),
        )
        tree_cands = _apply_steering(
            _collect_tree_candidates(
                tree_data,
                respect_tier_filter=(mode_norm == "tree" or tier != "all"),
                item_order=ordered_deep_items,
            )
        )
        root_cands = _apply_steering(
            _collect_root_candidates(root_data, respect_tier_filter=(mode_norm == "root" or (want_both and tier != "all")))
        )
        deep_trees = [c for c in tree_cands if _safe_int(c.get("depth"), 0) >= 1]
        other_trees = [c for c in tree_cands if _safe_int(c.get("depth"), 0) < 1]
        if mode_norm == "root":
            candidates = _dedup_candidates(rescue_candidates + deep_trees + root_cands + other_trees)
        elif want_both:
            blended_dt = _blend_weighted_slates([(1, root_cands), (2, deep_trees)], limit=max_scan)
            candidates = _dedup_candidates(rescue_candidates + blended_dt + other_trees)
        else:
            candidates = _dedup_candidates(rescue_candidates + deep_trees + other_trees + root_cands)
    elif pool_tier == "roots_and_leaves":
        if mode_norm == "root":
            candidates = _dedup_candidates(_apply_steering(_collect_root_candidates(root_data, respect_tier_filter=True)))
        else:
            raw_tree_items = [it for it in (tree_data.get("items", []) if tree_data else []) if isinstance(it, dict)]
            # Pre-order compact P3 depth-1 leaves ahead of other depth-1 and deeper trees honoring steering
            ordered_leaf_items = sorted(
                raw_tree_items,
                key=lambda it: (
                    *_family_and_leftover_key(it),
                    0
                    if (_safe_int(it.get("depth"), 0) == 1 and str(it.get("tier") or "") == "P3_untouched_gems")
                    else (1 if _safe_int(it.get("depth"), 0) == 1 else 2),
                    -_safe_float(it.get("tractability_score"), 0.0),
                ),
            )
            tree_cands = _apply_steering(
                _collect_tree_candidates(
                    tree_data,
                    respect_tier_filter=True,
                    item_order=ordered_leaf_items,
                )
            )
            root_cands = (
                _apply_steering(_collect_root_candidates(root_data, respect_tier_filter=(want_both and tier != "all")))
                if (tier == "all" or want_both)
                else []
            )
            compact_p3 = [
                c
                for c in tree_cands
                if _safe_int(c.get("depth"), 0) == 1 and str(c.get("tier") or "") == "P3_untouched_gems"
            ]
            other_d1 = [
                c
                for c in tree_cands
                if _safe_int(c.get("depth"), 0) == 1 and str(c.get("tier") or "") != "P3_untouched_gems"
            ]
            deeper = [c for c in tree_cands if _safe_int(c.get("depth"), 0) >= 2]
            prioritized_front = _blend_weighted_slates([(1, root_cands), (1, compact_p3)], limit=max_scan)
            candidates = _dedup_candidates(prioritized_front + other_d1 + deeper)
    else:
        # pool_tier == "any": convergence-first order steered dynamically by Overseer `claims/strategy.json`.
        # Prioritizes active-tree siblings, viable shallow P0/known rescues, and root-closing P0 trees
        # ahead of cold deep branches and non-viable rescues.
        def _strategy_item_key(it: dict[str, Any]) -> tuple[int, int, int, int, int, int, int, int, int, float]:
            fam_rank, h4_rank = _family_and_leftover_key(it)
            root_split_rank = 1 if (it.get("source") == "root" and it.get("has_reductions") is True) else 0
            conv_rank = _convergence_tier_rank(it)
            urg_rank = 0 if it.get("has_urgent_fast_win") else 1
            closes_rank = 0 if it.get("closes_root") else 1
            d_rank = _safe_int(it.get("depth"), 9)
            open_rank = _safe_int(
                it.get("open_leaves"),
                len(it.get("open_hs") or ()) if isinstance(it.get("open_hs"), list) else 9,
            )
            tgts = (
                it.get("targets")
                if isinstance(it.get("targets"), list)
                else ([it.get("target")] if it.get("target") else [])
            )
            h1_rank = 0 if any(str(t).endswith(".H1") for t in tgts) else 1
            return (
                h4_rank,
                root_split_rank,
                conv_rank,
                fam_rank,
                urg_rank,
                closes_rank,
                d_rank,
                open_rank,
                h1_rank,
                -_safe_float(it.get("tractability_score"), 0.0),
            )

        def _order_by_strategy(items_seq: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return sorted(items_seq, key=_strategy_item_key)

        head_sibs = _collect_active_sibling_candidates(tree_data) if tier == "all" else []
        rescue_head_cap = min(2, max(1, top // 4))
        if eff_include_rescues and viable_primary_rescues and tier == "all":
            r0_head = [c for c in viable_primary_rescues if _safe_int(c.get("_rescue_rank"), 9) == 0][:rescue_head_cap]
            rem_rcap = max(0, rescue_head_cap - len(r0_head))
            other_r_head = [c for c in viable_primary_rescues if _safe_int(c.get("_rescue_rank"), 9) > 0][:rem_rcap]
            r_head_set = {c["target"] for c in (*r0_head, *other_r_head)}
            rem_rescues = [c for c in rescue_candidates if c["target"] not in r_head_set]
        else:
            r0_head, other_r_head, rem_rescues = [], [], []

        if tier.lower().startswith("rescue") or mode_norm == "rescue":
            candidates = _dedup_candidates(rescue_candidates)
        elif want_both:
            raw_tree_items = [it for it in (tree_data.get("items", []) if tree_data else []) if isinstance(it, dict)]
            ordered_any_items = sorted(raw_tree_items, key=_strategy_item_key)
            root_slate = _order_by_strategy(_collect_root_candidates(root_data, respect_tier_filter=True))
            tree_slate = _order_by_strategy(
                _collect_tree_candidates(
                    tree_data,
                    respect_tier_filter=True,
                    item_order=ordered_any_items,
                )
            )
            p0_closers = [c for c in tree_slate if _convergence_tier_rank(c) == 0]
            p0_head_cap = max(2, top // 2)
            p0_head = p0_closers[:p0_head_cap]
            p0_head_ids = {c["target"] for c in p0_head}
            rest_tree = [c for c in tree_slate if c["target"] not in p0_head_ids]
            body_slate = _blend_weighted_slates([(1, root_slate), (2, rest_tree)], limit=max_scan)
            candidates = _dedup_candidates(head_sibs + r0_head + p0_head + other_r_head + body_slate + rem_rescues)
        else:
            if mode_norm == "root":
                slate = _order_by_strategy(_collect_root_candidates(root_data, respect_tier_filter=True))
                candidates = _dedup_candidates(r0_head + other_r_head + slate + rem_rescues)
            else:
                raw_tree_items = [it for it in (tree_data.get("items", []) if tree_data else []) if isinstance(it, dict)]
                ordered_any_items = sorted(raw_tree_items, key=_strategy_item_key)
                tree_slate = _order_by_strategy(
                    _collect_tree_candidates(
                        tree_data,
                        respect_tier_filter=True,
                        item_order=ordered_any_items,
                    )
                )
                p0_closers = [c for c in tree_slate if _convergence_tier_rank(c) == 0]
                p0_head_cap = max(2, top // 2)
                p0_head = p0_closers[:p0_head_cap]
                p0_head_ids = {c["target"] for c in p0_head}
                rest_tree = [c for c in tree_slate if c["target"] not in p0_head_ids]
                candidates = _dedup_candidates(head_sibs + r0_head + p0_head + other_r_head + rest_tree + rem_rescues)

    if candidates:
        pref_set = set(eff_prefer_tiers)

        def _tier_pref_rank(c: dict[str, Any]) -> int:
            dt = str(c.get("difficulty_tier") or grade_candidate_tier(c))
            if dt in pref_set:
                return 0
            if eff_prefer_tiers == ["T1"]:
                return 1 if dt == "T2" else 2
            if eff_prefer_tiers == ["T3"]:
                return 1 if dt == "T2" else 2
            return 1

        def _attempt_priority_bucket(c: dict[str, Any]) -> int:
            if (
                (c.get("source") == "rescue" and c.get("rescue_viable", True))
                or c.get("_has_fresh_rescue")
                or c.get("has_urgent_fast_win")
            ):
                return 0
            pa = _safe_int(c.get("prior_attempts"), 0)
            if pa == 0:
                return 0
            if c.get("_tried_by_self"):
                return 3
            if pa == 1:
                return 1
            return 2

        # Stable sort: fresh untried targets & rescues first, verified local items ahead of unverified,
        # then soft difficulty-tier preference (all fallback tiers and prior attempts stay reachable).
        candidates = sorted(
            candidates,
            key=lambda c: (
                _attempt_priority_bucket(c),
                0 if c.get("_hs_verified", True) else 1,
                _tier_pref_rank(c) if eff_prefer_tiers else 0,
            ),
        )

    if persisted_audit_dirty[0] and persisted_audit_cache is not None:
        _save_stmt_audit_cache(cfg, persisted_audit_cache)

    # Filter out unregistered 4th+ split reduction IDs (bound inline probes to first chunk only).
    chunk_sz = min(max(top * 2, 15), 40)
    tree_for_unreg = [c for c in candidates if c.get("source") == "tree"]
    if tree_for_unreg:
        unreg_rids = _fetch_unregistered_rids(
            cfg,
            tree_for_unreg[:chunk_sz],
            max_probe=(15 if live_pending_check else 0),
        )
        if unreg_rids:
            candidates = [
                c
                for c in candidates
                if c.get("source") != "tree"
                or not any(
                    cand_id in unreg_rids
                    for aid in ancestor_ids(str(c.get("target") or ""))
                    for cand_id in (aid, reduction_prefix_of(aid))
                    if cand_id
                )
            ]

    # Advance through candidate chunks on live pending checks, caching hits so contested heads don't starve discovery
    live_race_ok = True
    if live_pending_check and candidates:
        disc_cfg = cfg.data.get("discovery") if isinstance(cfg.data, dict) else {}
        allow_rse = (
            bool(disc_cfg.get("allow_reported_solved_elsewhere", False))
            if isinstance(disc_cfg, dict)
            else False
        )
        meta_checked_roots: dict[str, bool] = {}
        rse_checked_roots: dict[str, bool] = {}
        meta_probe_count = 0
        meta_max_probe = min(2, max(1, top))
        rse_probe_count = 0
        rse_max_probe = min(2, max(1, top))
        filtered: list[dict[str, Any]] = []
        for offset in range(0, len(candidates), chunk_sz):
            chunk = candidates[offset : offset + chunk_sz]
            raced_map, api_ok, err_msg = check_live_race_status(
                cfg,
                [c["target"] for c in chunk],
                timeout=6,
                include_desk_taken=True,
                update_cache=True,
                twins_map=twins_map,
            )
            if not api_ok:
                live_race_ok = False
                reason = (err_msg or "API error").strip()[:200]
                print(
                    f"[warn] live race check unavailable ({reason}); returned candidate(s) are unverified.",
                    file=sys.stderr,
                )
                log_event(
                    cfg,
                    w or "fleet",
                    "discover_race_unverified",
                    touch_hb=False,
                    mode=mode,
                    error=reason,
                    unverified_count=len(chunk),
                )
            for c in chunk:
                if c["target"] in raced_map:
                    continue
                cand_tid = clean_problem_id(str(c["target"]))
                cand_root = ancestor_ids(cand_tid)[-1] if ancestor_ids(cand_tid) else cand_tid
                if http_util.check_cached_reported_root(cfg, cand_root, allow_reported_solved_elsewhere=allow_rse):
                    continue
                if api_ok and time.time() >= http_util.read_api_backoff_until(cfg, url=http_util.SITE_BASE):
                    root_twins = expand_with_twins([cand_root], oma_root, twins_map=twins_map)
                    blocked_by_meta = False
                    probe_meta_ids = [cand_root] if cand_tid == cand_root else [cand_tid, cand_root]
                    for m_id in probe_meta_ids:
                        if m_id in meta_checked_roots:
                            if meta_checked_roots[m_id]:
                                blocked_by_meta = True
                                break
                            continue
                        if meta_probe_count >= meta_max_probe or time.time() < http_util.read_api_backoff_until(cfg, url=http_util.SITE_BASE):
                            break
                        meta_probe_count += 1
                        try:
                            meta = http_util.fetch_problem_meta(m_id, timeout=5, cfg=cfg, use_cache=True)
                        except Exception:
                            meta = None
                        m_blocked = False
                        if isinstance(meta, dict):
                            blk = http_util.classify_problem_meta_block(
                                meta,
                                allow_rse=allow_rse,
                                is_reduction_prefix=False,
                            )
                            if blk is not None:
                                is_perm = blk in ("solved", "refuted", "flagged", "unregistered")
                                claims.add_raced_cache(
                                    cfg,
                                    m_id,
                                    f"{m_id} is {blk} on lefttosolve.com",
                                    permanent=is_perm,
                                )
                                m_blocked = True
                        meta_checked_roots[m_id] = m_blocked
                        if m_blocked:
                            blocked_by_meta = True
                            break
                    if blocked_by_meta:
                        continue

                    if not allow_rse:
                        blocked_by_rse = False
                        for r_id in root_twins[:4]:
                            if r_id in rse_checked_roots:
                                if rse_checked_roots[r_id]:
                                    blocked_by_rse = True
                                    break
                                continue
                            if rse_probe_count >= rse_max_probe or time.time() < http_util.read_api_backoff_until(cfg, url=http_util.SITE_BASE):
                                break
                            rse_probe_count += 1
                            try:
                                rse_reason = http_util.check_reported_solved_elsewhere(
                                    r_id, timeout=4, cfg=cfg, use_cache=True
                                )
                            except Exception:
                                rse_reason = None
                            rse_checked_roots[r_id] = bool(rse_reason)
                            if rse_reason:
                                claims.add_raced_cache(cfg, r_id, rse_reason, permanent=False)
                                http_util.record_reported_root_state(cfg, r_id, "reported")
                                blocked_by_rse = True
                                break
                        if blocked_by_rse:
                            continue
                if not api_ok:
                    c = {**c, "live_race_verified": False, "live_race_error": (err_msg or "API error").strip()[:200]}
                filtered.append(c)
                if len(filtered) >= top:
                    break
            if len(filtered) >= top or not api_ok:
                break
        result = filtered
    else:
        result = candidates[:top]

    result = [
        {k: v for k, v in c.items() if not k.startswith("_")}
        for c in result
    ]

    log_event(
        cfg,
        w or "fleet",
        "discover",
        mode=mode,
        pool_tier=pool_tier,
        returned=len(result),
        live_race_ok=live_race_ok,
        **({"worker_prefer_tiers": eff_prefer_tiers} if eff_prefer_tiers else {}),
    )
    return result
