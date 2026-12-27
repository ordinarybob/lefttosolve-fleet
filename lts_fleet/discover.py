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

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from . import auditor, claims, http_util, rescue
from .claims import (
    FAMOUS_OPEN_KEYWORDS as _BASE_FAMOUS_OPEN_KEYWORDS,
    NON_MATH_KEYWORDS,
    ancestor_ids,
    check_live_race_status,
    clean_problem_id,
    expand_with_twins,
    extract_handoff_problem_ids,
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
    parse_batch_tsv_entries,
    reduction_depth,
    reduction_prefix_of,
    resolve_newest_upstream_ref,
    resolve_upstream_sha,
)
from .config import FleetConfig, atomic_write_text, normalize_worker_id
from .events import log_event, surface_unread_notices, utc_now_iso
from .http_util import RAW_BASE, download_file
from .lean_ops import strip_lean_comments

COMPACT_MIN_BYTES = 220
COMPACT_MAX_BYTES = 32768  # 32 KiB
P3_COMPACT_BODY_MAX_CHARS = 320
P3_HIGH_TRACTABILITY_THRESHOLD = 30.0

EXTRA_FAMOUS_OPEN_KEYWORDS: tuple[str, ...] = (
    "euclidnumbers",
    "almostperfectnumbers",
    "pierpontprime",
    "openquantumproblem",
    "artinprimitiveroots",
    "grimm",
    "brocard",
    "oppermann",
    "legendre_conjecture",
    "andrica",
    "skewes",
    "vojta",
    "fourcolor",
    "keplerconjecture",
    "weilconjectures",
    "mordellconjecture",
)

FAMOUS_OPEN_KEYWORDS: tuple[str, ...] = tuple(
    dict.fromkeys((*_BASE_FAMOUS_OPEN_KEYWORDS, *EXTRA_FAMOUS_OPEN_KEYWORDS))
)

OPEN_CONJ_DOC_RE = re.compile(
    r"goldbach|bateman[-\s]horn|dickson'?s conjecture|riemann hypothesis|assuming grh|\bgrh\b|"
    r"twin prime conjecture|collatz|bunyakovsky|artin'?s conjecture|\babc conjecture\b|"
    r"polignac'?s conjecture|millennium prize|still an open problem|infinite under standard conjectures|"
    r"conjecture:\s*(?:this\s+)?sequence (?:is infinite|has infinitely many terms)|"
    r"not known whether this sequence is infinite",
    re.I,
)
_HYP_DEF_RE = re.compile(r"^(?:noncomputable\s+)?def\s+(H[1-4])\s*:\s*Prop\s*:=", re.M)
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
_EXISTENTIAL_RE = re.compile(r"∃|\bExists\b")
_UNIVERSAL_RE = re.compile(r"∀|\bforall\b")
_NUMERIC_CONST_RE = re.compile(r"(?<![A-Za-z0-9_'])\d+(?![A-Za-z0-9_'])")

_REDUCTION_LEAF_RE = re.compile(r"^(.+\.R\d+)\.(H\d+)$")
_REDUCTION_CHILD_RE = re.compile(r"^(.+\.R\d+)\.(H\d+)\.R\d+$")
_REDUCTION_PARENT_RE = re.compile(r"^(.+)\.R\d+$")


def is_famous_or_filtered_target(pid: str) -> bool:
    """Return True if `pid` matches expanded famous open conjectures or non-math exclusions."""
    if is_filtered_target_name(pid):
        return True
    low = (pid or "").lower()
    return any(kw in low for kw in FAMOUS_OPEN_KEYWORDS) or any(kw in low for kw in NON_MATH_KEYWORDS)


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
    head = re.split(r"[-.]", low, maxsplit=1)[0]
    return head or "catalog"


def _scan_lean_dir(dir_path: Path) -> dict[str, tuple[Path, int]]:
    """Single-pass `os.scandir()` collecting `{stem: (Path, size_bytes)}` for `.lean` files."""
    out: dict[str, tuple[Path, int]] = {}
    if not dir_path.is_dir():
        return out
    try:
        with os.scandir(dir_path) as it:
            for entry in it:
                name = entry.name
                if not name.endswith(".lean"):
                    continue
                try:
                    if not entry.is_file():
                        continue
                    size = int(entry.stat().st_size)
                except OSError:
                    continue
                out[name[:-5]] = (Path(entry.path), size)
    except OSError:
        pass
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


def _git_ls_tree_names(oma_root: Path, subdir: str, git_bin: str = "git", ref: str = "") -> list[str]:
    if not (oma_root / ".git").exists():
        return []
    use_ref = ref or resolve_newest_upstream_ref(oma_root, git_bin=git_bin)
    if not use_ref:
        return []
    try:
        res = subprocess.run(
            [git_bin, "-C", str(oma_root), "ls-tree", "--name-only", use_ref, f"{subdir}/"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        if res.returncode == 0 and res.stdout.strip():
            out: list[str] = []
            prefix = f"{subdir}/"
            for line in res.stdout.splitlines():
                s = line.strip()
                if s.startswith(prefix) and s.endswith(".lean"):
                    out.append(s[len(prefix) : -5])
            return out
    except Exception:
        pass
    return []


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
                stamp = json.loads(stamp_path.read_text(encoding="utf-8", errors="replace"))
                last_ts = float(stamp.get("ts_epoch", 0.0)) if isinstance(stamp, dict) else 0.0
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


def _load_catalog_sources(oma_root: Path) -> dict[str, dict[str, Any]]:
    """Map root problem id -> catalog metadata applying upstream `lint.py` erdosState promotion."""
    out: dict[str, dict[str, Any]] = {}
    cat_path = oma_root / "data" / "catalog.json"
    if cat_path.is_file():
        try:
            raw = json.loads(cat_path.read_text(encoding="utf-8"))
            items = raw if isinstance(raw, list) else raw.get("problems", [])
            for it in items:
                if not isinstance(it, dict) or not it.get("id"):
                    continue
                pid = str(it["id"])
                rec = dict(it)
                kind = str(rec.get("kind") or "")
                erdos_state = str(rec.get("erdosState") or "")
                # Mirror upstream tools/lint.py erdosState promotion for non-variants
                if kind == "open" and ".variants." not in pid and _ERDOS_SOLVED_RE.search(erdos_state):
                    rec["kind"] = "known"
                out[pid] = rec
        except Exception:
            pass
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


def _load_settled_elsewhere_sets(oma_root: Path) -> tuple[set[str], set[str]]:
    """Return `(settled_known_ids, zfc_undecidable_ids)` from `data/settled_elsewhere*`."""
    known: set[str] = set()
    zfc_excluded: set[str] = set()
    files: list[Path] = []
    top_file = oma_root / "data" / "settled_elsewhere.json"
    if top_file.is_file():
        files.append(top_file)
    se_dir = oma_root / "data" / "settled_elsewhere"
    if se_dir.is_dir():
        for jf in se_dir.rglob("*.json"):
            if "not_handed_out" in jf.parts:
                continue
            files.append(jf)
    for jf in files:
        try:
            raw = json.loads(jf.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                entries = raw.get("entries")
                if isinstance(entries, dict):
                    for k, v in entries.items():
                        pid = str(k)
                        if _entry_is_zfc_undecidable(v):
                            zfc_excluded.add(pid)
                        else:
                            known.add(pid)
                elif isinstance(entries, list):
                    for item in entries:
                        if isinstance(item, str):
                            known.add(item)
                        elif isinstance(item, dict) and item.get("id"):
                            pid = str(item["id"])
                            if _entry_is_zfc_undecidable(item):
                                zfc_excluded.add(pid)
                            else:
                                known.add(pid)
                else:
                    for k, v in raw.items():
                        if k in ("about", "entries", "meta", "updated", "description"):
                            continue
                        pid = str(k)
                        if _entry_is_zfc_undecidable(v):
                            zfc_excluded.add(pid)
                        else:
                            known.add(pid)
            elif isinstance(raw, list):
                for item in raw:
                    if isinstance(item, str):
                        known.add(item)
                    elif isinstance(item, dict) and item.get("id"):
                        pid = str(item["id"])
                        if _entry_is_zfc_undecidable(item):
                            zfc_excluded.add(pid)
                        else:
                            known.add(pid)
        except Exception:
            continue
    known.difference_update(zfc_excluded)
    return known, zfc_excluded


def _load_settled_known_ids(oma_root: Path) -> set[str]:
    """Load maintainer-verified settled-elsewhere problem IDs, excluding ZFC-independent/undecidable entries."""
    known, _ = _load_settled_elsewhere_sets(oma_root)
    return known


def _load_open_review(oma_root: Path) -> dict[str, set[str]]:
    """Load `content/open_review.json` into `{'confirmed': set, 'flagged': set, 'known': set}`."""
    out: dict[str, set[str]] = {"confirmed": set(), "flagged": set(), "known": set()}
    or_path = oma_root / "content" / "open_review.json"
    if not or_path.is_file():
        return out
    try:
        raw = json.loads(or_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return out
    if not isinstance(raw, dict):
        return out
    for bucket in ("confirmed", "flagged", "known"):
        val = raw.get(bucket)
        if isinstance(val, dict):
            out[bucket].update(clean_problem_id(str(k)) for k in val.keys() if clean_problem_id(str(k)))
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    cid = clean_problem_id(item)
                    if cid:
                        out[bucket].add(cid)
                elif isinstance(item, dict) and item.get("id"):
                    cid = clean_problem_id(str(item["id"]))
                    if cid:
                        out[bucket].add(cid)
    return out


def _ours_done_problems(cfg: FleetConfig) -> set[str]:
    """Return proof IDs already accepted/queued by this fleet (excluding bare reductions & rejected site rows)."""
    ours: set[str] = set()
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
    if cfg.paths.handoff_done_index.is_file():
        try:
            for line in cfg.paths.handoff_done_index.read_text(encoding="utf-8", errors="replace").splitlines():
                pid = clean_problem_id(line)
                if pid and not is_reduction_id(pid):
                    ours.add(pid)
        except OSError:
            pass
    for hdir in (cfg.paths.handoff_pending, cfg.paths.handoff_processing, cfg.paths.handoff_done):
        if not hdir.is_dir():
            continue
        for jf in hdir.glob("*.json"):
            for pid in extract_handoff_problem_ids(jf, include_reductions=False):
                if pid and not is_reduction_id(pid):
                    ours.add(pid)
    return ours


def _extract_hypothesis_bodies_from_text(raw: str) -> dict[str, str]:
    """Extract `{Hk: prop_body}` for top-level `def H1..H4 : Prop :=` declarations after stripping comments."""
    stripped = strip_lean_comments(raw.replace("\r\n", "\n").replace("\r", "\n"))
    hyp_matches = list(_HYP_DEF_RE.finditer(stripped))
    if not hyp_matches:
        return {}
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
    return bodies


def _extract_hypothesis_bodies(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    return _extract_hypothesis_bodies_from_text(raw)


def _count_hypotheses_in_file(path: Path) -> list[str]:
    """Extract contiguous top-level `def H1..Hk : Prop :=` (2 <= k <= 4) after stripping Lean comments."""
    bodies = _extract_hypothesis_bodies(path)
    if not bodies:
        return []
    found = sorted(bodies.keys(), key=lambda s: int(s[1:]))
    expected = [f"H{i}" for i in range(1, len(found) + 1)]
    if found == expected and 2 <= len(found) <= 4:
        return found
    return found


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

    if OPEN_CONJ_DOC_RE.search(compact):
        score -= 40.0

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


def _score_statement_text(
    raw: str | None,
    *,
    file_size: int | None = None,
    difficulty: int = 50,
    kind: str = "community",
    is_confirmed_open: bool = False,
    audit_result: dict[str, Any] | None = None,
) -> float:
    """Compute tractability score for a depth-0 root statement candidate."""
    diff_clamped = max(0, min(100, int(difficulty)))
    score = (100 - diff_clamped) * 0.35 + _file_size_tractability_bonus(file_size)

    if kind == "warmup":
        score += 18.0
    elif kind in ("known", "settled_known"):
        score += 12.0
    if is_confirmed_open:
        score += 15.0

    if raw:
        stripped = strip_lean_comments(raw)
        compact = " ".join(stripped.split())
        if len(compact) <= 400:
            score += 10.0
        elif len(compact) <= 1000:
            score += 4.0
        elif len(compact) > 3000:
            score -= 8.0
        if any(pat.search(compact) for pat in _BOUNDED_RANGE_PATTERNS):
            score += 12.0
        if _EXISTENTIAL_RE.search(compact):
            score += 8.0
        if any(n not in ("0", "1") for n in _NUMERIC_CONST_RE.findall(compact)):
            score += 6.0

    if audit_result and str(audit_result.get("severity", "")).lower() == "warn":
        score -= 10.0 * float(audit_result.get("score") or 0.5)

    return round(score, 2)


def compute_transitively_closed_nodes(
    solved_nodes: set[str],
    reduction_graph: dict[str, list[str]],
) -> set[str]:
    """Compute exact bottom-up fixed-point closure over a parallel-reduction graph.

    A parent node `P` closes when ALL required hypotheses `H1..Hk` of ANY reduction `P.Rm`
    are in the closed set. Bare reduction IDs (`P.Rm`) are kept strictly in `reduction_graph`
    and never accepted as standalone solved proofs, so partial atomic batches (`R1 + H1..H3`)
    never close `P` or block remaining open child `H4`.
    """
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
        m = _REDUCTION_PARENT_RE.match(rid)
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


def _audit_statement_for_root(
    cfg: FleetConfig,
    root: str,
    *,
    stmt_path: Path | None = None,
    metadata: dict[str, Any] | None = None,
    audit_cache: dict[str, dict[str, Any] | None] | None = None,
) -> dict[str, Any] | None:
    """Run pluggable `$0` statement auditor when enabled and the statement `.lean` exists on disk."""
    if not _statement_auditor_enabled(cfg):
        return None
    clean_root = re.sub(r"\.R\d+.*$", "", clean_problem_id(root))
    if not clean_root:
        return None
    if audit_cache is not None and clean_root in audit_cache:
        return audit_cache[clean_root]

    sp = stmt_path if stmt_path is not None else (cfg.paths.oma_root / "statements" / f"{clean_root}.lean")
    if not sp.is_file():
        if audit_cache is not None:
            audit_cache[clean_root] = None
        return None

    res: dict[str, Any] | None = None
    try:
        if metadata:
            try:
                res = auditor.audit_statement_file(clean_root, sp, metadata=metadata)
            except TypeError:
                res = auditor.audit_statement_file(clean_root, sp)
        else:
            res = auditor.audit_statement_file(clean_root, sp)
    except Exception:
        res = None
    if audit_cache is not None:
        audit_cache[clean_root] = res
    return res


def _is_audit_blocked(audit_res: dict[str, Any] | None) -> bool:
    return bool(audit_res and str(audit_res.get("severity", "")).lower() == "block")


def _sync_upstream_and_metadata(cfg: FleetConfig) -> str:
    """Coordinate a blobless upstream/main fetch under `claims/send.lock` and refresh `data/*.json`."""
    from .submitter import _acquire_send_lock, _release_send_lock

    oma_root = cfg.paths.oma_root
    if not (oma_root / ".git").exists():
        return ""
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    pre_sha = resolve_upstream_sha(oma_root, git_bin=git_bin)

    tok = _acquire_send_lock(cfg, "refresher", stale_sec=300)
    if tok:
        try:
            subprocess.run(
                [
                    git_bin,
                    "-C",
                    str(oma_root),
                    "fetch",
                    "--filter=blob:none",
                    "--no-tags",
                    "upstream",
                    "+refs/heads/main:refs/remotes/upstream/main",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            post_sha = resolve_upstream_sha(oma_root, git_bin=git_bin)
            if post_sha and post_sha != pre_sha:
                # Refresh tracked metadata files cleanly from upstream/main without fetching proof blobs
                meta_paths = [
                    "data/catalog.json",
                    "data/twins.json",
                    "data/placeholders.json",
                    "data/extra.json",
                    "data/extra2.json",
                    "data/cs_lean.json",
                    "data/settled_elsewhere.json",
                ]
                subprocess.run(
                    [git_bin, "-C", str(oma_root), "checkout", "upstream/main", "--", *meta_paths],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                subprocess.run(
                    [git_bin, "-C", str(oma_root), "checkout", "upstream/main", "--", "content/open_review.json"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
            maybe_write_multi_pack_index(cfg, oma_root)
        except Exception:
            pass
        finally:
            _release_send_lock(cfg, tok)
    return resolve_upstream_sha(oma_root, git_bin=git_bin)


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
                -float(x.get(score_key) or 0.0),
                len(x.get("open_hs", [])) if isinstance(x.get("open_hs"), list) else int(x.get("difficulty", 50)),
                int(x.get("depth", 0)),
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
                -float(buckets[fam][cursors[fam]].get(score_key) or 0.0),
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


def _collect_closure_and_reduction_index(
    cfg: FleetConfig,
    reds: list[str],
    max_depth: int,
    base_solved: set[str],
    local_red_scan: dict[str, tuple[Path, int]],
    *,
    allow_lazy_fetch: bool,
    parse_all_shallow: bool,
) -> tuple[set[str], dict[str, list[str]], dict[str, dict[str, str]], set[str]]:
    """Phase 1: build verified reduction graph, compute transitive closure, and cache parsed hyp bodies."""
    oma_root = cfg.paths.oma_root
    has_git = (oma_root / ".git").exists()

    # Every reduction on the ancestor path of any solved proof must be checked for closure
    closure_needed: set[str] = set()
    for sp in base_solved:
        for anc_rid in _ancestor_reduction_ids(sp):
            closure_needed.add(anc_rid)

    reduction_graph: dict[str, list[str]] = {}
    bodies_by_rid: dict[str, dict[str, str]] = {}
    verified_rids: set[str] = set()
    lazy_fetches = 0

    for rid in reds:
        depth = reduction_depth(rid)
        need_for_tree = parse_all_shallow and depth <= max_depth
        need_for_closure = rid in closure_needed
        if not need_for_tree and not need_for_closure:
            continue

        entry = local_red_scan.get(rid)
        bodies: dict[str, str] = {}
        if entry is not None:
            bodies = _extract_hypothesis_bodies(entry[0])
        elif allow_lazy_fetch and need_for_tree and lazy_fetches < 25 and has_git:
            dst_r = oma_root / "reductions" / f"{rid}.lean"
            if download_file(f"{RAW_BASE}/reductions/{rid}.lean", dst_r, timeout=5, cfg=cfg):
                lazy_fetches += 1
                try:
                    sz = int(dst_r.stat().st_size)
                except OSError:
                    sz = 0
                local_red_scan[rid] = (dst_r, sz)
                bodies = _extract_hypothesis_bodies(dst_r)

        if bodies:
            bodies_by_rid[rid] = bodies
            hs = sorted(bodies.keys(), key=lambda s: int(s[1:]))
            reduction_graph[rid] = [f"{rid}.{h}" for h in hs]
            verified_rids.add(rid)

    closed_nodes = compute_transitively_closed_nodes(base_solved, reduction_graph)
    return closed_nodes, reduction_graph, bodies_by_rid, verified_rids


def refresh_queues_coordinated(
    cfg: FleetConfig,
    *,
    kinds: tuple[str, ...] = ("tree", "root"),
    max_depth: int = 2,
    ours_done_override: frozenset[str] | None = None,
    fetch_upstream: bool = True,
) -> tuple[dict[str, int], dict[str, int]]:
    """Build tree and/or root queues sharing one upstream snapshot, scandir pass, and transitive closure."""
    cfg.paths.ensure_runtime_dirs()
    oma_root = cfg.paths.oma_root
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"

    block_depth = int(cfg.data.get("discovery", {}).get("block_depth_gte", 4))
    eff_max_depth = min(max_depth, max(0, block_depth - 1))

    if fetch_upstream:
        _sync_upstream_and_metadata(cfg)

    ref = resolve_newest_upstream_ref(oma_root, git_bin=git_bin)
    # Single-pass os.scandir() file-size scans across reductions/ and statements/
    local_red_scan = _scan_lean_dir(oma_root / "reductions")
    local_stmt_scan = _scan_lean_dir(oma_root / "statements")

    if ref:
        proofs_set = set(_git_ls_tree_names(oma_root, "proofs", git_bin=git_bin, ref=ref))
        reds = sorted(_git_ls_tree_names(oma_root, "reductions", git_bin=git_bin, ref=ref))
        stmts_set = set(_git_ls_tree_names(oma_root, "statements", git_bin=git_bin, ref=ref)) if "root" in kinds else set()
    else:
        # Offline bare-directory fallback (e.g., isolated non-git test workspace)
        proofs_set = set(_scan_lean_dir(oma_root / "proofs").keys())
        reds = sorted(local_red_scan.keys())
        stmts_set = set(local_stmt_scan.keys()) if "root" in kinds else set()

    catalog = _load_catalog_sources(oma_root)
    settled_known, zfc_excluded = _load_settled_elsewhere_sets(oma_root)
    open_review = _load_open_review(oma_root)
    twins_map = load_twins_map(oma_root)
    ours_done = (
        {clean_problem_id(p) for p in ours_done_override if clean_problem_id(p) and not is_reduction_id(p)}
        if ours_done_override is not None
        else _ours_done_problems(cfg)
    )
    skip_idx = load_skip_index(cfg)
    raced_idx = load_raced_index(cfg)

    # Phase 1: optimistic transitive parallel-reduction closure (excluding bare reductions from solved_nodes)
    base_solved = {p for p in (proofs_set | ours_done) if p and not is_reduction_id(p)}
    closed_nodes, reduction_graph, bodies_by_rid, verified_rids = _collect_closure_and_reduction_index(
        cfg,
        reds,
        eff_max_depth,
        base_solved,
        local_red_scan,
        allow_lazy_fetch=("tree" in kinds),
        parse_all_shallow=("tree" in kinds),
    )

    frontier_rids: set[str] = set()
    if fetch_upstream and "tree" in kinds and (oma_root / ".git").exists():
        try:
            for fi in http_util.query_frontier(cfg, max_open=2, limit=100, timeout=8):
                cand = clean_problem_id(str(fi.get("rid") or fi.get("reduction") or fi.get("id") or ""))
                if cand:
                    frontier_rids.add(cand)
        except Exception:
            pass

    audit_cache: dict[str, dict[str, Any] | None] = {}
    tree_counts: dict[str, int] = {}
    root_counts: dict[str, int] = {}

    if "tree" in kinds:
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
        )
    if "root" in kinds:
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
        )
    return tree_counts, root_counts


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
) -> dict[str, int]:
    oma_root = cfg.paths.oma_root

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

    for rid in reds:
        depth = reduction_depth(rid)
        if depth > max_depth:
            continue
        root = re.sub(r"\.R\d+.*$", "", rid)
        if root in zfc_excluded or _any_lineage_in_set(root, flagged_roots, twins_map, oma_root):
            continue
        if is_famous_or_filtered_target(rid) or is_famous_or_filtered_target(root):
            continue
        if _any_lineage_in_set(rid, closed_nodes, twins_map, oma_root):
            continue
        if is_problem_skipped(cfg, rid, skip_index=skip_idx, twins_map=twins_map):
            continue

        cat_entry = catalog.get(root, {})
        erdos_state = str(cat_entry.get("erdosState") or "")
        if _ERDOS_UNPROVABLE_RE.search(erdos_state) or _ZFC_UNDECIDABLE_RE.search(erdos_state):
            continue

        # Pre-flight `$0` statement auditor check when root statement exists on disk
        stmt_entry = local_stmt_scan.get(root)
        stmt_meta = dict(cat_entry) if cat_entry else None
        audit_res = _audit_statement_for_root(
            cfg,
            root,
            stmt_path=(stmt_entry[0] if stmt_entry is not None else None),
            metadata=stmt_meta,
            audit_cache=audit_cache,
        )
        if _is_audit_blocked(audit_res):
            continue

        proved_hs = red_proofs.get(rid, set())
        bodies = bodies_by_rid.get(rid, {})
        hs_verified = rid in verified_rids
        if bodies:
            hs = sorted(bodies.keys(), key=lambda s: int(s[1:]))
        else:
            # Never falsely mark a 3- or 4-hypothesis reduction closed when unmaterialized
            max_seen = max([int(h[1:]) for h in proved_hs], default=2)
            hs = [f"H{i}" for i in range(1, max(2, max_seen) + 1)]
        if not hs:
            continue

        ours_hs = {h for h in hs if f"{rid}.{h}" in ours_done}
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
        if not open_hs:
            continue

        kind = str(cat_entry.get("kind") or ("settled_known" if root in settled_known else "community"))
        is_known = kind in ("known", "warmup", "settled_known")
        is_confirmed = root in confirmed_roots
        red_entry = local_red_scan.get(rid)
        file_size = red_entry[1] if red_entry is not None else None

        if ours_hs:
            tier, prio = "P0_own_partial", 0
        elif is_known and len(done_hs) > 0 and len(open_hs) <= 2:
            tier, prio = "P0a_known_closers", 0
        elif is_known:
            tier, prio = "P1_curated_catalog", 1
        elif len(open_hs) <= 2 and len(done_hs) > 0:
            tier, prio = "P2_fresh_sweep", 2
        else:
            tier, prio = "P3_untouched_gems", 3

        # For untouched (0/k solved) P3 gems, exclude hypotheses already carrying child reductions (`reduced_hs`)
        if tier == "P3_untouched_gems" and len(done_hs) == 0 and reduced_hs:
            open_hs = [h for h in open_hs if h not in reduced_hs]
            if not open_hs:
                continue

        # Score each open hypothesis body for tractability
        hyp_scores: dict[str, float] = {}
        for h in open_hs:
            h_score = score_hypothesis_tractability(
                bodies.get(h, ""),
                file_size=file_size,
                is_confirmed_open=is_confirmed,
            )
            # Slightly prefer non-reduced hypotheses in non-P3 tiers as well
            if h in reduced_hs:
                h_score -= 10.0
            hyp_scores[h] = round(h_score, 2)

        # Sort open_hs best-tractability-first so highest-value leaf is dispensed first
        open_hs.sort(key=lambda h: (-hyp_scores.get(h, 0.0), int(h[1:])))

        best_h_score = max(hyp_scores.values()) if hyp_scores else _file_size_tractability_bonus(file_size)
        item_score = best_h_score
        if ours_hs:
            item_score += 18.0
        if len(open_hs) == 1 and len(done_hs) > 0:
            item_score += 22.0
        elif len(open_hs) == 2 and len(done_hs) > 0:
            item_score += 10.0
        if kind == "warmup":
            item_score += 16.0
        elif is_known:
            item_score += 12.0
        if rid in frontier_rids or root in frontier_rids:
            item_score += 10.0
        item_score += max(0, 2 - depth) * 6.0
        if audit_res and str(audit_res.get("severity", "")).lower() == "warn":
            item_score -= 10.0 * float(audit_res.get("score") or 0.5)
        item_score = round(item_score, 2)

        counts[tier] += 1
        rec: dict[str, Any] = {
            "tier": tier,
            "priority": prio,
            "rid": rid,
            "root": root,
            "root_family": extract_root_family(root),
            "kind": kind,
            "depth": depth,
            "total_h": len(hs),
            "all_hs": hs,
            "hs_verified": hs_verified,
            "done_hs": sorted(done_hs),
            "open_hs": open_hs,
            "reduced_hs": sorted(reduced_hs),
            "file_size": file_size,
            "tractability_score": item_score,
            "hypothesis_scores": hyp_scores,
            "targets": [f"{rid}.{h}" for h in open_hs],
        }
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

    # Apply weighted family round-robin inside every tier bucket
    rr_p0 = _family_round_robin(tier_buckets["P0_own_partial"])
    rr_p0a = _family_round_robin(tier_buckets["P0a_known_closers"])
    rr_p3_hi = _family_round_robin(tier_buckets["P3_high_gems"])
    rr_p2 = _family_round_robin(tier_buckets["P2_fresh_sweep"])
    rr_p1 = _family_round_robin(tier_buckets["P1_curated_catalog"])
    rr_p3_lo = _family_round_robin(tier_buckets["P3_other_gems"])

    # Blend balanced multi-tier default slate optimizing verified solves/hour
    blended = _blend_weighted_slates(
        [
            (2, rr_p0),
            (2, rr_p0a),
            (3, rr_p3_hi),
            (2, rr_p2),
            (2, rr_p1),
            (1, rr_p3_lo),
        ],
        limit=1500,
    )

    total_items = sum(counts.values())
    payload = {
        "refreshed_utc": utc_now_iso(),
        "refreshed_epoch": int(time.time()),
        "max_depth": max_depth,
        "counts": {**counts, "total": total_items},
        "closed_count": len(closed_nodes),
        "items": blended,
    }
    atomic_write_text(cfg.paths.tree_queue, json.dumps(payload, indent=2) + "\n")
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
) -> dict[str, int]:
    oma_root = cfg.paths.oma_root
    flagged_roots = open_review.get("flagged", set())
    confirmed_roots = open_review.get("confirmed", set())

    known_items: list[dict[str, Any]] = []
    comm_items: list[dict[str, Any]] = []

    def _excluded(pid: str) -> bool:
        if pid in ours_done or pid in zfc_excluded:
            return True
        if _any_lineage_in_set(pid, flagged_roots, twins_map, oma_root):
            return True
        if is_famous_or_filtered_target(pid):
            return True
        if _any_lineage_in_set(pid, closed_nodes, twins_map, oma_root):
            return True
        if is_problem_skipped(cfg, pid, skip_index=skip_idx, twins_map=twins_map):
            return True
        if find_raced_cache(cfg, pid, raced_index=raced_idx, twins_map=twins_map):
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
            stmt_entry = local_stmt_scan.get(pid)
            sp = stmt_entry[0] if stmt_entry is not None else (oma_root / "statements" / f"{pid}.lean")
            file_size = stmt_entry[1] if stmt_entry is not None else None
            audit_res = _audit_statement_for_root(
                cfg,
                pid,
                stmt_path=(sp if sp.is_file() else None),
                metadata=entry,
                audit_cache=audit_cache,
            )
            if _is_audit_blocked(audit_res):
                continue
            raw_txt: str | None = None
            if sp.is_file() and (file_size is None or file_size <= COMPACT_MAX_BYTES * 2):
                try:
                    raw_txt = sp.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    raw_txt = None
            diff = int(entry.get("difficulty") or 50)
            eff_kind = kind or "settled_known"
            is_confirmed = pid in confirmed_roots
            t_score = _score_statement_text(
                raw_txt,
                file_size=file_size,
                difficulty=diff,
                kind=eff_kind,
                is_confirmed_open=is_confirmed,
                audit_result=audit_res,
            )
            rec: dict[str, Any] = {
                "id": pid,
                "pool": "known",
                "kind": eff_kind,
                "difficulty": diff,
                "root_family": extract_root_family(pid),
                "file_size": file_size,
                "tractability_score": t_score,
            }
            if is_confirmed:
                rec["open_review"] = "confirmed"
            known_items.append(rec)

    for sid in sorted(stmts_set):
        if sid in catalog or _excluded(sid):
            continue
        stmt_entry = local_stmt_scan.get(sid)
        sp = stmt_entry[0] if stmt_entry is not None else (oma_root / "statements" / f"{sid}.lean")
        file_size = stmt_entry[1] if stmt_entry is not None else None

        audit_res = _audit_statement_for_root(
            cfg,
            sid,
            stmt_path=(sp if sp.is_file() else None),
            audit_cache=audit_cache,
        )
        if _is_audit_blocked(audit_res):
            continue

        raw_txt = None
        if sp.is_file():
            try:
                raw_txt = sp.read_text(encoding="utf-8", errors="replace")
                if OPEN_CONJ_DOC_RE.search(raw_txt):
                    continue
            except OSError:
                raw_txt = None

        pool = "known" if sid in settled_known else "community"
        eff_kind = "settled_known" if pool == "known" else "community"
        is_confirmed = sid in confirmed_roots
        t_score = _score_statement_text(
            raw_txt,
            file_size=file_size,
            difficulty=50,
            kind=eff_kind,
            is_confirmed_open=is_confirmed,
            audit_result=audit_res,
        )
        rec = {
            "id": sid,
            "pool": pool,
            "kind": eff_kind,
            "difficulty": 50,
            "root_family": extract_root_family(sid),
            "file_size": file_size,
            "tractability_score": t_score,
        }
        if is_confirmed:
            rec["open_review"] = "confirmed"
        (known_items if pool == "known" else comm_items).append(rec)

    rr_known = _family_round_robin(known_items, tie_key="id")[:400]
    rr_comm = _family_round_robin(comm_items, tie_key="id")[:400]
    items = _blend_weighted_slates([(3, rr_known), (2, rr_comm)], limit=800)

    counts = {"known": len(known_items), "community": len(comm_items), "total": len(items)}
    payload = {
        "refreshed_utc": utc_now_iso(),
        "refreshed_epoch": int(time.time()),
        "counts": counts,
        "items": items,
    }
    atomic_write_text(cfg.paths.root_queue, json.dumps(payload, indent=2) + "\n")
    return counts


def refresh_tree_queue(cfg: FleetConfig, max_depth: int = 2, *, fetch_upstream: bool = False) -> dict[str, int]:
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


def _rescue_bundle_to_candidate(bundle: dict[str, Any]) -> dict[str, Any]:
    pid = clean_problem_id(str(bundle.get("problem_id") or ""))
    analysis = bundle.get("analysis") if isinstance(bundle.get("analysis"), dict) else {}
    helpers = int(analysis.get("proven_helper_count") or 0)
    sorries = int(analysis.get("sorry_count") or 0)
    total_decls = int(analysis.get("total_theorems_lemmas") or 0)
    depth = reduction_depth(pid)
    score = round(100.0 + helpers * 15.0 - sorries * 8.0, 2)
    return {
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
    }


def _read_queue_json_if_present(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except (OSError, json.JSONDecodeError):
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
            if item.get("hs_verified", True):
                all_hs_raw = item.get("all_hs") if isinstance(item.get("all_hs"), list) else list(dict.fromkeys([*done_hs, *open_hs]))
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
    skip_idx = load_skip_index(cfg)
    raced_idx = load_raced_index(cfg)
    batch_idx = load_sibling_batch_index(cfg)
    audit_cache: dict[str, dict[str, Any] | None] = {}

    def _load_or_rebuild(q_kind: str) -> dict[str, Any] | None:
        qp = cfg.paths.root_queue if q_kind == "root" else cfg.paths.tree_queue
        loaded = _read_queue_json_if_present(qp)
        if loaded is not None:
            return loaded
        # Route cache-miss/corruption refresh through ComputeBackend
        backend = load_backend(cfg)
        backend.refresh_queues(
            QueueRefreshRequest(
                kinds=(q_kind,),
                max_depth=int(cfg.data.get("discovery", {}).get("max_depth", 2)),
                ours_done=frozenset(_ours_done_problems(cfg)),
            )
        )
        return _read_queue_json_if_present(qp)

    tree_data: dict[str, Any] | None = None
    root_data: dict[str, Any] | None = None

    if pool_tier == "rescue_only":
        tree_data = _read_queue_json_if_present(cfg.paths.tree_queue)
    else:
        primary_kind = "root" if mode == "root" else "tree"
        if primary_kind == "root":
            root_data = _load_or_rebuild("root")
            tree_data = _read_queue_json_if_present(cfg.paths.tree_queue)
        else:
            tree_data = _load_or_rebuild("tree")
            if pool_tier in ("roots_and_leaves", "deep_and_rescue"):
                root_data = _read_queue_json_if_present(cfg.paths.root_queue)

    live_closed = _build_live_closed_nodes(tree_data, batch_idx)

    def _target_is_eligible(tid: str) -> bool:
        if not tid or tid in active_locks:
            return False
        if is_famous_or_filtered_target(tid):
            return False
        if _any_lineage_in_set(tid, live_closed, twins_map, oma_root):
            return False
        if is_problem_skipped(cfg, tid, skip_index=skip_idx, twins_map=twins_map):
            return False
        if find_raced_cache(cfg, tid, raced_index=raced_idx, twins_map=twins_map):
            return False
        if find_sibling_batch_hit(cfg, tid, batch_index=batch_idx, twins_map=twins_map):
            return False
        audit_res = _audit_statement_for_root(cfg, tid, audit_cache=audit_cache)
        if _is_audit_blocked(audit_res):
            return False
        return True

    # Load open rescue bundles via rescue.list_rescue_bundles(cfg, include_claimed=False)
    rescue_candidates: list[dict[str, Any]] = []
    if pool_tier in ("rescue_only", "deep_and_rescue", "any") and (
        tier == "all" or tier.lower().startswith("rescue")
    ):
        raw_rescues = rescue.list_rescue_bundles(cfg, include_claimed=False)
        filtered_rescues: list[dict[str, Any]] = []
        for bundle in raw_rescues:
            cand = _rescue_bundle_to_candidate(bundle)
            if _target_is_eligible(cand["target"]):
                filtered_rescues.append(cand)

        if not unsharded and w and len(filtered_rescues) > 1:
            active_rescue_workers = [
                wn
                for wn in _active_shard_workers(cfg, exclude_rescue_only=False, cooling_ids=cooling_ids)
                if cfg.worker_tier(wn) in ("rescue_only", "deep_and_rescue", "any")
            ]
            if len(active_rescue_workers) > 1 and w in active_rescue_workers:
                # Prefer worker's shard first, keeping remaining open rescues as fallback so rescue workers never starve
                primary_r = [c for c in filtered_rescues if _worker_shard_match(c["target"], w, active_rescue_workers)]
                fallback_r = [c for c in filtered_rescues if not _worker_shard_match(c["target"], w, active_rescue_workers)]
                rescue_candidates = primary_r + fallback_r
            else:
                rescue_candidates = filtered_rescues
        else:
            rescue_candidates = filtered_rescues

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
        if not raw_seq:
            return []
        out: list[dict[str, Any]] = []
        for item in raw_seq:
            if not isinstance(item, dict):
                continue
            if respect_tier_filter and tier != "all" and not str(item.get("tier", "")).lower().startswith(tier.lower()):
                continue
            key = str(item.get("rid", ""))
            if not unsharded and w and not _worker_shard_match(key, w, active_queue_workers):
                continue
            for tid in item.get("targets", []):
                if not _target_is_eligible(str(tid)):
                    continue
                out.append(
                    {
                        "target": str(tid),
                        "tier": item.get("tier"),
                        "depth": int(item.get("depth") or reduction_depth(str(tid))),
                        "open_leaves": len(item.get("open_hs", [])),
                        "total_leaves": item.get("total_h"),
                        "kind": item.get("kind"),
                        "source": "tree",
                        "root_family": item.get("root_family") or extract_root_family(str(tid)),
                        "tractability_score": float(item.get("tractability_score") or 0.0),
                    }
                )
            if len(out) >= max_scan:
                break
        return out

    def _collect_root_candidates(data_obj: dict[str, Any] | None, *, respect_tier_filter: bool = True) -> list[dict[str, Any]]:
        if not data_obj:
            return []
        out: list[dict[str, Any]] = []
        for item in data_obj.get("items", []):
            if not isinstance(item, dict):
                continue
            if respect_tier_filter and tier != "all" and item.get("pool") != tier:
                continue
            tid = str(item.get("id", ""))
            if not unsharded and w and not _worker_shard_match(tid, w, active_queue_workers):
                continue
            if not _target_is_eligible(tid):
                continue
            out.append(
                {
                    "target": tid,
                    "tier": f"ROOT_{str(item.get('pool', 'known')).upper()}",
                    "depth": 0,
                    "open_leaves": 1,
                    "total_leaves": 1,
                    "kind": item.get("kind"),
                    "source": "root",
                    "root_family": item.get("root_family") or extract_root_family(tid),
                    "tractability_score": float(item.get("tractability_score") or 0.0),
                }
            )
            if len(out) >= max_scan:
                break
        return out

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

    # Assemble candidate slate according to worker pool_tier
    if pool_tier == "rescue_only":
        candidates = _dedup_candidates(rescue_candidates)
    elif pool_tier == "deep_and_rescue":
        raw_tree_items = [it for it in (tree_data.get("items", []) if tree_data else []) if isinstance(it, dict)]
        # Pre-order tree items in memory so deeper / multi-step reduction trees are never truncated behind shallow items
        ordered_deep_items = sorted(
            raw_tree_items,
            key=lambda it: (
                0 if int(it.get("depth") or 0) >= 2 else (1 if int(it.get("depth") or 0) >= 1 else 2),
                0 if int(it.get("total_h") or 1) >= 2 else 1,
                -float(it.get("tractability_score") or 0.0),
            ),
        )
        tree_cands = _collect_tree_candidates(
            tree_data,
            respect_tier_filter=(mode == "tree" or tier != "all"),
            item_order=ordered_deep_items,
        )
        root_cands = _collect_root_candidates(root_data, respect_tier_filter=(mode == "root"))
        deep_trees = [c for c in tree_cands if int(c.get("depth") or 0) >= 1]
        other_trees = [c for c in tree_cands if int(c.get("depth") or 0) < 1]
        if mode == "root":
            candidates = _dedup_candidates(rescue_candidates + deep_trees + root_cands + other_trees)
        else:
            candidates = _dedup_candidates(rescue_candidates + deep_trees + other_trees + root_cands)
    elif pool_tier == "roots_and_leaves":
        if mode == "root":
            candidates = _dedup_candidates(_collect_root_candidates(root_data, respect_tier_filter=True))
        else:
            raw_tree_items = [it for it in (tree_data.get("items", []) if tree_data else []) if isinstance(it, dict)]
            # Pre-order compact P3 depth-1 leaves ahead of other depth-1 and deeper trees before auditing/capping
            ordered_leaf_items = sorted(
                raw_tree_items,
                key=lambda it: (
                    0
                    if (int(it.get("depth") or 0) == 1 and str(it.get("tier") or "") == "P3_untouched_gems")
                    else (1 if int(it.get("depth") or 0) == 1 else 2),
                    -float(it.get("tractability_score") or 0.0),
                ),
            )
            tree_cands = _collect_tree_candidates(
                tree_data,
                respect_tier_filter=True,
                item_order=ordered_leaf_items,
            )
            root_cands = _collect_root_candidates(root_data, respect_tier_filter=False) if tier == "all" else []
            compact_p3 = [
                c
                for c in tree_cands
                if int(c.get("depth") or 0) == 1 and str(c.get("tier") or "") == "P3_untouched_gems"
            ]
            other_d1 = [
                c
                for c in tree_cands
                if int(c.get("depth") or 0) == 1 and str(c.get("tier") or "") != "P3_untouched_gems"
            ]
            deeper = [c for c in tree_cands if int(c.get("depth") or 0) >= 2]
            prioritized_front = _blend_weighted_slates([(1, root_cands), (1, compact_p3)], limit=max_scan)
            candidates = _dedup_candidates(prioritized_front + other_d1 + deeper)
    else:
        # pool_tier == "any": top open rescues + balanced multi-tier slate
        if tier.lower().startswith("rescue"):
            candidates = _dedup_candidates(rescue_candidates)
        else:
            slate = (
                _collect_root_candidates(root_data, respect_tier_filter=True)
                if mode == "root"
                else _collect_tree_candidates(tree_data, respect_tier_filter=True)
            )
            if rescue_candidates and tier == "all":
                head_cap = max(1, top // 3)
                head_rescues = rescue_candidates[:head_cap]
                tail_rescues = rescue_candidates[head_cap:]
                candidates = _dedup_candidates(head_rescues + slate + tail_rescues)
            else:
                candidates = _dedup_candidates(slate)

    # Advance through candidate chunks on live pending checks, caching hits so contested heads don't starve discovery
    if live_pending_check and candidates:
        filtered: list[dict[str, Any]] = []
        chunk_sz = max(top * 2, 15)
        for offset in range(0, len(candidates), chunk_sz):
            chunk = candidates[offset : offset + chunk_sz]
            raced_map, api_ok, _ = check_live_race_status(
                cfg,
                [c["target"] for c in chunk],
                timeout=6,
                include_desk_taken=False,
                update_cache=True,
            )
            for c in chunk:
                if c["target"] in raced_map:
                    continue
                filtered.append(c)
                if len(filtered) >= top:
                    break
            if len(filtered) >= top or not api_ok:
                break
        result = filtered
    else:
        result = candidates[:top]

    log_event(cfg, w or "fleet", "discover", mode=mode, pool_tier=pool_tier, returned=len(result))
    return result
