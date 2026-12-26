"""Central shallow-tree & direct-root queue refresher and sharded worker dispatcher.

Eliminates decentralized discovery shopping and zero-realized-point traps without ever running
`git log -- <path>` or `git show` on partial clones:
  - Uses local `git ls-tree --name-only upstream/main` (~0.3s across all proofs & reductions)
  - Uses live `/api/pending?view=earliest` on shortlisted candidates (~0.3s)
  - Shards recommendations cleanly per worker so parallel agents pick disjoint top targets.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from .claims import (
    FAMOUS_OPEN_KEYWORDS,
    ancestor_ids,
    find_fleet_skip,
    find_raced_cache,
    find_sibling_batch_hit,
    list_active_locks,
    reduction_depth,
)
from .config import FleetConfig, normalize_worker_id
from .events import log_event, surface_unread_notices, utc_now_iso
from .http_util import query_pending_earliest

NON_MATH_KEYWORDS: tuple[str, ...] = (
    "physics",
    "quantum_gravity",
    "navier_stokes_cfd",
    "yang_mills_lattice",
)

OPEN_CONJ_DOC_RE = re.compile(
    r"goldbach|bateman[-\s]horn|dickson'?s conjecture|riemann hypothesis|assuming grh|\bgrh\b|"
    r"twin prime conjecture|collatz|bunyakovsky|artin'?s conjecture|\babc conjecture\b|"
    r"polignac'?s conjecture|millennium prize|still an open problem|infinite under standard conjectures|"
    r"conjecture:\s*(?:this\s+)?sequence (?:is infinite|has infinitely many terms)|"
    r"not known whether this sequence is infinite",
    re.I,
)


def _git_ls_tree_names(oma_root: Path, subdir: str, git_bin: str = "git") -> list[str]:
    if not (oma_root / ".git").exists():
        return []
    for ref in ("upstream/main", "HEAD"):
        try:
            res = subprocess.run(
                [git_bin, "-C", str(oma_root), "ls-tree", "--name-only", ref, f"{subdir}/"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if res.returncode == 0 and res.stdout.strip():
                out = []
                prefix = f"{subdir}/"
                for line in res.stdout.splitlines():
                    s = line.strip()
                    if s.startswith(prefix) and s.endswith(".lean"):
                        out.append(s[len(prefix) : -5])
                return out
        except Exception:
            continue
    return []


def _load_catalog_sources(oma_root: Path) -> dict[str, dict[str, Any]]:
    """Map root problem id -> catalog metadata (kind, difficulty, level, source)."""
    out: dict[str, dict[str, Any]] = {}
    cat_path = oma_root / "data" / "catalog.json"
    if cat_path.is_file():
        try:
            raw = json.loads(cat_path.read_text(encoding="utf-8"))
            items = raw if isinstance(raw, list) else raw.get("problems", [])
            for it in items:
                if isinstance(it, dict) and it.get("id"):
                    out[str(it["id"])] = it
        except Exception:
            pass
    return out


def _load_settled_known_ids(oma_root: Path) -> set[str]:
    """Load maintainer-verified settled-elsewhere problem IDs if present in data/settled_elsewhere/."""
    known: set[str] = set()
    se_dir = oma_root / "data" / "settled_elsewhere"
    if not se_dir.is_dir():
        return known
    for jf in se_dir.rglob("*.json"):
        try:
            raw = json.loads(jf.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                known.update(str(k) for k in raw.keys())
            elif isinstance(raw, list):
                for item in raw:
                    if isinstance(item, str):
                        known.add(item)
                    elif isinstance(item, dict) and item.get("id"):
                        known.add(str(item["id"]))
        except Exception:
            continue
    return known


def _ours_done_problems(cfg: FleetConfig) -> set[str]:
    """Return problem IDs already verified/submitted by this fleet (for P0_own_partial closure priority)."""
    ours: set[str] = set()
    for oma_repo in cfg.paths.all_oma_repos():
        bdir = oma_repo / ".oma" / "batch"
        for bf in ("queue.tsv", "sending.tsv", "sent.tsv", "site.tsv"):
            fp = bdir / bf
            if not fp.is_file():
                continue
            for line in fp.read_text(encoding="utf-8", errors="replace").splitlines():
                for m in re.finditer(r"proofs/([^\t\s]+)\.lean", line):
                    ours.add(m.group(1))
    for hdir in (cfg.paths.handoff_pending, cfg.paths.handoff_processing, cfg.paths.handoff_done):
        if not hdir.is_dir():
            continue
        for jf in hdir.glob("*.json"):
            m = re.match(r"^(?:submitter(?:-\d+)?__)?\d+_solver-[^_]+_(.+)\.json$", jf.name)
            if m:
                ours.add(m.group(1))
    return ours


def _count_hypotheses_in_file(path: Path) -> list[str]:
    if not path.is_file():
        return []
    txt = path.read_text(encoding="utf-8", errors="replace")
    # Match `H1`, `H2`, ... hypothesis parameters in OMA reduction files
    hs = sorted(set(re.findall(r"\b(H[1-9]\d?)\b\s*:", txt)), key=lambda s: int(s[1:]))
    return hs


def _is_filtered_name(pid: str) -> bool:
    low = pid.lower()
    return any(kw in low for kw in FAMOUS_OPEN_KEYWORDS) or any(kw in low for kw in NON_MATH_KEYWORDS)


def refresh_tree_queue(cfg: FleetConfig, max_depth: int = 2) -> dict[str, int]:
    """Scan local repo reductions and build prioritized `workers/.tree_queue.json`."""
    cfg.paths.ensure_runtime_dirs()
    oma_root = cfg.paths.oma_root
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"

    proofs_set = set(_git_ls_tree_names(oma_root, "proofs", git_bin=git_bin))
    reds = _git_ls_tree_names(oma_root, "reductions", git_bin=git_bin)
    catalog = _load_catalog_sources(oma_root)
    settled_known = _load_settled_known_ids(oma_root)
    ours_done = _ours_done_problems(cfg)

    # Index which proofs exist per reduction prefix
    red_proofs: dict[str, set[str]] = {}
    for p in proofs_set:
        m = re.match(r"^(.+\.R\d+)\.(H\d+)$", p)
        if m:
            red_proofs.setdefault(m.group(1), set()).add(m.group(2))

    # Index local reduction files available on disk across repos for hypothesis extraction
    local_red_paths: dict[str, Path] = {}
    for oma_repo in cfg.paths.all_oma_repos():
        rdir = oma_repo / "reductions"
        if rdir.is_dir():
            for lf in rdir.glob("*.lean"):
                local_red_paths.setdefault(lf.stem, lf)

    items: list[dict[str, Any]] = []
    counts = {"P0_own_partial": 0, "P1_curated_catalog": 0, "P2_fresh_sweep": 0, "P3_untouched_gems": 0}

    for rid in reds:
        depth = reduction_depth(rid)
        if depth > max_depth:
            continue
        root = re.sub(r"\.R\d+.*$", "", rid)
        if _is_filtered_name(rid) or root in proofs_set:
            continue
        # Skip if any ancestor already proved
        if any(anc in proofs_set for anc in ancestor_ids(rid)):
            continue

        # Determine hypothesis list from local file (default H1..H2 if not materialized locally yet)
        hs = _count_hypotheses_in_file(local_red_paths[rid]) if rid in local_red_paths else ["H1", "H2"]
        if not hs:
            continue
        proved_hs = red_proofs.get(rid, set())
        ours_hs = {h for h in hs if f"{rid}.{h}" in ours_done}
        done_hs = proved_hs | ours_hs
        open_hs = [h for h in hs if h not in done_hs]
        if not open_hs:
            continue  # tree already closed

        cat_entry = catalog.get(root, {})
        kind = str(cat_entry.get("kind") or ("settled_known" if root in settled_known else "community"))
        is_known = kind in ("known", "settled_known")

        if ours_hs:
            tier, prio = "P0_own_partial", 0
        elif is_known or root in catalog:
            tier, prio = "P1_curated_catalog", 1
        elif len(open_hs) <= 2 and len(done_hs) > 0:
            tier, prio = "P2_fresh_sweep", 2
        else:
            tier, prio = "P3_untouched_gems", 3

        counts[tier] += 1
        items.append(
            {
                "tier": tier,
                "priority": prio,
                "rid": rid,
                "root": root,
                "kind": kind,
                "depth": depth,
                "total_h": len(hs),
                "done_hs": sorted(done_hs),
                "open_hs": open_hs,
                "targets": [f"{rid}.{h}" for h in open_hs],
            }
        )

    # Sort: highest priority tier first, fewest open leaves first, shallowest depth first
    items.sort(key=lambda x: (x["priority"], len(x["open_hs"]), x["depth"], x["rid"]))

    payload = {
        "refreshed_utc": utc_now_iso(),
        "refreshed_epoch": int(time.time()),
        "max_depth": max_depth,
        "counts": {**counts, "total": len(items)},
        "items": items[:1500],
    }
    tmp = cfg.paths.tree_queue.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    tmp.replace(cfg.paths.tree_queue)
    return payload["counts"]


def refresh_root_queue(cfg: FleetConfig) -> dict[str, int]:
    """Build direct depth=0 root queue `workers/.root_queue.json` (100% instant realized points)."""
    cfg.paths.ensure_runtime_dirs()
    oma_root = cfg.paths.oma_root
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"

    proofs_set = set(_git_ls_tree_names(oma_root, "proofs", git_bin=git_bin))
    stmts_set = set(_git_ls_tree_names(oma_root, "statements", git_bin=git_bin))
    catalog = _load_catalog_sources(oma_root)
    settled_known = _load_settled_known_ids(oma_root)

    known_items: list[dict[str, Any]] = []
    comm_items: list[dict[str, Any]] = []

    for pid, entry in catalog.items():
        if pid in proofs_set or _is_filtered_name(pid):
            continue
        kind = str(entry.get("kind") or "")
        if kind == "known" or pid in settled_known:
            diff = int(entry.get("difficulty") or 50)
            known_items.append({"id": pid, "pool": "known", "kind": kind or "settled_known", "difficulty": diff})

    for sid in sorted(stmts_set):
        if sid in proofs_set or sid in catalog or _is_filtered_name(sid):
            continue
        sp = oma_root / "statements" / f"{sid}.lean"
        if sp.is_file():
            txt = sp.read_text(encoding="utf-8", errors="replace")
            if OPEN_CONJ_DOC_RE.search(txt):
                continue
        pool = "known" if sid in settled_known else "community"
        rec = {"id": sid, "pool": pool, "kind": "settled_known" if pool == "known" else "community", "difficulty": 50}
        (known_items if pool == "known" else comm_items).append(rec)

    known_items.sort(key=lambda x: (x["difficulty"], x["id"]))
    comm_items.sort(key=lambda x: x["id"])

    items = known_items[:400] + comm_items[:400]
    counts = {"known": len(known_items), "community": len(comm_items), "total": len(items)}
    payload = {
        "refreshed_utc": utc_now_iso(),
        "refreshed_epoch": int(time.time()),
        "counts": counts,
        "items": items,
    }
    tmp = cfg.paths.root_queue.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    tmp.replace(cfg.paths.root_queue)
    return counts


def _worker_shard_match(key: str, worker: str, worker_names: list[str]) -> bool:
    if len(worker_names) <= 1 or not worker:
        return True
    w = normalize_worker_id(worker)
    if w not in worker_names:
        return True
    idx = worker_names.index(w)
    h = int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16)
    return (h % len(worker_names)) == idx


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
    """Return top uncontested, sharded targets from warm queue with live /api/pending check."""
    w = normalize_worker_id(worker)
    if w:
        surface_unread_notices(cfg, w)

    q_path = cfg.paths.root_queue if mode == "root" else cfg.paths.tree_queue
    if not q_path.is_file():
        if mode == "root":
            refresh_root_queue(cfg)
        else:
            refresh_tree_queue(cfg, max_depth=int(cfg.data.get("discovery", {}).get("max_depth", 2)))

    if not q_path.is_file():
        return []
    data = json.loads(q_path.read_text(encoding="utf-8"))
    raw_items = data.get("items", [])

    active_locks = {a["problem"] for a in list_active_locks(cfg)}
    worker_names = cfg.worker_names

    candidates: list[dict[str, Any]] = []
    for item in raw_items:
        if mode == "tree":
            if tier != "all" and not str(item.get("tier", "")).lower().startswith(tier.lower()):
                continue
            key = str(item.get("rid", ""))
            if not unsharded and w and not _worker_shard_match(key, w, worker_names):
                continue
            for tid in item.get("targets", []):
                if tid in active_locks or find_fleet_skip(cfg, tid) or find_raced_cache(cfg, tid):
                    continue
                if find_sibling_batch_hit(cfg, tid):
                    continue
                candidates.append(
                    {
                        "target": tid,
                        "tier": item.get("tier"),
                        "depth": item.get("depth"),
                        "open_leaves": len(item.get("open_hs", [])),
                        "total_leaves": item.get("total_h"),
                        "kind": item.get("kind"),
                    }
                )
        else:
            if tier != "all" and item.get("pool") != tier:
                continue
            tid = str(item.get("id", ""))
            if not unsharded and w and not _worker_shard_match(tid, w, worker_names):
                continue
            if tid in active_locks or find_fleet_skip(cfg, tid) or find_raced_cache(cfg, tid):
                continue
            if find_sibling_batch_hit(cfg, tid):
                continue
            candidates.append(
                {
                    "target": tid,
                    "tier": f"ROOT_{str(item.get('pool', 'known')).upper()}",
                    "depth": 0,
                    "open_leaves": 1,
                    "total_leaves": 1,
                    "kind": item.get("kind"),
                }
            )
        if len(candidates) >= top * 3:
            break

    if live_pending_check and candidates:
        shortlist = candidates[: top * 2]
        paths = [f"proofs/{c['target']}.lean" for c in shortlist]
        earliest = query_pending_earliest(paths, github_handle=cfg.github_handle, timeout=6, cfg=cfg)
        handle = cfg.github_handle.lower()
        filtered: list[dict[str, Any]] = []
        for c in shortlist:
            hit = earliest.get(f"proofs/{c['target']}.lean")
            if isinstance(hit, dict) and str(hit.get("by", "")).lower() != handle:
                continue
            filtered.append(c)
            if len(filtered) >= top:
                break
        result = filtered
    else:
        result = candidates[:top]

    log_event(cfg, w or "fleet", "discover", mode=mode, returned=len(result))
    return result
