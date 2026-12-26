"""Central shallow-tree & direct-root queue refresher and O(1) sharded worker dispatcher.

Eliminates decentralized discovery shopping and zero-realized-point traps without ever running
`git log -- <path>`, `git show`, or `git ls-tree -l` on partial clones:
  - Coordinates blobless upstream fetches under `claims/send.lock` and reads newest `refs/oma/*` / `upstream/main`
  - Uses O(1) bulk snapshot indices for skips, raced cache, twins, and sibling batches
  - Filters out skipped, raced, merged-twin, and already-done items BEFORE capping queue slices.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .claims import (
    ancestor_ids,
    check_live_race_status,
    clean_problem_id,
    expand_with_twins,
    extract_handoff_problem_ids,
    find_fleet_skip,
    find_raced_cache,
    find_sibling_batch_hit,
    is_filtered_target_name,
    is_paused,
    list_active_locks,
    load_raced_index,
    load_sibling_batch_index,
    load_skip_index,
    load_twins_map,
    parse_batch_tsv_entries,
    reduction_depth,
    resolve_newest_upstream_ref,
    resolve_upstream_sha,
)
from .config import FleetConfig, atomic_write_text, normalize_worker_id
from .events import log_event, surface_unread_notices, utc_now_iso
from .http_util import RAW_BASE, download_file
from .lean_ops import strip_lean_comments

OPEN_CONJ_DOC_RE = re.compile(
    r"goldbach|bateman[-\s]horn|dickson'?s conjecture|riemann hypothesis|assuming grh|\bgrh\b|"
    r"twin prime conjecture|collatz|bunyakovsky|artin'?s conjecture|\babc conjecture\b|"
    r"polignac'?s conjecture|millennium prize|still an open problem|infinite under standard conjectures|"
    r"conjecture:\s*(?:this\s+)?sequence (?:is infinite|has infinitely many terms)|"
    r"not known whether this sequence is infinite",
    re.I,
)
_HYP_DEF_RE = re.compile(r"^def\s+(H[1-4])\s*:\s*Prop\s*:=", re.M)
_ERDOS_SOLVED_RE = re.compile(r"^(?:proved|disproved|solved)\b", re.I)
_ERDOS_UNPROVABLE_RE = re.compile(r"not\s+provable|not\s+disprovable|independent", re.I)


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
                # Mirror upstream tools/lint.py:139-142 erdosState promotion for non-variants
                if kind == "open" and ".variants." not in pid and _ERDOS_SOLVED_RE.search(erdos_state):
                    rec["kind"] = "known"
                out[pid] = rec
        except Exception:
            pass
    return out


def _load_settled_known_ids(oma_root: Path) -> set[str]:
    """Load maintainer-verified settled-elsewhere problem IDs from `data/settled_elsewhere.json` and dir."""
    known: set[str] = set()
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
                    known.update(str(k) for k in entries.keys())
                elif isinstance(entries, list):
                    for item in entries:
                        if isinstance(item, str):
                            known.add(item)
                        elif isinstance(item, dict) and item.get("id"):
                            known.add(str(item["id"]))
                else:
                    for k in raw.keys():
                        if k not in ("about", "entries", "meta", "updated", "description"):
                            known.add(str(k))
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
    """Return problem IDs already accepted/queued by this fleet (ignoring rejected site.tsv rows)."""
    ours: set[str] = set()
    for oma_repo in cfg.paths.all_oma_repos():
        bdir = oma_repo / ".oma" / "batch"
        for bf in ("queue.tsv", "sending.tsv", "sent.tsv", "site.tsv"):
            fp = bdir / bf
            rels, _ = parse_batch_tsv_entries(fp, is_site_tsv=(bf == "site.tsv"))
            for rp in rels:
                if rp.startswith("proofs/") and rp.endswith(".lean"):
                    ours.add(rp[len("proofs/") : -5])
    if cfg.paths.handoff_done_index.is_file():
        try:
            for line in cfg.paths.handoff_done_index.read_text(encoding="utf-8", errors="replace").splitlines():
                pid = clean_problem_id(line)
                if pid:
                    ours.add(pid)
        except OSError:
            pass
    for hdir in (cfg.paths.handoff_pending, cfg.paths.handoff_processing, cfg.paths.handoff_done):
        if not hdir.is_dir():
            continue
        for jf in hdir.glob("*.json"):
            for pid in extract_handoff_problem_ids(jf):
                ours.add(pid)
    return ours


def _count_hypotheses_in_file(path: Path) -> list[str]:
    """Extract contiguous top-level `def H1..Hk : Prop :=` (2 <= k <= 4) after stripping Lean comments."""
    if not path.is_file():
        return []
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    stripped = strip_lean_comments(raw)
    found = sorted(set(_HYP_DEF_RE.findall(stripped)), key=lambda s: int(s[1:]))
    if not found:
        return []
    # Validate contiguous H1..Hk (matching upstream lint.py)
    expected = [f"H{i}" for i in range(1, len(found) + 1)]
    if found == expected and 2 <= len(found) <= 4:
        return found
    return found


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
        except Exception:
            pass
        finally:
            _release_send_lock(cfg, tok)
    return resolve_upstream_sha(oma_root, git_bin=git_bin)


def _any_lineage_in_set(pid: str, target_set: set[str], twins_map: dict[str, set[str]], oma_root: Path) -> bool:
    for cid in expand_with_twins(ancestor_ids(pid), oma_root, twins_map=twins_map):
        if cid in target_set:
            return True
    return False


def refresh_queues_coordinated(
    cfg: FleetConfig,
    *,
    kinds: tuple[str, ...] = ("tree", "root"),
    max_depth: int = 2,
    ours_done_override: frozenset[str] | None = None,
    fetch_upstream: bool = True,
) -> tuple[dict[str, int], dict[str, int]]:
    """Build tree and/or root queues sharing one upstream snapshot and skipping redundant work when unchanged."""
    cfg.paths.ensure_runtime_dirs()
    oma_root = cfg.paths.oma_root
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"

    block_depth = int(cfg.data.get("discovery", {}).get("block_depth_gte", 4))
    eff_max_depth = min(max_depth, max(0, block_depth - 1))

    if fetch_upstream:
        _sync_upstream_and_metadata(cfg)

    ref = resolve_newest_upstream_ref(oma_root, git_bin=git_bin)
    proofs_set = set(_git_ls_tree_names(oma_root, "proofs", git_bin=git_bin, ref=ref))
    catalog = _load_catalog_sources(oma_root)
    settled_known = _load_settled_known_ids(oma_root)
    twins_map = load_twins_map(oma_root)
    ours_done = set(ours_done_override) if ours_done_override is not None else _ours_done_problems(cfg)
    skip_idx = load_skip_index(cfg)
    raced_idx = load_raced_index(cfg)

    tree_counts: dict[str, int] = {}
    root_counts: dict[str, int] = {}

    if "tree" in kinds:
        tree_counts = _build_tree_queue(
            cfg,
            eff_max_depth,
            git_bin,
            ref,
            proofs_set,
            catalog,
            settled_known,
            twins_map,
            ours_done,
            skip_idx,
            raced_idx,
        )
    if "root" in kinds:
        root_counts = _build_root_queue(
            cfg,
            git_bin,
            ref,
            proofs_set,
            catalog,
            settled_known,
            twins_map,
            ours_done,
            skip_idx,
            raced_idx,
        )
    return tree_counts, root_counts


def _build_tree_queue(
    cfg: FleetConfig,
    max_depth: int,
    git_bin: str,
    ref: str,
    proofs_set: set[str],
    catalog: dict[str, dict[str, Any]],
    settled_known: set[str],
    twins_map: dict[str, set[str]],
    ours_done: set[str],
    skip_idx: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]],
    raced_idx: dict[str, str],
) -> dict[str, int]:
    oma_root = cfg.paths.oma_root
    reds = _git_ls_tree_names(oma_root, "reductions", git_bin=git_bin, ref=ref)

    red_proofs: dict[str, set[str]] = {}
    for p in proofs_set:
        m = re.match(r"^(.+\.R\d+)\.(H\d+)$", p)
        if m:
            red_proofs.setdefault(m.group(1), set()).add(m.group(2))

    # Read local reduction files from oma_root first (avoid re-globbing all N+M worktrees!)
    local_red_paths: dict[str, Path] = {}
    rdir = oma_root / "reductions"
    if rdir.is_dir():
        for lf in rdir.glob("*.lean"):
            local_red_paths[lf.stem] = lf

    items: list[dict[str, Any]] = []
    counts = {"P0_own_partial": 0, "P1_curated_catalog": 0, "P2_fresh_sweep": 0, "P3_untouched_gems": 0}
    lazy_fetches = 0

    for rid in reds:
        depth = reduction_depth(rid)
        if depth > max_depth:
            continue
        root = re.sub(r"\.R\d+.*$", "", rid)
        if is_filtered_target_name(rid) or _any_lineage_in_set(rid, proofs_set, twins_map, oma_root):
            continue

        # Determine hypothesis list accurately; lazily materialize up to 25 new unmaterialized reductions per cycle
        proved_hs = red_proofs.get(rid, set())
        if rid in local_red_paths:
            hs = _count_hypotheses_in_file(local_red_paths[rid])
        else:
            hs = []
            if lazy_fetches < 25 and (oma_root / ".git").exists():
                dst_r = oma_root / "reductions" / f"{rid}.lean"
                if download_file(f"{RAW_BASE}/reductions/{rid}.lean", dst_r, timeout=5, cfg=cfg):
                    lazy_fetches += 1
                    local_red_paths[rid] = dst_r
                    hs = _count_hypotheses_in_file(dst_r)
            if not hs:
                # Never falsely mark a 3- or 4-hypothesis reduction closed when unmaterialized!
                max_seen = max([int(h[1:]) for h in proved_hs], default=2)
                hs = [f"H{i}" for i in range(1, max(2, max_seen) + 1)]
        if not hs:
            continue

        ours_hs = {h for h in hs if f"{rid}.{h}" in ours_done}
        done_hs = proved_hs | ours_hs
        open_hs = [
            h
            for h in hs
            if h not in done_hs
            and not find_fleet_skip(cfg, f"{rid}.{h}", skip_index=skip_idx, twins_map=twins_map)
            and not find_raced_cache(cfg, f"{rid}.{h}", raced_index=raced_idx, twins_map=twins_map)
        ]
        if not open_hs:
            continue

        cat_entry = catalog.get(root, {})
        kind = str(cat_entry.get("kind") or ("settled_known" if root in settled_known else "community"))
        erdos_state = str(cat_entry.get("erdosState") or "")
        if _ERDOS_UNPROVABLE_RE.search(erdos_state):
            continue
        is_known = kind in ("known", "warmup", "settled_known")

        if ours_hs:
            tier, prio = "P0_own_partial", 0
        elif is_known:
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

    items.sort(key=lambda x: (x["priority"], len(x["open_hs"]), x["depth"], x["rid"]))

    payload = {
        "refreshed_utc": utc_now_iso(),
        "refreshed_epoch": int(time.time()),
        "max_depth": max_depth,
        "counts": {**counts, "total": len(items)},
        "items": items[:1500],
    }
    atomic_write_text(cfg.paths.tree_queue, json.dumps(payload, indent=2) + "\n")
    return payload["counts"]


def _build_root_queue(
    cfg: FleetConfig,
    git_bin: str,
    ref: str,
    proofs_set: set[str],
    catalog: dict[str, dict[str, Any]],
    settled_known: set[str],
    twins_map: dict[str, set[str]],
    ours_done: set[str],
    skip_idx: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]],
    raced_idx: dict[str, str],
) -> dict[str, int]:
    oma_root = cfg.paths.oma_root
    stmts_set = set(_git_ls_tree_names(oma_root, "statements", git_bin=git_bin, ref=ref))

    known_items: list[dict[str, Any]] = []
    comm_items: list[dict[str, Any]] = []

    def _excluded(pid: str) -> bool:
        if pid in ours_done or is_filtered_target_name(pid):
            return True
        if _any_lineage_in_set(pid, proofs_set, twins_map, oma_root):
            return True
        if find_fleet_skip(cfg, pid, skip_index=skip_idx, twins_map=twins_map):
            return True
        if find_raced_cache(cfg, pid, raced_index=raced_idx, twins_map=twins_map):
            return True
        return False

    for pid, entry in catalog.items():
        if _excluded(pid):
            continue
        kind = str(entry.get("kind") or "")
        erdos_state = str(entry.get("erdosState") or "")
        if _ERDOS_UNPROVABLE_RE.search(erdos_state):
            continue
        if kind in ("known", "warmup") or pid in settled_known:
            diff = int(entry.get("difficulty") or 50)
            known_items.append({"id": pid, "pool": "known", "kind": kind or "settled_known", "difficulty": diff})

    for sid in sorted(stmts_set):
        if sid in catalog or _excluded(sid):
            continue
        sp = oma_root / "statements" / f"{sid}.lean"
        if sp.is_file():
            try:
                txt = sp.read_text(encoding="utf-8", errors="replace")
                if OPEN_CONJ_DOC_RE.search(txt):
                    continue
            except OSError:
                pass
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
    """Return top uncontested, sharded targets using O(1) snapshot indices and advancing past contested heads."""
    from .backend import QueueRefreshRequest, load_backend

    w = normalize_worker_id(worker) if worker else ""
    if w:
        surface_unread_notices(cfg, w)

    # Respect pause flags cleanly (D1.18)
    pause_msg = is_paused(cfg)
    if pause_msg:
        print(f"PAUSED: {pause_msg}. Not dispensing new targets while paused.", file=sys.stderr)
        return []

    # Surface worker's own pre-crash active claim lock so restarted solvers resume/release cleanly (X1.13)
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

    q_path = cfg.paths.root_queue if mode == "root" else cfg.paths.tree_queue

    def _load_or_rebuild() -> dict[str, Any] | None:
        if q_path.is_file():
            try:
                return json.loads(q_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        # Route cache-miss/corruption refresh through ComputeBackend (B1.28, X1.10)
        backend = load_backend(cfg)
        backend.refresh_queues(
            QueueRefreshRequest(
                kinds=("root" if mode == "root" else "tree",),
                max_depth=int(cfg.data.get("discovery", {}).get("max_depth", 2)),
                ours_done=frozenset(_ours_done_problems(cfg)),
            )
        )
        if q_path.is_file():
            try:
                return json.loads(q_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return None
        return None

    data = _load_or_rebuild()
    if not data:
        return []
    raw_items = data.get("items", [])

    # Single O(1) bulk snapshot read before iterating candidates (C1.25)
    active_locks = {a["problem"] for a in active_list}
    twins_map = load_twins_map(cfg.paths.oma_root)
    skip_idx = load_skip_index(cfg)
    raced_idx = load_raced_index(cfg)
    batch_idx = load_sibling_batch_index(cfg)
    worker_names = cfg.worker_names

    candidates: list[dict[str, Any]] = []
    max_scan = max(top * 6, 60)
    for item in raw_items:
        if mode == "tree":
            if tier != "all" and not str(item.get("tier", "")).lower().startswith(tier.lower()):
                continue
            key = str(item.get("rid", ""))
            if not unsharded and w and not _worker_shard_match(key, w, worker_names):
                continue
            for tid in item.get("targets", []):
                if tid in active_locks:
                    continue
                if find_fleet_skip(cfg, tid, skip_index=skip_idx, twins_map=twins_map):
                    continue
                if find_raced_cache(cfg, tid, raced_index=raced_idx, twins_map=twins_map):
                    continue
                if find_sibling_batch_hit(cfg, tid, batch_index=batch_idx, twins_map=twins_map):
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
            if tid in active_locks:
                continue
            if find_fleet_skip(cfg, tid, skip_index=skip_idx, twins_map=twins_map):
                continue
            if find_raced_cache(cfg, tid, raced_index=raced_idx, twins_map=twins_map):
                continue
            if find_sibling_batch_hit(cfg, tid, batch_index=batch_idx, twins_map=twins_map):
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
        if len(candidates) >= max_scan:
            break

    # Advance through candidate chunks on live pending checks, caching hits so contested heads don't starve discovery (C1.26)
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

    log_event(cfg, w or "fleet", "discover", mode=mode, returned=len(result))
    return result
