"""Atomic cross-platform claim locks, fleet skip/raced registries, and collision guards."""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import FleetConfig, normalize_worker_id
from .events import log_event, surface_unread_notices, utc_now_iso
from .http_util import fetch_problem_meta, query_pending_earliest, release_desk_lease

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


@dataclass
class ClaimResult:
    ok: bool
    exit_code: int
    message: str
    lock_path: Path | None = None


def reduction_depth(problem_id: str) -> int:
    return len(re.findall(r"\.R\d+", problem_id))


def ancestor_ids(problem_id: str) -> list[str]:
    """Return [problem_id, parent, ..., root] for any step/reduction/root identifier."""
    ids = [problem_id]
    cur = problem_id
    while True:
        m = re.match(r"^(.+)\.R\d+\.H\d+$", cur)
        if not m:
            break
        cur = m.group(1)
        if cur not in ids:
            ids.append(cur)
    root = re.sub(r"\.R\d+.*$", "", problem_id)
    if root and root not in ids:
        ids.append(root)
    return ids


def parent_and_branch(problem_id: str) -> tuple[str, str] | None:
    """If problem_id is `P.Rm.Hj`, return `(P, 'Rm')`; else None."""
    m = re.match(r"^(.+)\.(R\d+)\.H\d+$", problem_id)
    if m:
        return m.group(1), m.group(2)
    return None


def is_paused(cfg: FleetConfig) -> str | None:
    for flag in (cfg.paths.project_paused_flag, cfg.paths.paused_flag):
        if flag.is_file():
            reason = flag.read_text(encoding="utf-8", errors="replace").strip() or flag.name
            return f"{flag.name}: {reason}"
    return None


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


def expand_with_twins(ids: list[str], oma_root: Path) -> list[str]:
    twins = load_twins_map(oma_root)
    expanded = list(ids)
    for pid in list(ids):
        for t in twins.get(pid, ()):
            if t not in expanded:
                expanded.append(t)
    return expanded


def find_fleet_skip(cfg: FleetConfig, problem_id: str) -> dict[str, Any] | None:
    p = cfg.paths.skip_file
    if not p.is_file():
        return None
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        prob = str(obj.get("problem", ""))
        reason = str(obj.get("reason", ""))
        if prob == problem_id:
            return obj
        if re.search(r"sorryAx_tainted|carries sorryAx|pulls sorryAx", reason) and problem_id.startswith(f"{prob}.R"):
            return obj
    return None


def add_fleet_skip(cfg: FleetConfig, problem_id: str, worker: str, reason: str) -> bool:
    """Append problem_id to claims/skip_targets.jsonl (blocking false reported_solved_elsewhere skips)."""
    reason = (reason or "").strip()
    if (
        re.search(r"reported_solved_elsewhere", reason, re.I)
        and not re.search(
            r"\b(open|false|cex|infeasible|too_hard|unprovable|oom|budget|pr|already_solved|already merged|requires|paper|zfc|independent)\b",
            reason,
            re.I,
        )
    ):
        print(
            f"[guard] NOT adding {problem_id} to skip_targets.jsonl: desk 'reported_solved_elsewhere' "
            "only blocks desk leases, NOT /api/submit or realized points. Proceed lease-free if "
            "solved=false & blocked=false, or pass a concrete mathematical reason."
        )
        return False

    if find_fleet_skip(cfg, problem_id):
        return False

    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    rec = {
        "problem": problem_id,
        "solver": normalize_worker_id(worker) or "unknown",
        "reason": reason or "marked skip",
        "ts": utc_now_iso(),
    }
    with cfg.paths.skip_file.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    return True


def find_raced_cache(cfg: FleetConfig, problem_id: str, ttl_sec: int = 5400) -> str | None:
    p = cfg.paths.raced_cache_file
    if not p.is_file():
        return None
    now = time.time()
    hit: str | None = None
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if obj.get("problem") == problem_id:
            if obj.get("permanent") is True or (now - float(obj.get("ts_epoch", 0))) <= ttl_sec:
                hit = str(obj.get("reason") or "raced")
    return hit


def add_raced_cache(cfg: FleetConfig, problem_id: str, reason: str, permanent: bool | None = None) -> None:
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    is_perm = (
        permanent
        if permanent is not None
        else bool(re.search(r"already (?:solved|merged|refuted|settled)|marked blocked", reason, re.I))
    )
    rec = {
        "problem": problem_id,
        "reason": reason,
        "ts_epoch": int(time.time()),
        "permanent": is_perm,
    }
    with cfg.paths.raced_cache_file.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(rec, separators=(",", ":")) + "\n")


def read_lock_meta(lock_path: Path) -> dict[str, Any]:
    raw = lock_path.read_text(encoding="utf-8", errors="replace").strip()
    if raw.startswith("{"):
        try:
            return json.loads(raw)
        except Exception:
            pass
    # Legacy key=val support
    out: dict[str, Any] = {}
    for tok in raw.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def list_active_locks(cfg: FleetConfig) -> list[dict[str, Any]]:
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    now = time.time()
    out: list[dict[str, Any]] = []
    for lp in sorted(cfg.paths.claims_dir.glob("*.lock")):
        if lp.name == "send.lock":
            continue
        try:
            st = lp.stat()
            meta = read_lock_meta(lp)
            out.append(
                {
                    "problem": lp.name[:-5],
                    "solver": normalize_worker_id(str(meta.get("solver", ""))),
                    "claimed_utc": meta.get("claimed_utc", ""),
                    "pid": meta.get("pid", 0),
                    "age_min": round((now - st.st_mtime) / 60.0, 1),
                    "lock_path": lp,
                }
            )
        except OSError:
            continue
    return out


def prune_stale(cfg: FleetConfig, stale_minutes: int | None = None) -> tuple[int, int]:
    """Prune stale claim locks (>stale_minutes) and expired local .oma/leases/* (>60m)."""
    mins = int(
        stale_minutes
        if stale_minutes is not None
        else cfg.data.get("overseer", {}).get("claim_stale_minutes", 60)
    )
    now = time.time()
    cutoff = now - mins * 60.0
    pruned_locks = 0
    if cfg.paths.claims_dir.is_dir():
        for lp in cfg.paths.claims_dir.glob("*.lock"):
            if lp.name == "send.lock":
                continue
            try:
                if lp.stat().st_mtime < cutoff:
                    lp.unlink(missing_ok=True)
                    pruned_locks += 1
            except OSError:
                pass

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


def find_sibling_batch_hit(cfg: FleetConfig, problem_id: str) -> str | None:
    """Check all sibling worker batches (.oma/batch/*.tsv) and submitter handoff queues."""
    check_ids = ancestor_ids(problem_id)
    proof_paths = {f"proofs/{cid}.lean" for cid in check_ids}
    red_pat = re.compile(
        r"(?:^|\t)reductions/(?:" + "|".join(re.escape(c) for c in check_ids) + r")\.R\d+\.lean(?:\t|$)",
        re.I,
    )

    for oma_repo in cfg.paths.all_oma_repos():
        bdir = oma_repo / ".oma" / "batch"
        who = oma_repo.parent.name
        for bf in ("queue.tsv", "sending.tsv", "sent.tsv", "site.tsv"):
            fp = bdir / bf
            if not fp.is_file():
                continue
            try:
                txt = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for pp in proof_paths:
                if pp in txt:
                    return f"{who} ({bf}: {pp})"
            if red_pat.search(txt):
                return f"{who} ({bf}: atomic reduction)"

    for sub_name, hdir in (
        ("pending", cfg.paths.handoff_pending),
        ("processing", cfg.paths.handoff_processing),
        ("done", cfg.paths.handoff_done),
    ):
        if not hdir.is_dir():
            continue
        for cid in check_ids:
            for hit in hdir.glob(f"*_{cid}.json"):
                if cid == problem_id:
                    return f"submitter (handoff/{sub_name}: {hit.name})"
                return f"submitter (handoff/{sub_name} ancestor {cid})"
    return None


def check_local_upstream_merged(cfg: FleetConfig, problem_id: str) -> str | None:
    """Instant (0.05s, zero-network) check against local `git ls-tree upstream/main` + twins.json."""
    oma_root = cfg.paths.oma_root
    if not (oma_root / ".git").exists():
        return None
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    check_ids = expand_with_twins(ancestor_ids(problem_id), oma_root)
    paths = [f"proofs/{cid}.lean" for cid in check_ids]
    try:
        res = subprocess.run(
            [git_bin, "-C", str(oma_root), "ls-tree", "--name-only", "upstream/main", "--", *paths],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode == 0:
            hits = [line.strip() for line in res.stdout.splitlines() if line.strip()]
            if hits:
                first = hits[0]
                if first == f"proofs/{problem_id}.lean":
                    return f"already merged on local upstream/main ({first})"
                return f"ancestor/twin already merged on local upstream/main ({first})"
    except Exception:
        pass
    return None


def check_remote_taken(cfg: FleetConfig, problem_id: str) -> str | None:
    """Check local upstream/main, raced cache, live /api/pending?view=earliest, and /api/problems."""
    local_hit = check_local_upstream_merged(cfg, problem_id)
    if local_hit:
        return local_hit

    cached = find_raced_cache(cfg, problem_id)
    if cached:
        return f"cached race ({cached})"

    check_ids = expand_with_twins(ancestor_ids(problem_id), cfg.paths.oma_root)
    rel_paths = [f"proofs/{cid}.lean" for cid in check_ids]
    earliest = query_pending_earliest(rel_paths, github_handle=cfg.github_handle, timeout=8, cfg=cfg)
    handle = cfg.github_handle.lower()
    for rp in rel_paths:
        hit = earliest.get(rp)
        if isinstance(hit, dict):
            who = str(hit.get("by") or "another agent")
            if handle and who.lower() == handle:
                continue
            pr = f"PR #{hit['pr']}" if hit.get("pr") else "site receipt"
            reason = f"@{who} already has {rp} pending ({pr})"
            add_raced_cache(cfg, problem_id, reason, permanent=False)
            return reason

    meta = fetch_problem_meta(problem_id, timeout=6, cfg=cfg)
    if meta:
        if meta.get("solved") is True:
            reason = "already solved on lefttosolve.com"
            add_raced_cache(cfg, problem_id, reason, permanent=True)
            return reason
        if meta.get("refuted") is True:
            reason = "already refuted on lefttosolve.com"
            add_raced_cache(cfg, problem_id, reason, permanent=True)
            return reason
        if meta.get("blocked") is True:
            reason = "marked blocked on lefttosolve.com"
            add_raced_cache(cfg, problem_id, reason, permanent=True)
            return reason
    return None


def _release_worker_desk_lease(cfg: FleetConfig, worker: str, problem_id: str, reason: str = "") -> None:
    w_oma = cfg.paths.worker_oma(worker)
    lease_path = w_oma / ".oma" / "leases" / problem_id
    if not lease_path.is_file():
        return
    try:
        age_min = (time.time() - lease_path.stat().st_mtime) / 60.0
        tok = lease_path.read_text(encoding="utf-8", errors="replace").strip()
        if tok and age_min < 20.0 and not find_sibling_batch_hit(cfg, problem_id):
            oma_reason = "other"
            if re.search(r"false|cex|counterexample|mis-?stated|sorryAx", reason, re.I):
                oma_reason = "statement_seems_false"
            elif re.search(r"time|budget|timeout|oom|infeasible|too_hard|open", reason, re.I):
                oma_reason = "too_hard"
            release_desk_lease(tok, reason=oma_reason, cfg=cfg)
    finally:
        lease_path.unlink(missing_ok=True)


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
    """Atomically acquire a workspace-wide claim lock with full safety & anti-collision checks."""
    cfg.paths.ensure_runtime_dirs()
    w = normalize_worker_id(worker)
    pid = problem_id.strip().removesuffix(".lean")
    surface_unread_notices(cfg, w)

    # 1. Pause flag check
    pause_msg = is_paused(cfg)
    if pause_msg:
        return ClaimResult(False, RC_PAUSED, f"PAUSED: {pause_msg}. Do not claim new work while paused.")

    prune_stale(cfg)

    # 2. Fleet skip list
    if not force_skip:
        skip_hit = find_fleet_skip(cfg, pid)
        if skip_hit:
            return ClaimResult(
                False,
                RC_SKIP_LISTED,
                f"SKIP_LISTED: {pid} was marked infeasible/skipped by {skip_hit.get('solver')}: {skip_hit.get('reason')} "
                "(pass --force-skip only with a concrete new approach).",
            )

    # 3. Depth spam & famous unsolved conjecture gates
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

    # 4. Active locks: max-1 per worker + parallel-reduction self-competition guard
    active = list_active_locks(cfg)
    my_locks = [a for a in active if a["solver"] == w and a["problem"] != pid]
    max_claims = 2 if allow_overlap else 1
    if len(my_locks) >= max_claims:
        held = ", ".join(a["problem"] for a in my_locks)
        return ClaimResult(
            False,
            RC_MAX_CLAIMS,
            f"MAX_CLAIMS: worker '{w}' already holds {held}. Release it first or pass --allow-overlap.",
        )

    pb = parent_and_branch(pid)
    if pb:
        my_parent, my_branch = pb
        for a in active:
            if a["solver"] == w:
                continue
            other_pb = parent_and_branch(a["problem"])
            if other_pb and other_pb[0] == my_parent and other_pb[1] != my_branch:
                return ClaimResult(
                    False,
                    RC_PARALLEL_SIBLING,
                    f"PARALLEL_SIBLING_CLAIM: worker '{a['solver']}' already holds {a['problem']} "
                    f"on parallel branch {other_pb[1]} of {my_parent}. Collaborate on {other_pb[1]} instead of competing!",
                )

    # 5. Pre-lock sibling batch/handoff check
    sib_hit = find_sibling_batch_hit(cfg, pid)
    if sib_hit:
        return ClaimResult(False, RC_SIBLING_DUPLICATE, f"SIBLING_DUPLICATE: {pid} already in {sib_hit}.")

    # 6. Remote / local upstream/main check
    if not skip_remote_check:
        taken = check_remote_taken(cfg, pid)
        if taken:
            return ClaimResult(False, RC_ALREADY_TAKEN_REMOTE, f"ALREADY_TAKEN: {pid} — {taken}.")

    # 7. Atomic OS-level O_CREAT | O_EXCL lock acquisition
    lock_path = cfg.paths.claims_dir / f"{pid}.lock"
    payload = json.dumps(
        {
            "problem": pid,
            "solver": w,
            "claimed_utc": utc_now_iso(),
            "pid": os.getpid(),
        },
        separators=(",", ":"),
    ) + "\n"

    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
    except FileExistsError:
        meta = read_lock_meta(lock_path) if lock_path.is_file() else {}
        owner = normalize_worker_id(str(meta.get("solver", "")))
        if owner == w:
            os.utime(lock_path, None)
            log_event(cfg, w, "claim_renew", problem=pid)
            return ClaimResult(True, RC_OK, f"RENEWED: {pid} (already held by worker '{w}')", lock_path)
        return ClaimResult(
            False,
            RC_ALREADY_CLAIMED,
            f"ALREADY_CLAIMED: {pid} is locked by worker '{owner or 'unknown'}'. Pick another target.",
        )

    # 8. Post-CreateNew TOCTOU double-check against sibling batch/handoff races
    sib_after = find_sibling_batch_hit(cfg, pid)
    if sib_after:
        lock_path.unlink(missing_ok=True)
        return ClaimResult(False, RC_SIBLING_DUPLICATE, f"SIBLING_DUPLICATE (TOCTOU guard): {pid} in {sib_after}.")

    log_event(cfg, w, "claim", problem=pid, depth=depth)
    return ClaimResult(True, RC_OK, f"CLAIMED: {pid} by worker '{w}' (depth={depth})", lock_path)


def renew_problem(cfg: FleetConfig, worker: str, problem_id: str) -> ClaimResult:
    w = normalize_worker_id(worker)
    pid = problem_id.strip().removesuffix(".lean")
    lock_path = cfg.paths.claims_dir / f"{pid}.lock"
    if not lock_path.is_file():
        return ClaimResult(False, 1, f"NOT_FOUND: no active lock for {pid}")
    os.utime(lock_path, None)
    log_event(cfg, w, "claim_renew", problem=pid)
    return ClaimResult(True, RC_OK, f"RENEWED: {pid} by worker '{w}'", lock_path)


def heartbeat_worker_locks(cfg: FleetConfig, worker: str) -> int:
    """Refresh mtime on every active lock held by `worker` (called automatically during compile)."""
    w = normalize_worker_id(worker)
    touched = 0
    for item in list_active_locks(cfg):
        if item["solver"] == w:
            try:
                os.utime(item["lock_path"], None)
                touched += 1
            except OSError:
                pass
    return touched


def release_problem(cfg: FleetConfig, worker: str, problem_id: str, reason: str = "") -> ClaimResult:
    w = normalize_worker_id(worker)
    pid = problem_id.strip().removesuffix(".lean")
    lock_path = cfg.paths.claims_dir / f"{pid}.lock"
    removed = False
    if lock_path.is_file():
        lock_path.unlink(missing_ok=True)
        removed = True
    _release_worker_desk_lease(cfg, w, pid, reason=reason)
    if reason:
        add_fleet_skip(cfg, pid, w, reason)
    log_event(cfg, w, "claim_release", problem=pid, reason=reason)
    msg = f"RELEASED: {pid} (worker '{w}')" if removed else f"RELEASED (no lock existed): {pid}"
    if reason:
        msg += f" [logged skip: {reason}]"
    return ClaimResult(True, RC_OK, msg)
