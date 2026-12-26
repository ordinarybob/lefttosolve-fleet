"""Fast upstream prerequisite staging and resource-gated inner-loop Lean compilation."""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .backend import CompileRequest, load_backend
from .claims import add_raced_cache, heartbeat_worker_locks
from .config import FleetConfig, normalize_worker_id
from .events import log_event, surface_unread_notices
from .http_util import RAW_BASE, download_file, query_pending_earliest
from .resources import CompileSlotGate, compute_budget, subprocess_priority_kwargs


def lean_mod_name(prefix: str, item_id: str) -> str:
    return prefix + re.sub(r"[^A-Za-z0-9]", "_", item_id)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _copy_if_changed(src: Path, dst: Path) -> bool:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_file() and _sha256_file(src) == _sha256_file(dst):
        return False
    shutil.copy2(src, dst)
    return True


def prerequisite_chain(target_id: str) -> tuple[str, list[str]]:
    """Return `(root_id, [ordered_reduction_ids])` for a target step or reduction."""
    cur = target_id.strip().removesuffix(".lean")
    m = re.match(r"^(.+\.R\d+)\.H\d+$", cur)
    if m:
        cur = m.group(1)
    reds: list[str] = []
    while True:
        mr = re.match(r"^(.+)\.R\d+$", cur)
        if not mr:
            break
        reds.append(cur)
        parent = mr.group(1)
        mp = re.match(r"^(.+\.R\d+)\.H\d+$", parent)
        cur = mp.group(1) if mp else parent
    reds.reverse()
    return cur, reds


def stage_target(cfg: FleetConfig, worker: str, target_id: str, *, compile_oleans: bool = True) -> int:
    """Download missing statement/reduction files via raw HTTPS and incrementally compile `.olean`s."""
    w = normalize_worker_id(worker)
    surface_unread_notices(cfg, w)
    oma = cfg.paths.worker_oma(w)
    fc = cfg.paths.worker_fc(w)
    if not oma.is_dir() or not fc.is_dir():
        print(f"ERROR: Worker '{w}' is not provisioned ({oma}). Run `lts-fleet init` first.", file=sys.stderr)
        return 2

    root_id, reds = prerequisite_chain(target_id)
    to_compile: list[tuple[str, Path, Path]] = []

    # 1. Statement file (if community/custom OMA statement; FormalConjectures targets have none)
    stmt_local = oma / "statements" / f"{root_id}.lean"
    if not stmt_local.is_file():
        root_stmt = cfg.paths.oma_root / "statements" / f"{root_id}.lean"
        if root_stmt.is_file():
            _copy_if_changed(root_stmt, stmt_local)
        elif download_file(f"{RAW_BASE}/statements/{root_id}.lean", stmt_local, cfg=cfg):
            print(f"[fetch] Materialized statements/{root_id}.lean")

    if stmt_local.is_file():
        smod = lean_mod_name("S_", root_id)
        dst_src = fc / "OMAStatements" / f"{smod}.lean"
        dst_olean = fc / ".lake" / "build" / "lib" / "lean" / "OMAStatements" / f"{smod}.olean"
        _copy_if_changed(stmt_local, dst_src)
        to_compile.append((f"OMAStatements.{smod}", dst_src, dst_olean))

        # Auto-fetch content/proposals/<root>.json for non-catalog statements (required by upstream lint.py)
        prop_local = oma / "content" / "proposals" / f"{root_id}.json"
        if not prop_local.is_file():
            root_prop = cfg.paths.oma_root / "content" / "proposals" / f"{root_id}.json"
            if root_prop.is_file():
                _copy_if_changed(root_prop, prop_local)
            else:
                cat_path = oma / "data" / "catalog.json"
                in_catalog = False
                if cat_path.is_file():
                    in_catalog = f'"{root_id}"' in cat_path.read_text(encoding="utf-8", errors="replace")
                if not in_catalog:
                    if download_file(f"{RAW_BASE}/content/proposals/{root_id}.json", prop_local, cfg=cfg):
                        print(f"[fetch] Materialized content/proposals/{root_id}.json")

    # 2. Reduction files in dependency order
    for rid in reds:
        red_local = oma / "reductions" / f"{rid}.lean"
        if not red_local.is_file():
            root_red = cfg.paths.oma_root / "reductions" / f"{rid}.lean"
            if root_red.is_file():
                _copy_if_changed(root_red, red_local)
            elif download_file(f"{RAW_BASE}/reductions/{rid}.lean", red_local, cfg=cfg):
                print(f"[fetch] Materialized reductions/{rid}.lean")
            else:
                print(f"ERROR: Could not fetch reductions/{rid}.lean", file=sys.stderr)
                return 2
        rmod = lean_mod_name("R_", rid)
        dst_src = fc / "OMAReductions" / f"{rmod}.lean"
        dst_olean = fc / ".lake" / "build" / "lib" / "lean" / "OMAReductions" / f"{rmod}.olean"
        _copy_if_changed(red_local, dst_src)
        to_compile.append((f"OMAReductions.{rmod}", dst_src, dst_olean))

    if not to_compile:
        print(f"[ok] No OMAStatements/OMAReductions prerequisites needed for {target_id}.")
        return 0
    if not compile_oleans:
        print(f"[ok] Staged {len(to_compile)} prerequisite source file(s) for {target_id}.")
        return 0

    # 3. Incrementally build missing/outdated .oleans under CompileSlotGate
    stale = [
        (lbl, src, ol)
        for lbl, src, ol in to_compile
        if not ol.is_file() or ol.stat().st_mtime < src.stat().st_mtime
    ]
    if not stale:
        print(f"[cached] All {len(to_compile)} prerequisite .olean(s) up to date for {target_id}.")
        return 0

    budget = compute_budget(cfg.aggressiveness, overrides=cfg.data.get("resources"))
    gate = CompileSlotGate(cfg, budget=budget, label=f"stage:{w}")
    gate.acquire()
    try:
        env = cfg.resolve_elan_env()
        env["LEAN_NUM_THREADS"] = str(budget.lean_threads)
        prio = subprocess_priority_kwargs(budget)
        for lbl, src, ol in stale:
            ol.parent.mkdir(parents=True, exist_ok=True)
            t0 = time.monotonic()
            print(f"[compile] {lbl}...")
            res = subprocess.run(
                [
                    "lake",
                    "env",
                    "lean",
                    "-j",
                    str(budget.lean_threads),
                    "-M",
                    str(budget.lean_memory_mb),
                    "-DautoImplicit=true",
                    "-DrelaxedAutoImplicit=true",
                    "-o",
                    str(ol),
                    str(src),
                ],
                cwd=str(fc),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=int(cfg.data.get("resources", {}).get("compile_timeout_sec", 600)),
                **prio,
            )
            elapsed = time.monotonic() - t0
            if res.returncode != 0:
                print(f"ERROR: Failed building {lbl} (exit {res.returncode} in {elapsed:.1f}s):", file=sys.stderr)
                print((res.stdout or "") + "\n" + (res.stderr or ""), file=sys.stderr)
                return res.returncode
            print(f"[ok] {lbl} built in {elapsed:.1f}s")
    finally:
        gate.release()

    log_event(cfg, w, "stage", target=target_id, built=len(stale))
    return 0


def run_upstream_lint(oma_dir: Path, target_file: Path) -> tuple[int, str]:
    """Run upstream `tools/lint.py` in ~0.3s (checks 512 KiB cap, quotes, forbidden tokens, set_option)."""
    lint_py = oma_dir / "tools" / "lint.py"
    cat_json = oma_dir / "data" / "catalog.json"
    if not lint_py.is_file():
        return 0, "(tools/lint.py not present; skipped)"
    try:
        rel = str(target_file.resolve().relative_to(oma_dir.resolve()))
    except ValueError:
        rel = str(target_file.resolve())
    args = [sys.executable, "-I", "-X", "utf8", str(lint_py), rel]
    if cat_json.is_file():
        args.append(str(cat_json))
    proc = subprocess.run(args, cwd=str(oma_dir), capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    return proc.returncode, out


def compile_lean_file(
    cfg: FleetConfig,
    worker: str,
    file_arg: str,
    *,
    max_heartbeats: int = 0,
    skip_lint: bool = False,
    ignore_race: bool = False,
) -> int:
    """Fast inner-loop lint + mid-flight race check + resource-gated Lean 4 compile."""
    w = normalize_worker_id(worker)
    surface_unread_notices(cfg, w)
    oma = cfg.paths.worker_oma(w)
    fc = cfg.paths.worker_fc(w)

    cand = Path(file_arg).expanduser()
    if cand.is_file():
        abs_file = cand.resolve()
    elif (oma / file_arg).is_file():
        abs_file = (oma / file_arg).resolve()
    elif (cfg.paths.worker_base(w) / file_arg).is_file():
        abs_file = (cfg.paths.worker_base(w) / file_arg).resolve()
    else:
        print(f"ERROR: File not found: {file_arg}", file=sys.stderr)
        return 2

    # Auto-heartbeat worker's active claim locks so active builds never stale-prune
    heartbeat_worker_locks(cfg, w)

    # Enforce lint on all production proofs/ files (ignore --skip-lint on proofs/)
    is_proof = abs_file.parent.name == "proofs" and abs_file.parent.parent.name == "open-math-agents"
    if skip_lint and is_proof:
        print("[guard] Ignoring --skip-lint on production proofs/ file (0.3s lint prevents double-submits).")
        skip_lint = False

    if not skip_lint:
        print(f"=== 1. LINT CHECK (worker={w}) ===")
        lrc, lout = run_upstream_lint(oma, abs_file)
        if lout:
            print(lout)
        if lrc != 0:
            log_event(cfg, w, "compile_lint_fail", file=abs_file.name, rc=lrc)
            print(f"LINT FAILED (exit {lrc}) — fix lint errors before compiling.")
            return lrc

    # Fast 0.3s mid-flight race guard on production proofs/
    if is_proof and not ignore_race:
        prob_id = abs_file.stem
        rel_p = f"proofs/{prob_id}.lean"
        earliest = query_pending_earliest([rel_p], github_handle=cfg.github_handle, timeout=4, cfg=cfg)
        hit = earliest.get(rel_p)
        handle = cfg.github_handle.lower()
        if isinstance(hit, dict) and str(hit.get("by", "")).lower() != handle:
            who = str(hit.get("by") or "another agent")
            pr = f"PR #{hit['pr']}" if hit.get("pr") else "site receipt"
            reason = f"mid-flight race: @{who} already filed {rel_p} ({pr})"
            add_raced_cache(cfg, prob_id, reason, permanent=False)
            log_event(cfg, w, "raced_mid_flight", problem=prob_id, by=who)
            print("=" * 72)
            print(f"RACED_MID_FLIGHT: @{who} ALREADY filed {rel_p} ({pr})!")
            print("STOP & PIVOT NOW (release claim & pick next target).")
            print("=" * 72)
            return 4

    backend = load_backend(cfg)
    print(f"=== 2. LEAN COMPILE (worker={w}, backend={backend.name}, mode={cfg.aggressiveness}) ===")
    res = backend.compile(
        CompileRequest(
            worker=w,
            file_path=abs_file,
            fc_dir=fc,
            oma_dir=oma,
            max_heartbeats=max_heartbeats,
            timeout_sec=int(cfg.data.get("resources", {}).get("compile_timeout_sec", 600)),
        )
    )
    print(
        f"EXIT={res.exit_code} ELAPSED={res.elapsed_sec:.2f}s WAIT={res.wait_sec:.2f}s "
        f"DIAGNOSTICS={len(res.diagnostics)} (backend={res.backend_name})"
    )
    if res.diagnostics:
        print("--- DIAGNOSTIC SUMMARY (first 40) ---")
        for d in res.diagnostics[:40]:
            print(d)
    if res.exit_code != 0 and res.output:
        print("--- FULL OUTPUT (first 120 lines) ---")
        for line in res.output.splitlines()[:120]:
            print(line)

    log_event(
        cfg,
        w,
        "compile",
        file=abs_file.name,
        rc=res.exit_code,
        elapsed_sec=res.elapsed_sec,
        wait_sec=res.wait_sec,
        diagnostics=len(res.diagnostics),
        backend=res.backend_name,
    )
    return res.exit_code
