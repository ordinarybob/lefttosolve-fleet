"""Non-blocking proof handoff, resilient background submitter daemon, and atomic multi-file submit."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .backend import VerifyRequest, load_backend
from .claims import (
    ancestor_ids,
    check_local_upstream_merged,
    release_problem,
)
from .config import FleetConfig, normalize_worker_id, worker_dir_name
from .events import log_event, surface_unread_notices, utc_now_iso
from .http_util import query_pending_earliest
from .lean_ops import lean_mod_name, prerequisite_chain, run_upstream_lint


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_batch_tsv_crlf(batch_dir: Path) -> list[str]:
    """Normalize CRLF -> LF in `.oma/batch/{sending,queue}.tsv`.

    Prevents Windows Python inside Git Bash `oma.sh` from wedging `batch_read` on `b"\\r" in row`
    after transient send retries.
    """
    normalized: list[str] = []
    for name in ("sending.tsv", "queue.tsv"):
        bp = batch_dir / name
        if not bp.is_file():
            continue
        raw = bp.read_bytes()
        if b"\r" in raw:
            clean = raw.replace(b"\r\n", b"\n").replace(b"\r", b"")
            tmp = batch_dir / f".{name}.{os.getpid()}.tmp"
            tmp.write_bytes(clean)
            tmp.replace(bp)
            normalized.append(name)
    return normalized


def _count_tsv_rows(path: Path) -> int:
    if not path.is_file():
        return 0
    return sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())


def _copy_prebuilt_module(src_fc: Path, dst_fc: Path, lib: str, mod: str) -> None:
    dst_ol = dst_fc / ".lake" / "build" / "lib" / "lean" / lib / f"{mod}.olean"
    if dst_ol.is_file():
        return
    src_ol = src_fc / ".lake" / "build" / "lib" / "lean" / lib / f"{mod}.olean"
    src_lean = src_fc / lib / f"{mod}.lean"
    if not src_ol.is_file() or not src_lean.is_file():
        return
    (dst_fc / lib).mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_lean, dst_fc / lib / f"{mod}.lean")
    for rel in (Path(".lake/build/lib/lean") / lib, Path(".lake/build/ir") / lib):
        sdir = src_fc / rel
        ddir = dst_fc / rel
        if sdir.is_dir():
            ddir.mkdir(parents=True, exist_ok=True)
            for f in sdir.glob(f"{mod}.*"):
                if f.is_file() and not (ddir / f.name).exists():
                    try:
                        shutil.copy2(f, ddir / f.name)
                    except OSError:
                        pass


def _sync_prereqs_to_submitters(cfg: FleetConfig, worker: str, problem_id: str) -> None:
    w_oma = cfg.paths.worker_oma(worker)
    w_fc = cfg.paths.worker_fc(worker)
    sub_dirs = sorted(
        p for p in cfg.paths.workers_dir.glob("submitter*") if p.is_dir() and (p / "open-math-agents").is_dir()
    )
    if not sub_dirs:
        return
    root_id, reds = prerequisite_chain(problem_id)

    for st in sub_dirs:
        t_oma = st / "open-math-agents"
        t_fc = st / "formal-conjectures"
        for rid in reds:
            src_r = w_oma / "reductions" / f"{rid}.lean"
            dst_r = t_oma / "reductions" / f"{rid}.lean"
            if src_r.is_file() and not dst_r.is_file():
                dst_r.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_r, dst_r)
            _copy_prebuilt_module(w_fc, t_fc, "OMAReductions", lean_mod_name("R_", rid))

        src_s = w_oma / "statements" / f"{root_id}.lean"
        dst_s = t_oma / "statements" / f"{root_id}.lean"
        if src_s.is_file() and not dst_s.is_file():
            dst_s.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_s, dst_s)
        _copy_prebuilt_module(w_fc, t_fc, "OMAStatements", lean_mod_name("S_", root_id))

        for cand_prop in (
            w_oma / "content" / "proposals" / f"{root_id}.json",
            cfg.paths.oma_root / "content" / "proposals" / f"{root_id}.json",
        ):
            if cand_prop.is_file():
                dst_p = t_oma / "content" / "proposals" / f"{root_id}.json"
                if not dst_p.is_file():
                    dst_p.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(cand_prop, dst_p)
                break


def handoff_proof(cfg: FleetConfig, worker: str, problem_id: str, *, allow_shorter: bool = False) -> int:
    """Instant (<1s) non-blocking proof handoff to the background submitter daemon."""
    cfg.paths.ensure_runtime_dirs()
    w = normalize_worker_id(worker)
    w_dir = worker_dir_name(w)
    pid = problem_id.strip().removesuffix(".lean")
    surface_unread_notices(cfg, w)

    w_oma = cfg.paths.worker_oma(w)
    src_proof = w_oma / "proofs" / f"{pid}.lean"
    if not src_proof.is_file():
        print(f"ERROR: Proof file not found: {src_proof}", file=sys.stderr)
        return 2

    # 1. Local upstream/main guard (0.05s)
    if not allow_shorter:
        merged = check_local_upstream_merged(cfg, pid)
        if merged:
            release_problem(cfg, w, pid)
            print(f"HANDOFF_REFUSED: {pid} — {merged}. Pass --allow-shorter only for shorter replacements.")
            return 4

        # 2. Sibling handoff dedup guard (0.02s)
        for sub_name, hdir in (
            ("pending", cfg.paths.handoff_pending),
            ("processing", cfg.paths.handoff_processing),
            ("done", cfg.paths.handoff_done),
        ):
            for dup in hdir.glob(f"*_{pid}.json"):
                release_problem(cfg, w, pid)
                print(f"HANDOFF_REFUSED: {pid} is ALREADY in handoff/{sub_name} ({dup.name}).")
                return 3

    # 3. 0.3s upstream lint.py gate
    lrc, lout = run_upstream_lint(w_oma, src_proof)
    if lrc != 0:
        if lout:
            print(lout)
        print(f"HANDOFF_REFUSED: tools/lint.py failed for {pid} (exit {lrc}). Fix lint errors first.")
        return lrc

    # 4. Sync prerequisites & prebuilt .oleans to submitter worktrees
    _sync_prereqs_to_submitters(cfg, w, pid)

    # 5. Stage atomic handoff bundle (.lean first, then .json.tmp -> .json)
    epoch = int(time.time())
    tag = f"{epoch}_{w_dir}_{pid}"
    dst_stage = cfg.paths.handoff_pending / f"{tag}.lean"
    shutil.copy2(src_proof, dst_stage)

    lease_file = w_oma / ".oma" / "leases" / pid
    lease_uuid = ""
    if lease_file.is_file():
        lease_uuid = lease_file.read_text(encoding="utf-8", errors="replace").strip()
        lease_file.unlink(missing_ok=True)

    sha = _sha256_file(src_proof)
    meta = {
        "problem": pid,
        "worker": w_dir,
        "solver": w,
        "handoff_utc": utc_now_iso(),
        "sha256": sha,
        "proof_bytes": src_proof.stat().st_size,
        "lease": lease_uuid,
        "proof_stage": str(dst_stage),
    }
    tmp_json = cfg.paths.handoff_pending / f"{tag}.json.tmp"
    final_json = cfg.paths.handoff_pending / f"{tag}.json"
    tmp_json.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n")
    tmp_json.replace(final_json)

    # 6. Release local claim lock (handoff directory now prevents duplicate claims)
    release_problem(cfg, w, pid)

    hb = cfg.paths.handoff_dir / "daemon_submitter.heartbeat"
    daemon_status = "daemon=offline (start `lts-fleet submitter`)"
    if hb.is_file():
        age = time.time() - hb.stat().st_mtime
        if age < 600:
            daemon_status = f"daemon=ONLINE (hb {age:.0f}s ago)"

    log_event(cfg, w, "handoff", problem=pid, sha256=sha[:12], bytes=meta["proof_bytes"])
    print(f"HANDED_OFF: {pid} (sha256={sha[:12]}..., {meta['proof_bytes']} B) -> submitter [{daemon_status}]")
    print("Move immediately to your next target!")
    return 0


def _append_result(cfg: FleetConfig, obj: dict[str, Any]) -> None:
    cfg.paths.handoff_results.parent.mkdir(parents=True, exist_ok=True)
    with cfg.paths.handoff_results.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(obj, separators=(",", ":")) + "\n")


def _acquire_send_lock(cfg: FleetConfig, sub_name: str, stale_sec: int = 300) -> bool:
    sl = cfg.paths.send_lock
    if sl.is_file():
        try:
            if (time.time() - sl.stat().st_mtime) > stale_sec:
                sl.unlink(missing_ok=True)
        except OSError:
            pass
    try:
        fd = os.open(str(sl), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            os.write(fd, f"sub={sub_name} pid={os.getpid()} ts={utc_now_iso()}\n".encode("utf-8"))
        finally:
            os.close(fd)
        return True
    except FileExistsError:
        return False


def _run_oma_send(cfg: FleetConfig, sub_oma: Path, sub_fc: Path, watchdog_sec: int) -> tuple[int, str]:
    bash = cfg.resolve_bash()
    if not bash:
        return 127, "ERROR: bash not found for oma.sh send"
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    batch_dir = sub_oma / ".oma" / "batch"
    normalize_batch_tsv_crlf(batch_dir)

    # Shallow pre-sync of upstream ref so oma.sh send transfers 0 blobs
    subprocess.run(
        [
            git_bin,
            "-C",
            str(sub_oma),
            "fetch",
            "--depth",
            "1",
            "--filter=blob:none",
            "--no-tags",
            "upstream",
            "+refs/heads/main:refs/remotes/upstream/main",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    env = cfg.resolve_elan_env()
    env["OMA_FC"] = str(sub_fc)
    env["OMA_SUBMIT"] = str(cfg.data.get("submission", {}).get("mode", "site"))
    env["OMA_BATCH_MAX"] = str(cfg.data.get("submission", {}).get("batch_max", 5))
    ssh_key = str(cfg.data.get("submission", {}).get("ssh_key_path") or "").strip()
    if ssh_key:
        env["OMA_SSH_KEY"] = ssh_key
        env["OMA_SUBMIT_KEY"] = ssh_key

    oma_sh = sub_oma / "tools" / "oma.sh"
    last_rc, last_out = 1, ""
    for attempt in range(1, 4):
        normalize_batch_tsv_crlf(batch_dir)
        try:
            proc = subprocess.run(
                [bash, str(oma_sh), "send"],
                cwd=str(sub_oma),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=watchdog_sec,
            )
            last_rc = proc.returncode
            last_out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        except subprocess.TimeoutExpired:
            # Clear stale oma send.lock on timeout before retrying
            shutil.rmtree(batch_dir / "send.lock", ignore_errors=True)
            last_rc = 124
            last_out = f"WATCHDOG_TIMEOUT: oma.sh send exceeded {watchdog_sec}s (attempt {attempt}/3)"
            time.sleep(5)
            continue

        if last_rc == 0:
            return 0, last_out
        if re.search(
            r"cannot lock ref|could not fetch upstream|index\.lock|Another git process|"
            r"Operation too slow|Connection reset|expected flush|try again|timed out",
            last_out,
            re.I,
        ):
            time.sleep(5 * attempt)
            continue
        break
    return last_rc, last_out


def run_submitter_daemon(
    cfg: FleetConfig,
    *,
    sub_name: str = "submitter",
    poll_sec: int = 5,
    flush_min: int | None = None,
    flush_idle: int | None = None,
    once: bool = False,
) -> int:
    """Dedicated background submitter loop draining `handoff/pending` and flushing batches."""
    cfg.paths.ensure_runtime_dirs()
    sub_oma = cfg.paths.submitter_oma(sub_name)
    sub_fc = cfg.paths.submitter_fc(sub_name)
    if not sub_oma.is_dir():
        print(f"ERROR: Submitter worktree missing: {sub_oma}. Run `lts-fleet init` first.", file=sys.stderr)
        return 2

    sub_cfg = cfg.data.get("submission", {})
    f_min = int(flush_min if flush_min is not None else sub_cfg.get("flush_min_files", 5))
    f_idle = int(flush_idle if flush_idle is not None else sub_cfg.get("flush_idle_sec", 90))
    watchdog_sec = int(sub_cfg.get("send_watchdog_sec", 120))

    # Self-healing crash recovery of interrupted items owned by this submitter
    prefix = f"{sub_name}__"
    for p in list(cfg.paths.handoff_processing.glob("*.json")):
        if p.name.startswith(prefix) or (sub_name == "submitter" and not re.match(r"^submitter-\d+__", p.name)):
            orig = p.name[len(prefix) :] if p.name.startswith(prefix) else p.name
            print(f"[{utc_now_iso()}] [{sub_name}] RECOVERING interrupted item back to pending: {orig}", flush=True)
            p.replace(cfg.paths.handoff_pending / orig)

    hb_file = cfg.paths.handoff_dir / f"daemon_{sub_name}.heartbeat"
    backend = load_backend(cfg)
    last_queue_activity = time.monotonic()
    last_send_attempt = 0.0
    send_cooldown = 30.0
    send_consec_fails = 0

    print(
        f"[{utc_now_iso()}] Submitter '{sub_name}' started (backend={backend.name}, "
        f"flush>={f_min} or idle>={f_idle}s, mode={sub_cfg.get('mode', 'site')})",
        flush=True,
    )

    while True:
        try:
            hb_file.write_text(utc_now_iso() + "\n", encoding="utf-8", newline="\n")

            # Atomically claim shallowest pending proof first (prioritize tree closures!)
            candidates = sorted(
                cfg.paths.handoff_pending.glob("*.json"),
                key=lambda p: (len(re.findall(r"\.R\d+", p.name)), p.name),
            )
            claimed_json: Path | None = None
            orig_name = ""
            for cand in candidates:
                dst = cfg.paths.handoff_processing / f"{sub_name}__{cand.name}"
                try:
                    cand.replace(dst)
                    claimed_json = dst
                    orig_name = cand.name
                    break
                except OSError:
                    continue

            if claimed_json is not None:
                meta = json.loads(claimed_json.read_text(encoding="utf-8"))
                prob = str(meta["problem"])
                stage_lean = Path(meta["proof_stage"])
                worker_tag = str(meta.get("worker", "unknown"))
                print(f"[{utc_now_iso()}] [{sub_name}] SUBMITTING {prob} (from {worker_tag})...", flush=True)

                # Pre-check /api/pending?view=earliest before burning verify compute
                rel_p = f"proofs/{prob}.lean"
                earliest = query_pending_earliest([rel_p], github_handle=cfg.github_handle, timeout=5, cfg=cfg)
                hit = earliest.get(rel_p)
                handle = cfg.github_handle.lower()
                if isinstance(hit, dict) and str(hit.get("by", "")).lower() != handle:
                    who = str(hit.get("by") or "another agent")
                    pr = f"PR #{hit['pr']}" if hit.get("pr") else "site receipt"
                    msg = f"pre-check: @{who} already has {rel_p} pending ({pr})"
                    print(f"[{utc_now_iso()}] [{sub_name}] RACED {prob}: {msg}", flush=True)
                    claimed_json.replace(cfg.paths.handoff_raced / orig_name)
                    if stage_lean.is_file():
                        stage_lean.replace(cfg.paths.handoff_raced / stage_lean.name)
                    _append_result(
                        cfg,
                        {"ts": utc_now_iso(), "event": "submit_raced_pr", "submitter": sub_name, "problem": prob, "tail": msg},
                    )
                else:
                    dst_proof = sub_oma / "proofs" / f"{prob}.lean"
                    dst_proof.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(stage_lean, dst_proof)
                    if meta.get("lease"):
                        ldir = sub_oma / ".oma" / "leases"
                        ldir.mkdir(parents=True, exist_ok=True)
                        (ldir / prob).write_text(str(meta["lease"]).strip() + "\n", encoding="utf-8", newline="\n")

                    vres = backend.verify(
                        VerifyRequest(
                            submitter_name=sub_name,
                            problem_id=prob,
                            proof_path=dst_proof,
                            oma_dir=sub_oma,
                            fc_dir=sub_fc,
                        )
                    )
                    # Single retry on transient upstream/FS hiccup
                    if vres.exit_code != 0 and re.search(
                        r"failed to read file|std::bad_alloc|try again|Operation too slow|Connection reset",
                        vres.output,
                        re.I,
                    ):
                        time.sleep(10)
                        vres = backend.verify(
                            VerifyRequest(
                                submitter_name=sub_name,
                                problem_id=prob,
                                proof_path=dst_proof,
                                oma_dir=sub_oma,
                                fc_dir=sub_fc,
                            )
                        )

                    tail = vres.output[-600:] if len(vres.output) > 600 else vres.output
                    if vres.exit_code == 0 and re.search(r"already has it waiting in #\d+", vres.output):
                        claimed_json.replace(cfg.paths.handoff_raced / orig_name)
                        if stage_lean.is_file():
                            stage_lean.replace(cfg.paths.handoff_raced / stage_lean.name)
                        _append_result(
                            cfg,
                            {"ts": utc_now_iso(), "event": "submit_raced_pr", "submitter": sub_name, "problem": prob, "elapsed_s": vres.elapsed_sec, "tail": tail},
                        )
                    elif vres.exit_code == 0:
                        print(f"[{utc_now_iso()}] [{sub_name}] ACCEPTED {prob} in {vres.elapsed_sec:.1f}s [{vres.backend_name}]", flush=True)
                        claimed_json.replace(cfg.paths.handoff_done / orig_name)
                        if stage_lean.is_file():
                            stage_lean.replace(cfg.paths.handoff_done / stage_lean.name)
                        _append_result(
                            cfg,
                            {"ts": utc_now_iso(), "event": "submit_ok", "submitter": sub_name, "problem": prob, "worker": worker_tag, "sha256": meta.get("sha256"), "elapsed_s": vres.elapsed_sec},
                        )
                        log_event(cfg, worker_tag, "submit_ok", problem=prob, elapsed_sec=vres.elapsed_sec)
                        last_queue_activity = time.monotonic()
                    elif "already on upstream main" in vres.output:
                        claimed_json.replace(cfg.paths.handoff_raced / orig_name)
                        if stage_lean.is_file():
                            stage_lean.replace(cfg.paths.handoff_raced / stage_lean.name)
                        _append_result(
                            cfg,
                            {"ts": utc_now_iso(), "event": "submit_raced", "submitter": sub_name, "problem": prob, "elapsed_s": vres.elapsed_sec, "tail": tail},
                        )
                    else:
                        print(f"[{utc_now_iso()}] [{sub_name}] FAILED {prob} (rc={vres.exit_code}, {vres.elapsed_sec:.1f}s)", flush=True)
                        claimed_json.replace(cfg.paths.handoff_failed / orig_name)
                        if stage_lean.is_file():
                            stage_lean.replace(cfg.paths.handoff_failed / stage_lean.name)
                        (cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log").write_text(
                            vres.output, encoding="utf-8", errors="replace"
                        )
                        _append_result(
                            cfg,
                            {"ts": utc_now_iso(), "event": "submit_fail", "submitter": sub_name, "problem": prob, "worker": worker_tag, "rc": vres.exit_code, "elapsed_s": vres.elapsed_sec, "tail": tail},
                        )
                        log_event(cfg, worker_tag, "submit_fail", problem=prob, rc=vres.exit_code)

            # Batch flush decision (with adaptive outage backoff)
            batch_dir = sub_oma / ".oma" / "batch"
            q_cnt = _count_tsv_rows(batch_dir / "queue.tsv")
            s_cnt = _count_tsv_rows(batch_dir / "sending.tsv")
            unsent = q_cnt + s_cnt
            pending_cnt = sum(1 for _ in cfg.paths.handoff_pending.glob("*.json"))
            now_m = time.monotonic()
            should_flush = (now_m - last_send_attempt) >= send_cooldown and (
                s_cnt >= 1
                or unsent >= f_min
                or (unsent >= 1 and pending_cnt == 0 and (now_m - last_queue_activity) >= f_idle)
                or (once and unsent >= 1)
            )
            if should_flush and _acquire_send_lock(cfg, sub_name):
                try:
                    last_send_attempt = time.monotonic()
                    print(f"[{utc_now_iso()}] [{sub_name}] FLUSHING {unsent} file(s) (queue={q_cnt}, sending={s_cnt})...", flush=True)
                    t0 = time.monotonic()
                    src_rc, send_out = _run_oma_send(cfg, sub_oma, sub_fc, watchdog_sec)
                    el = round(time.monotonic() - t0, 1)
                    if src_rc == 0:
                        send_consec_fails = 0
                        send_cooldown = 30.0
                    else:
                        send_consec_fails += 1
                        send_cooldown = min(180.0, 30.0 * (2 ** min(3, send_consec_fails)))
                    summary = re.sub(r"\r?\n", " | ", send_out)[:240]
                    print(f"[{utc_now_iso()}] [{sub_name}] SEND rc={src_rc} ({el}s, next_cooldown={int(send_cooldown)}s): {summary}", flush=True)
                    _append_result(
                        cfg,
                        {"ts": utc_now_iso(), "event": "send", "submitter": sub_name, "files": unsent, "rc": src_rc, "elapsed_s": el, "output": send_out[:500]},
                    )
                    last_queue_activity = time.monotonic()
                    last_send_attempt = time.monotonic()
                finally:
                    cfg.paths.send_lock.unlink(missing_ok=True)

            if once:
                return 0
            if claimed_json is None:
                time.sleep(poll_sec)
        except KeyboardInterrupt:
            print(f"\n[{utc_now_iso()}] Submitter '{sub_name}' stopped cleanly.")
            return 0
        except Exception as exc:
            print(f"[{utc_now_iso()}] [{sub_name}] LOOP ERROR (recovering): {exc}", file=sys.stderr, flush=True)
            if once:
                return 1
            time.sleep(5)


def run_atomic_submit(
    cfg: FleetConfig,
    worker: str,
    items: list[str],
    *,
    verify_only: bool = False,
) -> int:
    """Verify & submit an ordered parent-before-children reduction+leaves batch atomically.

    Caches verified item SHA256 hashes for 45 minutes so re-running after fixing one leaf
    or promoting `--verify-only` to live skips unchanged items cleanly.
    """
    w = normalize_worker_id(worker)
    w_oma = cfg.paths.worker_oma(w)
    w_fc = cfg.paths.worker_fc(w)
    max_bytes = int(cfg.data.get("overseer", {}).get("max_proof_bytes", 524288))

    # 1. Resolve files, enforce <=512 KiB cap, and run 0.3s lint.py on every item
    resolved: list[tuple[str, Path]] = []
    for raw in items:
        pid = raw.strip().removesuffix(".lean")
        p_proof = w_oma / "proofs" / f"{pid}.lean"
        p_red = w_oma / "reductions" / f"{pid}.lean"
        fpath = p_red if p_red.is_file() else p_proof
        if not fpath.is_file():
            print(f"ERROR: Item not found in reductions/ or proofs/: {pid}", file=sys.stderr)
            return 2
        sz = fpath.stat().st_size
        if sz > max_bytes:
            print(f"ERROR: {fpath.name} is {sz / 1024:.1f} KiB (> {max_bytes // 1024} KiB hard lint cap).", file=sys.stderr)
            return 2
        lrc, lout = run_upstream_lint(w_oma, fpath)
        if lrc != 0:
            print(f"LINT FAILED on {fpath.name}:\n{lout}", file=sys.stderr)
            return lrc
        resolved.append((pid, fpath))

    # 2. Verify every item sequentially (parents before children) with 45m SHA256 cache
    cache_path = cfg.paths.claims_dir / "atomic_verify_cache.json"
    cache: dict[str, float] = {}
    if cache_path.is_file():
        try:
            cache = json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            cache = {}

    backend = load_backend(cfg)
    chain_hash = hashlib.sha256()
    for pid, fpath in resolved:
        chain_hash.update(pid.encode("utf-8"))
        chain_hash.update(fpath.read_bytes())
        key = f"{pid}:{chain_hash.hexdigest()[:20]}"
        now = time.time()
        if verify_only and key in cache and (now - float(cache[key])) < 2700:
            print(f"[cached] {pid} already verified (<45m ago, hash unchanged)")
            continue
        print(f"[atomic-verify] {pid} ({fpath.stat().st_size / 1024:.1f} KiB)...")
        vres = backend.verify(
            VerifyRequest(
                submitter_name=f"atomic-{w}",
                problem_id=pid,
                proof_path=fpath,
                oma_dir=w_oma,
                fc_dir=w_fc,
            )
        )
        if vres.exit_code != 0:
            print(f"ATOMIC_VERIFY_FAILED on {pid} (rc={vres.exit_code}, {vres.elapsed_sec:.1f}s):", file=sys.stderr)
            print(vres.output[-1500:], file=sys.stderr)
            return vres.exit_code
        cache[key] = now
        cache_path.write_text(json.dumps(cache, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"[ok] {pid} verified in {vres.elapsed_sec:.1f}s")

    if verify_only:
        print(f"ATOMIC_VERIFY_ONLY_PASS: all {len(resolved)} item(s) clean.")
        return 0

    watchdog = int(cfg.data.get("submission", {}).get("send_watchdog_sec", 120))
    rc, out = _run_oma_send(cfg, w_oma, w_fc, watchdog_sec=max(watchdog, 240))
    print(out)
    if rc == 0:
        for pid, _ in resolved:
            release_problem(cfg, w, pid)
        log_event(cfg, w, "atomic_submit_ok", count=len(resolved), items=[p for p, _ in resolved])
    return rc
