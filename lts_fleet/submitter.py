"""Non-blocking proof handoff, resilient background submitter daemon, and daemon-queued atomic multi-file submit."""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import shutil
import signal
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .backend import VerifyRequest, load_backend
from .claims import (
    add_raced_cache,
    ancestor_ids,
    check_live_race_status,
    check_local_upstream_merged,
    clean_problem_id,
    find_sibling_batch_hit,
    lease_target_id,
    load_sibling_batch_index,
    release_problem,
)
from .config import (
    FleetConfig,
    atomic_write_bytes,
    atomic_write_text,
    normalize_worker_id,
    worker_dir_name,
)
from .events import append_jsonl, log_event, surface_unread_notices, utc_now_iso
from .http_util import release_desk_lease
from .lean_ops import (
    check_max_proof_bytes,
    index_track_upstream_statement,
    lean_mod_name,
    prerequisite_chain,
    run_upstream_lint,
)
from .resources import (
    host_boot_id,
    lock_owner_is_alive,
    pid_is_alive,
    process_start_id,
    run_managed_subprocess,
)

_RESULTS_ROTATE_BYTES = 10 * 1024 * 1024
_ORPHAN_STAGE_GRACE_SEC = 600.0
_MAX_TRANSIENT_RETRIES = 4


class _ShutdownSignal(BaseException):
    """Raised on SIGTERM so subprocess trees, locks, and in-flight items unwind cleanly."""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _oma_batch_lock_is_live(lock_dir: Path) -> bool:
    if not lock_dir.is_dir():
        return False
    pid_f = lock_dir / "pid"
    if not pid_f.is_file():
        try:
            return (time.time() - lock_dir.stat().st_mtime) < 30.0
        except OSError:
            return False
    try:
        pid = int(pid_f.read_text(encoding="utf-8", errors="replace").strip())
        return pid_is_alive(pid, treat_permission_error_alive=(sys.platform == "win32"))
    except Exception:
        return False


def normalize_batch_tsv_crlf(batch_dir: Path) -> list[str]:
    """Normalize CRLF -> LF in `.oma/batch/{sending,queue,dropped,site-wait}.tsv` safely.

    Respects `.oma/batch/lock` and `.oma/batch/send.lock` so concurrent oma.sh writes are never clobbered.
    """
    normalized: list[str] = []
    if not batch_dir.is_dir():
        return normalized
    if _oma_batch_lock_is_live(batch_dir / "lock") or _oma_batch_lock_is_live(batch_dir / "send.lock"):
        return normalized
    for name in ("sending.tsv", "queue.tsv", "dropped.tsv", "site-wait.tsv"):
        bp = batch_dir / name
        if not bp.is_file():
            continue
        try:
            raw = bp.read_bytes()
        except OSError:
            continue
        if b"\r" in raw:
            clean = raw.replace(b"\r\n", b"\n").replace(b"\r", b"")
            try:
                atomic_write_bytes(bp, clean)
                normalized.append(name)
            except OSError:
                continue
    return normalized


def _count_tsv_rows(path: Path) -> int:
    if not path.is_file():
        return 0
    try:
        return sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
    except OSError:
        return 0


def _batch_state_digest(batch_dir: Path) -> str:
    h = hashlib.sha256()
    for name in ("queue.tsv", "sending.tsv"):
        fp = batch_dir / name
        h.update(name.encode("utf-8"))
        if fp.is_file():
            try:
                h.update(fp.read_bytes())
            except OSError:
                pass
    return h.hexdigest()


def _atomic_copy_if_changed(src: Path, dst: Path) -> bool:
    if not src.is_file() or src.stat().st_size == 0:
        return False
    if dst.is_file() and dst.stat().st_size == src.stat().st_size and _sha256_file(src) == _sha256_file(dst):
        return False
    atomic_write_bytes(dst, src.read_bytes())
    return True


def _copy_prebuilt_module(src_fc: Path, dst_fc: Path, lib: str, mod: str) -> None:
    src_ol = src_fc / ".lake" / "build" / "lib" / "lean" / lib / f"{mod}.olean"
    src_lean = src_fc / lib / f"{mod}.lean"
    if not src_ol.is_file() or src_ol.stat().st_size == 0 or not src_lean.is_file():
        return
    try:
        _atomic_copy_if_changed(src_lean, dst_fc / lib / f"{mod}.lean")
    except OSError:
        return
    for rel in (Path(".lake/build/lib/lean") / lib, Path(".lake/build/ir") / lib):
        sdir = src_fc / rel
        ddir = dst_fc / rel
        if sdir.is_dir():
            for f in sdir.glob(f"{mod}.*"):
                if f.is_file() and f.stat().st_size > 0:
                    try:
                        _atomic_copy_if_changed(f, ddir / f.name)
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
            if src_r.is_file():
                try:
                    _atomic_copy_if_changed(src_r, dst_r)
                except OSError:
                    pass
            _copy_prebuilt_module(w_fc, t_fc, "OMAReductions", lean_mod_name("R_", rid))

        src_s = w_oma / "statements" / f"{root_id}.lean"
        dst_s = t_oma / "statements" / f"{root_id}.lean"
        if src_s.is_file():
            try:
                _atomic_copy_if_changed(src_s, dst_s)
                index_track_upstream_statement(cfg, t_oma, root_id)
            except OSError:
                pass
        _copy_prebuilt_module(w_fc, t_fc, "OMAStatements", lean_mod_name("S_", root_id))

        for rel_json in (
            Path("content/proposals") / f"{root_id}.json",
            Path("content/physics/problems") / f"{root_id}.json",
        ):
            for base_src in (w_oma, cfg.paths.oma_root):
                cand = base_src / rel_json
                if cand.is_file() and cand.stat().st_size > 0:
                    try:
                        _atomic_copy_if_changed(cand, t_oma / rel_json)
                    except OSError:
                        pass
                    break


def read_submitter_heartbeats(cfg: FleetConfig) -> dict[str, dict[str, Any]]:
    """Return structured liveness info for every `daemon_*.heartbeat` file."""
    out: dict[str, dict[str, Any]] = {}
    if not cfg.paths.handoff_dir.is_dir():
        return out
    now = time.time()
    for hb in sorted(cfg.paths.handoff_dir.glob("daemon_*.heartbeat")):
        name = hb.stem[len("daemon_") :]
        try:
            st = hb.stat()
            raw = hb.read_text(encoding="utf-8", errors="replace").strip()
            meta: dict[str, Any] = {}
            if raw.startswith("{"):
                try:
                    meta = json.loads(raw)
                except Exception:
                    meta = {}
            age = round(max(0.0, now - float(meta.get("ts_epoch", st.st_mtime))), 1)
            pid = int(meta.get("pid", 0) or 0)
            state = str(meta.get("state", "unknown"))
            max_hb_age = 2400.0 if state in ("verifying", "sending") else 300.0
            alive = lock_owner_is_alive(meta) if pid > 0 else (age < 180.0)
            out[name] = {
                "name": name,
                "age_sec": age,
                "pid": pid,
                "state": state,
                "alive": alive and age < max_hb_age,
            }
        except OSError:
            continue
    return out


def handoff_proof(cfg: FleetConfig, worker: str, problem_id: str, *, allow_shorter: bool = False) -> int:
    """Instant (<1s) non-blocking proof handoff to the background submitter daemon."""
    cfg.paths.ensure_runtime_dirs()
    w = normalize_worker_id(worker, allow_empty=False)
    w_dir = worker_dir_name(w)
    pid = clean_problem_id(problem_id)
    surface_unread_notices(cfg, w)

    w_oma = cfg.paths.worker_oma(w)
    src_proof = w_oma / "proofs" / f"{pid}.lean"
    if not src_proof.is_file():
        print(f"ERROR: Proof file not found: {src_proof}", file=sys.stderr)
        return 2

    # 0. Configured max_proof_bytes cap (X2.22)
    ok_sz, sz_msg = check_max_proof_bytes(cfg, w_oma, src_proof)
    if not ok_sz:
        print(f"HANDOFF_REFUSED: {pid} — {sz_msg}.", file=sys.stderr)
        return 2

    # 1. Local upstream/main & full sibling batch/handoff dedup guards
    if not allow_shorter:
        merged = check_local_upstream_merged(cfg, pid)
        if merged:
            release_problem(cfg, w, pid)
            print(f"HANDOFF_REFUSED: {pid} — {merged}. Pass --allow-shorter only for shorter replacements.")
            return 4

        sib_hit = find_sibling_batch_hit(cfg, pid)
        if sib_hit:
            release_problem(cfg, w, pid)
            print(f"HANDOFF_REFUSED: {pid} is ALREADY in {sib_hit}.")
            return 3

    # 2. 0.3s upstream lint.py gate
    lrc, lout = run_upstream_lint(cfg, w_oma, src_proof)
    if lrc != 0:
        if lout:
            print(lout)
        print(f"HANDOFF_REFUSED: tools/lint.py failed for {pid} (exit {lrc}). Fix lint errors first.")
        return lrc

    # 3. Sync prerequisites & prebuilt .oleans atomically to submitter checkouts
    _sync_prereqs_to_submitters(cfg, w, pid)

    # 4. Stage atomic handoff bundle (.lean atomically first, compute SHA-256 of staged file, commit JSON, THEN unlink lease!)
    epoch = int(time.time())
    tag = f"{epoch}_{os.getpid()}_{uuid.uuid4().hex[:6]}_{w_dir}_{pid}"
    dst_stage = cfg.paths.handoff_pending / f"{tag}.lean"
    atomic_write_bytes(dst_stage, src_proof.read_bytes())
    sha = _sha256_file(dst_stage)

    lease_file = w_oma / ".oma" / "leases" / lease_target_id(pid)
    lease_uuid = ""
    if lease_file.is_file():
        lease_uuid = lease_file.read_text(encoding="utf-8", errors="replace").strip()

    meta = {
        "bundle_type": "single",
        "problem": pid,
        "worker": w_dir,
        "solver": w,
        "handoff_utc": utc_now_iso(),
        "sha256": sha,
        "proof_bytes": dst_stage.stat().st_size,
        "lease": lease_uuid,
        "allow_shorter": bool(allow_shorter),
        "proof_stage": dst_stage.name,  # Relative filename (portable across Windows/WSL2!)
    }
    final_json = cfg.paths.handoff_pending / f"{tag}.json"
    atomic_write_text(final_json, json.dumps(meta, indent=2) + "\n")

    # Unlink worker lease file ONLY AFTER final_json is safely committed on disk!
    if lease_uuid and lease_file.is_file():
        lease_file.unlink(missing_ok=True)

    # 5. Release local claim lock (handoff directory now prevents duplicate claims)
    release_problem(cfg, w, pid)

    hbs = read_submitter_heartbeats(cfg)
    online = [h for h in hbs.values() if h["alive"]]
    if online:
        best = min(online, key=lambda h: h["age_sec"])
        daemon_status = f"daemon=ONLINE ({best['name']} hb {best['age_sec']:.0f}s ago, state={best['state']})"
    else:
        daemon_status = "daemon=offline (start `lts-fleet submitter`)"

    log_event(cfg, w, "handoff", problem=pid, sha256=sha[:12], bytes=meta["proof_bytes"])
    print(f"HANDED_OFF: {pid} (sha256={sha[:12]}..., {meta['proof_bytes']} B) -> submitter [{daemon_status}]")
    print("Move immediately to your next target!")
    return 0


def _append_result(cfg: FleetConfig, obj: dict[str, Any]) -> None:
    p = cfg.paths.handoff_results
    try:
        if p.is_file() and p.stat().st_size >= _RESULTS_ROTATE_BYTES:
            bak = p.with_name(f"{p.name}.1")
            bak.unlink(missing_ok=True)
            p.replace(bak)
    except OSError:
        pass
    append_jsonl(p, obj)


def _record_done_index(cfg: FleetConfig, problem_id: str) -> None:
    try:
        cfg.paths.handoff_done_index.parent.mkdir(parents=True, exist_ok=True)
        with cfg.paths.handoff_done_index.open("a", encoding="utf-8", newline="\n") as f:
            f.write(f"{clean_problem_id(problem_id)}\n")
    except OSError:
        pass


def _acquire_send_lock(cfg: FleetConfig, sub_name: str, stale_sec: int = 720) -> str | None:
    """Acquire `claims/send.lock` with PID+boot+start liveness check; returns ownership token or None."""
    sl = cfg.paths.send_lock
    sl.parent.mkdir(parents=True, exist_ok=True)
    if sl.is_file():
        try:
            st = sl.stat()
            raw = sl.read_text(encoding="utf-8", errors="replace").strip()
            try:
                meta = json.loads(raw) if raw.startswith("{") else {}
                if not isinstance(meta, dict):
                    meta = {}
            except (json.JSONDecodeError, ValueError, TypeError):
                meta = None
            age = time.time() - st.st_mtime
            dead = (
                (meta is None and age > 1.0)
                or (isinstance(meta, dict) and bool(meta.get("pid")) and not lock_owner_is_alive(meta))
                or (age > stale_sec)
            )
            if dead:
                sl.unlink(missing_ok=True)
        except OSError:
            pass
    token = uuid.uuid4().hex
    payload = (
        json.dumps(
            {
                "sub": sub_name,
                "pid": os.getpid(),
                "boot_id": host_boot_id(),
                "proc_start": process_start_id(os.getpid()),
                "token": token,
                "ts": time.time(),
            }
        )
        + "\n"
    )
    try:
        fd = os.open(str(sl), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
        return token
    except FileExistsError:
        return None


def _release_send_lock(cfg: FleetConfig, token: str | None) -> None:
    if not token:
        return
    sl = cfg.paths.send_lock
    try:
        if sl.is_file():
            meta = json.loads(sl.read_text(encoding="utf-8", errors="replace"))
            if meta.get("token") == token:
                sl.unlink(missing_ok=True)
    except Exception:
        pass


def _cleanup_stale_git_and_batch_locks(cfg: FleetConfig, sub_oma: Path) -> list[str]:
    """Remove leftover Git ref locks and dead-PID `.oma/batch/{lock,send.lock}` dirs on recovery (X1.9)."""
    cleaned: list[str] = []
    # Only clean batch locks whose PID is confirmed dead
    bdir = sub_oma / ".oma" / "batch"
    for lname in ("lock", "send.lock"):
        ldir = bdir / lname
        if ldir.is_dir() and not _oma_batch_lock_is_live(ldir):
            try:
                if (time.time() - ldir.stat().st_mtime) > 30.0:
                    shutil.rmtree(ldir, ignore_errors=True)
                    cleaned.append(f".oma/batch/{lname}")
            except OSError:
                pass

    # Clean stale ref locks > 60s old inside shared git common dir when called under claims/send.lock
    git_dirs: list[Path] = []
    if (cfg.paths.oma_root / ".git").is_dir():
        git_dirs.append(cfg.paths.oma_root / ".git")
    if (sub_oma / ".git").is_dir():
        git_dirs.append(sub_oma / ".git")
    now = time.time()
    for gdir in git_dirs:
        for pat in ("refs/remotes/upstream/*.lock", "refs/oma/**/*.lock", "index.lock"):
            for lf in gdir.glob(pat):
                try:
                    if lf.is_file() and (now - lf.stat().st_mtime) > 60.0:
                        lf.unlink(missing_ok=True)
                        cleaned.append(str(lf.relative_to(gdir)))
                except OSError:
                    pass
    return cleaned


def _run_oma_send(cfg: FleetConfig, sub_oma: Path, sub_fc: Path, watchdog_sec: int) -> tuple[int, str]:
    """Run upstream `oma.sh send` with process-tree timeout cleanup, CRLF fix, and zero retry storms."""
    reload_fn = getattr(cfg, "reload_if_changed", None)
    if callable(reload_fn):
        try:
            reload_fn()
        except Exception:
            pass
    bash = cfg.resolve_bash()
    if not bash:
        return 127, "ERROR: bash not found for oma.sh send"
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    batch_dir = sub_oma / ".oma" / "batch"
    normalize_batch_tsv_crlf(batch_dir)

    # Non-shallow blobless pre-sync of upstream/main (caught timeout, logs errors)
    fres = run_managed_subprocess(
        [
            git_bin,
            "-C",
            str(sub_oma),
            "fetch",
            "--filter=blob:none",
            "--no-tags",
            "upstream",
            "+refs/heads/main:refs/remotes/upstream/main",
        ],
        timeout=30,
    )
    if fres.returncode != 0:
        err_note = (fres.stderr or fres.stdout).strip()[:200]
        print(f"[warn] pre-send git fetch upstream failed (rc={fres.returncode}): {err_note}", file=sys.stderr, flush=True)

    env = cfg.resolve_oma_env(sub_fc, bash_bin=bash, disable_auto_send=False)
    oma_sh = sub_oma / "tools" / "oma.sh"
    if not oma_sh.is_file():
        return 2, f"ERROR: tools/oma.sh not found at {oma_sh}"

    try:
        for attempt in range(2):
            normalize_batch_tsv_crlf(batch_dir)
            proc = run_managed_subprocess(
                [bash, str(oma_sh), "send"],
                cwd=sub_oma,
                env=env,
                timeout=watchdog_sec,
            )
            out = (proc.stdout + "\n" + proc.stderr).strip()
            if proc.timed_out:
                # Full child process tree is already killed by run_managed_subprocess; never blindly rmtree live locks!
                return 124, f"WATCHDOG_TIMEOUT: oma.sh send exceeded {watchdog_sec}s\n{out}".strip()
            if proc.returncode == 0:
                return 0, out
            # Retry ONCE only for local ref/index lock contention (never stack 3x retries into 429 storms!)
            if attempt == 0 and re.search(r"cannot lock ref|index\.lock|Another git process", out, re.I):
                _cleanup_stale_git_and_batch_locks(cfg, sub_oma)
                time.sleep(3)
                continue
            return proc.returncode, out
    finally:
        normalize_batch_tsv_crlf(batch_dir)
    return 1, "unexpected exit from _run_oma_send"


def _acquire_daemon_singleton_lock(cfg: FleetConfig, sub_name: str) -> tuple[Path | None, str]:
    lock_p = cfg.paths.handoff_dir / f"daemon_{sub_name}.lock"
    lock_p.parent.mkdir(parents=True, exist_ok=True)
    if lock_p.is_file():
        try:
            meta = json.loads(lock_p.read_text(encoding="utf-8", errors="replace"))
            if lock_owner_is_alive(meta):
                return None, f"Submitter '{sub_name}' is already running (pid={meta.get('pid')})."
            lock_p.unlink(missing_ok=True)
        except Exception:
            try:
                if (time.time() - lock_p.stat().st_mtime) > 15.0:
                    lock_p.unlink(missing_ok=True)
            except OSError:
                pass
    token = uuid.uuid4().hex
    payload = (
        json.dumps(
            {
                "sub": sub_name,
                "pid": os.getpid(),
                "boot_id": host_boot_id(),
                "proc_start": process_start_id(os.getpid()),
                "token": token,
                "ts": time.time(),
            }
        )
        + "\n"
    )
    try:
        fd = os.open(str(lock_p), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
        return lock_p, token
    except FileExistsError:
        return None, f"Submitter '{sub_name}' lock held concurrently."


def _daemon_owner_is_dead(cfg: FleetConfig, owner_name: str) -> bool:
    lp = cfg.paths.handoff_dir / f"daemon_{owner_name}.lock"
    if not lp.is_file():
        # Check heartbeat fallback if no lock exists
        hb = cfg.paths.handoff_dir / f"daemon_{owner_name}.heartbeat"
        if not hb.is_file():
            return True
        try:
            return (time.time() - hb.stat().st_mtime) > 300.0
        except OSError:
            return True
    try:
        meta = json.loads(lp.read_text(encoding="utf-8", errors="replace"))
        return not lock_owner_is_alive(meta)
    except Exception:
        return True


def _resolve_stage_path(cfg: FleetConfig, raw_stage: str, fallback_dir: Path) -> Path:
    p = Path(raw_stage)
    if not p.is_absolute():
        cand = fallback_dir / p.name
        if cand.is_file():
            return cand
        return cfg.paths.handoff_pending / p.name
    if p.is_file():
        return p
    # Cross-OS fallback (e.g., Windows path read from WSL2)
    cand = cfg.paths.handoff_pending / p.name
    return cand


def _cleanup_lease_on_drop(cfg: FleetConfig, sub_oma: Path, prob: str, lease_uuid: str, reason: str = "other") -> None:
    if lease_uuid:
        release_desk_lease(lease_uuid, reason=reason, cfg=cfg)
    lf = sub_oma / ".oma" / "leases" / lease_target_id(prob)
    lf.unlink(missing_ok=True)


def _rollback_queue_rows(batch_dir: Path, pre_bytes: bytes | None) -> None:
    q_path = batch_dir / "queue.tsv"
    if pre_bytes is None:
        q_path.unlink(missing_ok=True)
    else:
        try:
            atomic_write_bytes(q_path, pre_bytes)
        except OSError:
            pass


def _process_atomic_multi_bundle(
    cfg: FleetConfig,
    backend: Any,
    sub_name: str,
    sub_oma: Path,
    sub_fc: Path,
    claimed_json: Path,
    orig_name: str,
    meta: dict[str, Any],
) -> tuple[bool, bool]:
    """Process a queued atomic multi-file reduction+leaves bundle sequentially with rollback on partial failure.

    Returns `(succeeded, need_flush)`.
    """
    items = meta.get("items") or []
    worker_tag = str(meta.get("worker", "unknown"))
    batch_dir = sub_oma / ".oma" / "batch"
    q_path = batch_dir / "queue.tsv"
    pre_queue = q_path.read_bytes() if q_path.is_file() else None
    staged_paths: list[Path] = []

    try:
        # 1. Validate all staged files + SHA-256 checksums before touching sub_oma
        copied_targets: list[tuple[str, str, Path, str]] = []
        for it in items:
            pid = clean_problem_id(str(it["problem"]))
            kind = str(it.get("kind", "proof"))
            st_p = _resolve_stage_path(cfg, str(it["stage_file"]), cfg.paths.handoff_pending)
            staged_paths.append(st_p)
            if not st_p.is_file():
                raise ValueError(f"missing staged file for atomic item {pid}: {st_p.name}")
            if it.get("sha256") and _sha256_file(st_p) != str(it["sha256"]):
                raise ValueError(f"SHA-256 mismatch on staged atomic item {pid}")
            dst = sub_oma / ("reductions" if kind == "reduction" else "proofs") / f"{pid}.lean"
            atomic_write_bytes(dst, st_p.read_bytes())
            lease_u = str(it.get("lease") or "")
            if lease_u:
                ldir = sub_oma / ".oma" / "leases"
                ldir.mkdir(parents=True, exist_ok=True)
                atomic_write_text(ldir / lease_target_id(pid), lease_u + "\n")
            copied_targets.append((pid, kind, dst, lease_u))

        # 2. Verify & queue each item parent-before-children with batch_auto_send suppressed
        normalize_batch_tsv_crlf(batch_dir)
        for pid, kind, dst, lease_u in copied_targets:
            vres = backend.verify(
                VerifyRequest(
                    submitter_name=sub_name,
                    problem_id=pid,
                    proof_path=dst,
                    oma_dir=sub_oma,
                    fc_dir=sub_fc,
                    check_only=False,
                )
            )
            if vres.exit_code != 0:
                _rollback_queue_rows(batch_dir, pre_queue)
                for p2, _, _, l2 in copied_targets:
                    _cleanup_lease_on_drop(cfg, sub_oma, p2, l2)
                for sp in staged_paths:
                    if sp.is_file():
                        sp.replace(cfg.paths.handoff_failed / sp.name)
                claimed_json.replace(cfg.paths.handoff_failed / orig_name)
                atomic_write_text(cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log", vres.output)
                _append_result(
                    cfg,
                    {"ts": utc_now_iso(), "event": "atomic_bundle_fail", "submitter": sub_name, "failed_item": pid, "rc": vres.exit_code, "tail": vres.output[-600:]},
                )
                log_event(cfg, worker_tag, "submit_fail", touch_hb=False, problem=pid, rc=vres.exit_code)
                return False, False

        # All items verified and queued cleanly — move staged files first, then bundle JSON!
        for sp in staged_paths:
            if sp.is_file():
                sp.unlink(missing_ok=True)
        claimed_json.replace(cfg.paths.handoff_done / orig_name)
        for pid, _, _, _ in copied_targets:
            _record_done_index(cfg, pid)
        _append_result(
            cfg,
            {"ts": utc_now_iso(), "event": "atomic_bundle_ok", "submitter": sub_name, "worker": worker_tag, "items": [p for p, _, _, _ in copied_targets]},
        )
        log_event(cfg, worker_tag, "atomic_submit_ok", touch_hb=False, count=len(copied_targets), items=[p for p, _, _, _ in copied_targets])
        return True, True
    except BaseException:
        _rollback_queue_rows(batch_dir, pre_queue)
        raise


def run_submitter_daemon(
    cfg: FleetConfig,
    *,
    sub_name: str = "submitter",
    poll_sec: int = 5,
    flush_min: int | None = None,
    flush_idle: int | None = None,
    once: bool = False,
) -> int:
    """Dedicated background submitter loop draining `handoff/pending` and flushing batches cleanly."""
    cfg.paths.ensure_runtime_dirs()
    safe_sub = normalize_worker_id(sub_name, allow_empty=False)
    sub_oma = cfg.paths.submitter_oma(safe_sub)
    sub_fc = cfg.paths.submitter_fc(safe_sub)
    if not sub_oma.is_dir():
        print(f"ERROR: Submitter checkout missing: {sub_oma}. Run `lts-fleet init` first.", file=sys.stderr)
        return 2

    # 1. Exclusive per-instance singleton lock (prevents --once or duplicate restart worktree collisions!)
    daemon_lock_path, daemon_token = _acquire_daemon_singleton_lock(cfg, safe_sub)
    if daemon_lock_path is None:
        print(f"[{utc_now_iso()}] [{safe_sub}] {daemon_token} Exiting cleanly.", flush=True)
        return 0

    def _reload_submit_cfg() -> tuple[int, int, int]:
        reload_fn = getattr(cfg, "reload_if_changed", None)
        if callable(reload_fn):
            try:
                reload_fn()
            except Exception:
                pass
        sc = cfg.data.get("submission", {})
        if not isinstance(sc, dict):
            sc = {}
        try:
            cur_f_min = int(flush_min if flush_min is not None else sc.get("flush_min_files", 5))
        except (TypeError, ValueError):
            cur_f_min = 5
        try:
            cur_f_idle = int(flush_idle if flush_idle is not None else sc.get("flush_idle_sec", 90))
        except (TypeError, ValueError):
            cur_f_idle = 90
        try:
            cur_watchdog = int(sc.get("send_watchdog_sec", 300))
        except (TypeError, ValueError):
            cur_watchdog = 300
        return cur_f_min, cur_f_idle, cur_watchdog

    f_min, f_idle, watchdog_sec = _reload_submit_cfg()
    sub_cfg = cfg.data.get("submission", {}) or {}

    # Shared state for 30s background heartbeat thread
    hb_file = cfg.paths.handoff_dir / f"daemon_{safe_sub}.heartbeat"
    hb_state = {"state": "starting"}
    hb_stop = threading.Event()

    def _write_hb() -> None:
        payload = {
            "sub": safe_sub,
            "pid": os.getpid(),
            "boot_id": host_boot_id(),
            "proc_start": process_start_id(os.getpid()),
            "ts": utc_now_iso(),
            "ts_epoch": round(time.time(), 2),
            "state": hb_state["state"],
        }
        try:
            atomic_write_text(hb_file, json.dumps(payload, separators=(",", ":")) + "\n")
        except OSError:
            pass

    def _hb_loop() -> None:
        while not hb_stop.wait(30.0):
            _write_hb()

    _write_hb()
    hb_thread = threading.Thread(target=_hb_loop, daemon=True)
    hb_thread.start()

    prev_sigterm: Any = None
    installed_sigterm = False
    shutting_down = False
    if hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread():
        def _handle_sigterm(signum: int, _frame: Any) -> None:
            nonlocal shutting_down
            if shutting_down:
                return
            shutting_down = True
            raise _ShutdownSignal(f"Received SIGTERM ({signum})")

        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
            installed_sigterm = True
        except (OSError, ValueError):
            installed_sigterm = False

    try:
        # 2. Startup recovery: CRLF fix, stale lock cleanup, dead-submitter adoption & batch dedup
        batch_dir = sub_oma / ".oma" / "batch"
        normalize_batch_tsv_crlf(batch_dir)
        s_tok = _acquire_send_lock(cfg, safe_sub, stale_sec=max(600, watchdog_sec * 2 + 120))
        if s_tok:
            try:
                cleaned = _cleanup_stale_git_and_batch_locks(cfg, sub_oma)
                if cleaned:
                    print(f"[{utc_now_iso()}] [{safe_sub}] Cleaned stale locks: {cleaned}", flush=True)
            finally:
                _release_send_lock(cfg, s_tok)

        prefix = f"{safe_sub}__"
        batch_idx = load_sibling_batch_index(cfg)
        for p in list(cfg.paths.handoff_processing.glob("*.json")):
            adopt = False
            orig = p.name
            if p.name.startswith(prefix):
                adopt = True
                orig = p.name[len(prefix) :]
            elif "__" in p.name:
                owner_name, rest = p.name.split("__", 1)
                if _daemon_owner_is_dead(cfg, owner_name):
                    adopt = True
                    orig = rest
            elif safe_sub == "submitter":
                # Only adopt unprefixed legacy items (never steal custom-named live daemons!)
                adopt = True
                orig = p.name
            if not adopt:
                continue

            # If already queued/sent in any .oma/batch/*.tsv, promote straight to done/ to avoid duplicate submit!
            try:
                m = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                prob = clean_problem_id(str(m.get("problem", "")))
            except Exception:
                prob = ""
            if prob and prob in batch_idx.proof_hits:
                print(f"[{utc_now_iso()}] [{safe_sub}] PROMOTING already-queued item to done: {orig}", flush=True)
                p.replace(cfg.paths.handoff_done / orig)
                _record_done_index(cfg, prob)
            else:
                print(f"[{utc_now_iso()}] [{safe_sub}] RECOVERING interrupted item back to pending: {orig}", flush=True)
                p.replace(cfg.paths.handoff_pending / orig)

        # Sweep aged orphan .lean / .json.tmp debris in pending/ with no matching .json
        now_t = time.time()
        live_stems = {j.stem for j in cfg.paths.handoff_pending.glob("*.json")}
        for orphan in list(cfg.paths.handoff_pending.glob("*.lean")) + list(cfg.paths.handoff_pending.glob("*.tmp")):
            try:
                if (now_t - orphan.stat().st_mtime) > _ORPHAN_STAGE_GRACE_SEC and orphan.stem not in live_stems:
                    orphan.unlink(missing_ok=True)
            except OSError:
                pass

        backend = load_backend(cfg)
        last_queue_activity = time.monotonic()
        send_cooldown = 30.0
        # Initialize negative so freshly booted hosts and `--once` flush immediately!
        last_send_attempt = time.monotonic() - send_cooldown - 1.0
        send_consec_fails = 0
        last_unsent_digest = ""
        force_flush_next = False

        print(
            f"[{utc_now_iso()}] Submitter '{safe_sub}' started (backend={backend.name}, "
            f"flush>={f_min} or idle>={f_idle}s, watchdog={watchdog_sec}s, mode={sub_cfg.get('mode', 'site')})",
            flush=True,
        )

        while True:
            claimed_json: Path | None = None
            orig_name = ""
            try:
                f_min, f_idle, watchdog_sec = _reload_submit_cfg()
                hb_state["state"] = "idle"
                _write_hb()

                # Atomically claim shallowest pending proof first (prioritize tree closures!)
                candidates = sorted(
                    cfg.paths.handoff_pending.glob("*.json"),
                    key=lambda p: (len(re.findall(r"\.R\d+", p.name)), p.name),
                )
                for cand in candidates:
                    dst = cfg.paths.handoff_processing / f"{safe_sub}__{cand.name}"
                    try:
                        cand.replace(dst)
                        claimed_json = dst
                        orig_name = cand.name
                        break
                    except OSError:
                        continue

                if claimed_json is not None:
                    hb_state["state"] = "verifying"
                    _write_hb()
                    try:
                        try:
                            meta = json.loads(claimed_json.read_text(encoding="utf-8"))
                            if not isinstance(meta, dict):
                                raise ValueError("handoff metadata must be a JSON object")
                        except (json.JSONDecodeError, ValueError) as exc:
                            # Poison-pill quarantine: corrupt JSON goes straight to failed/
                            claimed_json.replace(cfg.paths.handoff_failed / orig_name)
                            atomic_write_text(cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log", f"CORRUPT_JSON: {exc}\n")
                            claimed_json = None
                            continue

                        if meta.get("bundle_type") == "atomic_multi":
                            ok_b, need_f = _process_atomic_multi_bundle(
                                cfg, backend, safe_sub, sub_oma, sub_fc, claimed_json, orig_name, meta
                            )
                            claimed_json = None
                            if ok_b:
                                last_queue_activity = time.monotonic()
                                if need_f:
                                    force_flush_next = True
                                    send_cooldown = 0.0
                        else:
                            prob = clean_problem_id(str(meta["problem"]))
                            stage_lean = _resolve_stage_path(cfg, str(meta["proof_stage"]), cfg.paths.handoff_pending)
                            worker_tag = str(meta.get("worker", "unknown"))
                            allow_shorter = bool(meta.get("allow_shorter", False))
                            lease_uuid = str(meta.get("lease") or "")
                            expected_sha = str(meta.get("sha256") or "")

                            if not stage_lean.is_file():
                                claimed_json.replace(cfg.paths.handoff_failed / orig_name)
                                atomic_write_text(
                                    cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log",
                                    f"MISSING_STAGE_FILE: {stage_lean}\n",
                                )
                                _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                claimed_json = None
                                continue

                            if expected_sha and _sha256_file(stage_lean) != expected_sha:
                                stage_lean.replace(cfg.paths.handoff_failed / stage_lean.name)
                                claimed_json.replace(cfg.paths.handoff_failed / orig_name)
                                atomic_write_text(
                                    cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log",
                                    f"SHA256_MISMATCH: expected {expected_sha}\n",
                                )
                                _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                claimed_json = None
                                continue

                            print(f"[{utc_now_iso()}] [{safe_sub}] SUBMITTING {prob} (from {worker_tag})...", flush=True)

                            # Refresh live config before race check & verification (X1.9)
                            f_min, f_idle, watchdog_sec = _reload_submit_cfg()

                            # Pre-check live race with lineage + twins (skipped when allow_shorter=True!)
                            pre_raced_msg = ""
                            if not allow_shorter:
                                raced_map, _, _ = check_live_race_status(
                                    cfg, [prob], timeout=5, include_desk_taken=False, update_cache=True
                                )
                                pre_raced_msg = raced_map.get(prob, "")

                            if pre_raced_msg:
                                print(f"[{utc_now_iso()}] [{safe_sub}] RACED {prob}: {pre_raced_msg}", flush=True)
                                _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                if stage_lean.is_file():
                                    stage_lean.replace(cfg.paths.handoff_raced / stage_lean.name)
                                claimed_json.replace(cfg.paths.handoff_raced / orig_name)
                                _append_result(
                                    cfg,
                                    {"ts": utc_now_iso(), "event": "submit_raced_pr", "submitter": safe_sub, "problem": prob, "tail": pre_raced_msg},
                                )
                                claimed_json = None
                            else:
                                dst_proof = sub_oma / "proofs" / f"{prob}.lean"
                                atomic_write_bytes(dst_proof, stage_lean.read_bytes())
                                if lease_uuid:
                                    ldir = sub_oma / ".oma" / "leases"
                                    ldir.mkdir(parents=True, exist_ok=True)
                                    atomic_write_text(ldir / lease_target_id(prob), lease_uuid + "\n")

                                normalize_batch_tsv_crlf(batch_dir)
                                vres = backend.verify(
                                    VerifyRequest(
                                        submitter_name=safe_sub,
                                        problem_id=prob,
                                        proof_path=dst_proof,
                                        oma_dir=sub_oma,
                                        fc_dir=sub_fc,
                                        check_only=False,
                                    )
                                )
                                # Retry once on transient upstream / FS / GraphQL errors
                                if vres.exit_code != 0 and re.search(
                                    r"failed to read file|std::bad_alloc|try again|try submitting again later|"
                                    r"Operation too slow|Connection reset",
                                    vres.output,
                                    re.I,
                                ):
                                    time.sleep(10)
                                    normalize_batch_tsv_crlf(batch_dir)
                                    vres = backend.verify(
                                        VerifyRequest(
                                            submitter_name=safe_sub,
                                            problem_id=prob,
                                            proof_path=dst_proof,
                                            oma_dir=sub_oma,
                                            fc_dir=sub_fc,
                                            check_only=False,
                                        )
                                    )

                                # Infrastructure / batch-manifest errors must requeue cleanly, NOT dump valid proofs to failed/!
                                if vres.exit_code != 0 and re.search(
                                    r"cannot read a complete|another tools/oma\.sh in this clone is using the batch|SLOT_WAIT_TIMEOUT",
                                    vres.output,
                                    re.I,
                                ):
                                    retries = int(meta.get("_retries", 0)) + 1
                                    if retries <= _MAX_TRANSIENT_RETRIES:
                                        meta["_retries"] = retries
                                        atomic_write_text(cfg.paths.handoff_pending / orig_name, json.dumps(meta, indent=2) + "\n")
                                        claimed_json.unlink(missing_ok=True)
                                        claimed_json = None
                                        log_event(cfg, "fleet", "submit_infra_requeue", touch_hb=False, problem=prob, retries=retries)
                                        print(f"[{utc_now_iso()}] [{safe_sub}] REQUEUED {prob} (infra/lock retry {retries}/{_MAX_TRANSIENT_RETRIES})", flush=True)
                                        time.sleep(5)
                                        continue

                                tail = vres.output[-600:] if len(vres.output) > 600 else vres.output
                                proof_raced_re = re.compile(
                                    rf"(?:{re.escape(f'proofs/{prob}.lean')} is already on upstream main|"
                                    r"already solved on main|already proved:)",
                                    re.I,
                                )
                                if vres.exit_code == 0 and re.search(r"already has it waiting in #\d+", vres.output):
                                    add_raced_cache(cfg, prob, tail[-200:], permanent=False)
                                    _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                    if stage_lean.is_file():
                                        stage_lean.replace(cfg.paths.handoff_raced / stage_lean.name)
                                    claimed_json.replace(cfg.paths.handoff_raced / orig_name)
                                    _append_result(
                                        cfg,
                                        {"ts": utc_now_iso(), "event": "submit_raced_pr", "submitter": safe_sub, "problem": prob, "elapsed_s": vres.elapsed_sec, "tail": tail},
                                    )
                                elif vres.exit_code == 0:
                                    print(f"[{utc_now_iso()}] [{safe_sub}] ACCEPTED {prob} in {vres.elapsed_sec:.1f}s [{vres.backend_name}]", flush=True)
                                    # Drop redundant staged .lean copy once sub_oma/proofs/ and .oma/batch/ hold it (C1.32)
                                    stage_lean.unlink(missing_ok=True)
                                    claimed_json.replace(cfg.paths.handoff_done / orig_name)
                                    _record_done_index(cfg, prob)
                                    _append_result(
                                        cfg,
                                        {"ts": utc_now_iso(), "event": "submit_ok", "submitter": safe_sub, "problem": prob, "worker": worker_tag, "sha256": meta.get("sha256"), "elapsed_s": vres.elapsed_sec},
                                    )
                                    log_event(cfg, worker_tag, "submit_ok", touch_hb=False, problem=prob, elapsed_sec=vres.elapsed_sec)
                                    last_queue_activity = time.monotonic()
                                    # New item arrived: reset any long site.later wait cooldown!
                                    if send_cooldown > 30.0 and send_consec_fails == 0:
                                        send_cooldown = 30.0
                                elif proof_raced_re.search(vres.output):
                                    add_raced_cache(cfg, prob, tail[-200:], permanent=True)
                                    _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                    if stage_lean.is_file():
                                        stage_lean.replace(cfg.paths.handoff_raced / stage_lean.name)
                                    claimed_json.replace(cfg.paths.handoff_raced / orig_name)
                                    _append_result(
                                        cfg,
                                        {"ts": utc_now_iso(), "event": "submit_raced", "submitter": safe_sub, "problem": prob, "elapsed_s": vres.elapsed_sec, "tail": tail},
                                    )
                                else:
                                    print(f"[{utc_now_iso()}] [{safe_sub}] FAILED {prob} (rc={vres.exit_code}, {vres.elapsed_sec:.1f}s)", flush=True)
                                    _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                    if stage_lean.is_file():
                                        stage_lean.replace(cfg.paths.handoff_failed / stage_lean.name)
                                    claimed_json.replace(cfg.paths.handoff_failed / orig_name)
                                    atomic_write_text(cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log", vres.output)
                                    _append_result(
                                        cfg,
                                        {"ts": utc_now_iso(), "event": "submit_fail", "submitter": safe_sub, "problem": prob, "worker": worker_tag, "rc": vres.exit_code, "elapsed_s": vres.elapsed_sec, "tail": tail},
                                    )
                                    log_event(cfg, worker_tag, "submit_fail", touch_hb=False, problem=prob, rc=vres.exit_code)
                                claimed_json = None
                    except (TimeoutError, OSError) as exc:
                        # Requeue transient failure back to pending/ so proof is NEVER stranded in processing/!
                        if claimed_json is not None and claimed_json.is_file():
                            claimed_json.replace(cfg.paths.handoff_pending / orig_name)
                            claimed_json = None
                        print(f"[{utc_now_iso()}] [{safe_sub}] REQUEUED {orig_name} after transient error: {exc}", file=sys.stderr, flush=True)
                    except Exception as exc:
                        # Quarantine unexpected poison-pill bundle to failed/
                        if claimed_json is not None and claimed_json.is_file():
                            claimed_json.replace(cfg.paths.handoff_failed / orig_name)
                            atomic_write_text(cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log", f"UNEXPECTED_ERROR: {exc}\n")
                            claimed_json = None
                        print(f"[{utc_now_iso()}] [{safe_sub}] QUARANTINED {orig_name}: {exc}", file=sys.stderr, flush=True)

                # 3. Batch flush decision (with site.later/held stagnation backoff & jittered failure backoff)
                f_min, f_idle, watchdog_sec = _reload_submit_cfg()
                q_cnt = _count_tsv_rows(batch_dir / "queue.tsv")
                s_cnt = _count_tsv_rows(batch_dir / "sending.tsv")
                unsent = q_cnt + s_cnt
                pending_cnt = sum(1 for _ in cfg.paths.handoff_pending.glob("*.json"))
                now_m = time.monotonic()
                cur_digest = _batch_state_digest(batch_dir) if unsent > 0 else ""
                if cur_digest and cur_digest != last_unsent_digest and send_consec_fails == 0 and send_cooldown > 30.0:
                    send_cooldown = 30.0

                should_flush = unsent >= 1 and (
                    once
                    or force_flush_next
                    or (
                        (now_m - last_send_attempt) >= send_cooldown
                        and (
                            s_cnt >= 1
                            or unsent >= f_min
                            or (pending_cnt == 0 and (now_m - last_queue_activity) >= f_idle)
                        )
                    )
                )
                if should_flush:
                    lock_tok = _acquire_send_lock(cfg, safe_sub, stale_sec=max(600, watchdog_sec * 2 + 120))
                    if lock_tok:
                        try:
                            f_min, f_idle, watchdog_sec = _reload_submit_cfg()
                            hb_state["state"] = "sending"
                            _write_hb()
                            force_flush_next = False
                            pre_digest = _batch_state_digest(batch_dir)
                            print(f"[{utc_now_iso()}] [{safe_sub}] FLUSHING {unsent} file(s) (queue={q_cnt}, sending={s_cnt})...", flush=True)
                            t0 = time.monotonic()
                            src_rc, send_out = _run_oma_send(cfg, sub_oma, sub_fc, watchdog_sec)
                            el = round(time.monotonic() - t0, 1)
                            post_digest = _batch_state_digest(batch_dir)
                            post_unsent = _count_tsv_rows(batch_dir / "queue.tsv") + _count_tsv_rows(batch_dir / "sending.tsv")
                            last_unsent_digest = post_digest if post_unsent > 0 else ""

                            if src_rc == 0:
                                send_consec_fails = 0
                                # Detect site.later / held rows with zero forward progress -> avoid 14-day 30-90s busy loop! (X2.9)
                                if post_unsent > 0 and (
                                    post_digest == pre_digest
                                    or re.search(r"waits until|wait for another author|identical_to_a_queued_receipt", send_out, re.I)
                                ):
                                    send_cooldown = min(3600.0, max(900.0, send_cooldown * 2.0))
                                else:
                                    send_cooldown = 30.0
                            else:
                                send_consec_fails += 1
                                base_cd = min(1800.0, 30.0 * (2 ** min(6, send_consec_fails)))
                                send_cooldown = round(base_cd * random.uniform(0.85, 1.15), 1)
                            summary = re.sub(r"\r?\n", " | ", send_out)[:240]
                            print(f"[{utc_now_iso()}] [{safe_sub}] SEND rc={src_rc} ({el}s, next_cooldown={int(send_cooldown)}s): {summary}", flush=True)
                            _append_result(
                                cfg,
                                {"ts": utc_now_iso(), "event": "send", "submitter": safe_sub, "files": unsent, "rc": src_rc, "elapsed_s": el, "output": send_out[:500]},
                            )
                            last_queue_activity = time.monotonic()
                            last_send_attempt = time.monotonic()
                        finally:
                            _release_send_lock(cfg, lock_tok)

                if once:
                    return 0
                if claimed_json is None:
                    time.sleep(poll_sec)
            except (KeyboardInterrupt, _ShutdownSignal):
                if claimed_json is not None and claimed_json.is_file():
                    try:
                        claimed_json.replace(cfg.paths.handoff_pending / orig_name)
                        claimed_json = None
                    except OSError:
                        pass
                raise
            except Exception as exc:
                if claimed_json is not None and claimed_json.is_file():
                    try:
                        claimed_json.replace(cfg.paths.handoff_pending / orig_name)
                    except OSError:
                        pass
                print(f"[{utc_now_iso()}] [{safe_sub}] LOOP ERROR (recovering): {exc}", file=sys.stderr, flush=True)
                if once:
                    return 1
                time.sleep(5)
    except (KeyboardInterrupt, _ShutdownSignal):
        print(f"\n[{utc_now_iso()}] Submitter '{safe_sub}' stopped cleanly.", flush=True)
        return 0
    finally:
        hb_stop.set()
        if daemon_lock_path.is_file():
            try:
                m = json.loads(daemon_lock_path.read_text(encoding="utf-8", errors="replace"))
                if m.get("token") == daemon_token:
                    daemon_lock_path.unlink(missing_ok=True)
            except Exception:
                pass
        if installed_sigterm and hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (OSError, ValueError):
                pass


def run_atomic_submit(
    cfg: FleetConfig,
    worker: str,
    items: list[str],
    *,
    verify_only: bool = False,
) -> int:
    """Verify (`--verify-only`, pure `oma.sh check`) or queue an atomic multi-file bundle to the submitter daemon.

    Per Owner Decision D1.3:
      - `--verify-only` runs side-effect-free `oma.sh check` with a per-worker 45m SHA-256 cache (never mutates queue.tsv).
      - Live mode stages an atomic multi-file bundle into `handoff/pending/` so solvers stay non-blocking and
        NEVER run `git fetch upstream` or `oma.sh send` from solver worktrees.
    """
    cfg.paths.ensure_runtime_dirs()
    w = normalize_worker_id(worker, allow_empty=False)
    w_dir = worker_dir_name(w)
    surface_unread_notices(cfg, w)
    w_oma = cfg.paths.worker_oma(w)
    w_fc = cfg.paths.worker_fc(w)

    # 1. Resolve files, enforce max_proof_bytes cap, and run 0.3s lint.py on every item
    resolved: list[tuple[str, str, Path]] = []
    for raw in items:
        pid = clean_problem_id(raw)
        p_red = w_oma / "reductions" / f"{pid}.lean"
        p_proof = w_oma / "proofs" / f"{pid}.lean"
        if p_red.is_file():
            kind, fpath = "reduction", p_red
        elif p_proof.is_file():
            kind, fpath = "proof", p_proof
        else:
            print(f"ERROR: Item not found in reductions/ or proofs/: {pid}", file=sys.stderr)
            return 2
        ok_sz, sz_msg = check_max_proof_bytes(cfg, w_oma, fpath)
        if not ok_sz:
            print(f"ERROR: {fpath.name}: {sz_msg}", file=sys.stderr)
            return 2
        lrc, lout = run_upstream_lint(cfg, w_oma, fpath)
        if lrc != 0:
            print(f"LINT FAILED on {fpath.name}:\n{lout}", file=sys.stderr)
            return lrc
        resolved.append((pid, kind, fpath))

    # 2. If `--verify-only`, run check_only=True with per-worker atomic 45m SHA-256 cache (evicting expired entries)
    if verify_only:
        cache_path = cfg.paths.claims_dir / f"atomic_verify_cache_{w}.json"
        now = time.time()
        cache: dict[str, float] = {}
        if cache_path.is_file():
            try:
                raw_c = json.loads(cache_path.read_text(encoding="utf-8"))
                if isinstance(raw_c, dict):
                    cache = {k: float(v) for k, v in raw_c.items() if (now - float(v)) < 2700}
            except Exception:
                cache = {}

        backend = load_backend(cfg)
        chain_hash = hashlib.sha256()
        for pid, _, fpath in resolved:
            chain_hash.update(pid.encode("utf-8"))
            chain_hash.update(fpath.read_bytes())
            key = f"{pid}:{chain_hash.hexdigest()[:20]}"
            now = time.time()
            if key in cache and (now - cache[key]) < 2700:
                print(f"[cached] {pid} already checked (<45m ago, hash unchanged)")
                continue
            print(f"[atomic-check] {pid} ({fpath.stat().st_size / 1024:.1f} KiB)...")
            vres = backend.verify(
                VerifyRequest(
                    submitter_name=f"atomic-{w}",
                    problem_id=pid,
                    proof_path=fpath,
                    oma_dir=w_oma,
                    fc_dir=w_fc,
                    check_only=True,
                )
            )
            if vres.exit_code != 0:
                print(f"ATOMIC_VERIFY_FAILED on {pid} (rc={vres.exit_code}, {vres.elapsed_sec:.1f}s):", file=sys.stderr)
                print(vres.output[-1500:], file=sys.stderr)
                return vres.exit_code
            cache[key] = now
            atomic_write_text(cache_path, json.dumps(cache, indent=2) + "\n")
            print(f"[ok] {pid} checked in {vres.elapsed_sec:.1f}s")

        print(f"ATOMIC_VERIFY_ONLY_PASS: all {len(resolved)} item(s) clean (queue.tsv untouched).")
        return 0

    # 3. Live mode: queue one atomic multi-file bundle into handoff/pending/ for the background submitter daemon!
    epoch = int(time.time())
    nonce = uuid.uuid4().hex[:6]
    bundle_root = ancestor_ids(resolved[0][0])[-1] if resolved else "atomic"
    bundle_tag = f"{epoch}_{os.getpid()}_{nonce}_{w_dir}_{bundle_root}__atomic"

    bundle_items: list[dict[str, Any]] = []
    leases_to_unlink: list[Path] = []
    for idx, (pid, kind, fpath) in enumerate(resolved):
        _sync_prereqs_to_submitters(cfg, w, pid)
        stage_name = f"{bundle_tag}_{idx:02d}_{pid}.lean"
        dst_stage = cfg.paths.handoff_pending / stage_name
        atomic_write_bytes(dst_stage, fpath.read_bytes())
        sha = _sha256_file(dst_stage)

        lf = w_oma / ".oma" / "leases" / lease_target_id(pid)
        lease_u = ""
        if lf.is_file():
            lease_u = lf.read_text(encoding="utf-8", errors="replace").strip()
            leases_to_unlink.append(lf)

        bundle_items.append(
            {
                "problem": pid,
                "kind": kind,
                "stage_file": stage_name,
                "sha256": sha,
                "bytes": dst_stage.stat().st_size,
                "lease": lease_u,
            }
        )

    meta = {
        "bundle_type": "atomic_multi",
        "problem": resolved[0][0],
        "root": bundle_root,
        "worker": w_dir,
        "solver": w,
        "handoff_utc": utc_now_iso(),
        "items": bundle_items,
    }
    final_json = cfg.paths.handoff_pending / f"{bundle_tag}.json"
    atomic_write_text(final_json, json.dumps(meta, indent=2) + "\n")

    for lf in leases_to_unlink:
        lf.unlink(missing_ok=True)

    # Release item locks AND any shared ancestor/root lock owned by worker `w` (C1.28)
    to_release = list(dict.fromkeys([pid for pid, _, _ in resolved] + ancestor_ids(resolved[0][0])))
    for pid in to_release:
        lp = cfg.paths.claims_dir / f"{pid}.lock"
        if lp.is_file():
            release_problem(cfg, w, pid)

    log_event(cfg, w, "atomic_handoff", count=len(resolved), items=[p for p, _, _ in resolved])
    print(f"ATOMIC_HANDED_OFF: {len(resolved)} ordered item(s) -> submitter daemon ({final_json.name})")
    print("Move immediately to your next target!")
    return 0
