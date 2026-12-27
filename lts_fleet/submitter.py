"""Non-blocking proof handoff, resilient background submitter daemon, and daemon-queued atomic multi-file submit."""
from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .backend import VerifyRequest, VerifyResult, load_backend
from .backends import inject_transfer_batch_blobs
from .claims import (
    add_raced_cache,
    ancestor_ids,
    check_live_race_status,
    check_local_upstream_merged,
    clean_problem_id,
    find_sibling_batch_hit,
    heartbeat_worker_locks,
    is_paused,
    is_reduction_id,
    lease_target_id,
    list_active_locks,
    load_sibling_batch_index,
    read_external_blocker,
    reduction_prefix_of,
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
from .http_util import release_desk_lease, sync_github_fork_upstream
from .lean_ops import (
    check_max_proof_bytes,
    index_track_upstream_statement,
    lean_mod_name,
    prerequisite_chain,
    run_upstream_lint,
    strip_lean_comments,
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
_MAX_INPLACE_VERIFY_RETRIES = 3
VERIFY_CACHE_TTL_SEC = 7200

_HEX_BLOB_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_TICKET_NAME_RE = re.compile(r"^(\d+)_(\d+)_([0-9a-zA-Z]+)\.ticket$")
_FC_IMPORT_RE = re.compile(
    r"^[ \t]*(?:(?:public|meta|private)[ \t]+)?import[ \t]+(?:all[ \t]+)?"
    r"(FormalConjectures(?:\.(?:«[^«»\r\n.]+»|[A-Za-z0-9_']+))+)",
    re.M,
)
_TRANSIENT_VERIFY_ERROR_RE = re.compile(
    r"Fatal glibc error|"
    r"__pthread_mutex_cond_lock|"
    r"pthread_mutex_lock|"
    r"\bexit(?:ed)?(?:\s+code)?\s*[:=]?\s*134\b|"
    r"\b(?:http(?:/\d+(?:\.\d+)?)?|status|code)\s*[:=]?\s*429\b|"
    r"too many requests|"
    r"could not verify .* on upstream main|"
    r"could not read .*fork|"
    r"failed to read file|"
    r"std::bad_alloc|"
    r"try again|"
    r"try submitting again later|"
    r"Operation too slow|"
    r"Connection reset|"
    r"Connection timed out|"
    r"TLS handshake|"
    r"502 Bad Gateway|"
    r"503 Service Unavailable|"
    r"504 Gateway Timeout",
    re.I,
)
_SITE_CAP_OR_PR_FALLBACK_RE = re.compile(
    r"site.*(?:cap|limit|full|quota|busy|unavailable|wait)|"
    r"falling back to (?:pr|pull request)|"
    r"opening (?:a )?pull request|"
    r"PR fallback|"
    r"could not read .*fork|"
    r"fork.*behind|"
    r"merge-upstream|"
    r"non-fast-forward",
    re.I,
)
_FORK_STALE_RETRY_RE = re.compile(r"could not read .*fork|fork.*behind|non-fast-forward", re.I)
_PROOF_RACED_RE = re.compile(r"is already on upstream main|already solved on main|already proved:", re.I)
_INFRA_REQUEUE_RE = re.compile(
    r"cannot read a complete|another tools/oma\.sh in this clone is using the batch|SLOT_WAIT_TIMEOUT",
    re.I,
)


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


def _sync_prereqs_to_submitters(
    cfg: FleetConfig,
    worker: str,
    problem_id: str,
    *,
    exclude_reductions: set[str] | None = None,
) -> None:
    w_oma = cfg.paths.worker_oma(worker)
    w_fc = cfg.paths.worker_fc(worker)
    sub_dirs = sorted(
        p for p in cfg.paths.workers_dir.glob("submitter*") if p.is_dir() and (p / "open-math-agents").is_dir()
    )
    if not sub_dirs:
        return
    root_id, reds = prerequisite_chain(problem_id)
    skip_reds = exclude_reductions or set()

    for st in sub_dirs:
        t_oma = st / "open-math-agents"
        t_fc = st / "formal-conjectures"
        for rid in reds:
            if rid not in skip_reds:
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

    # 0. Configured max_proof_bytes cap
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


def _cleanup_dead_batch_locks(sub_oma: Path, *, after_kill: bool = False) -> list[str]:
    """Remove dead-PID (or post-kill) `.oma/batch/lock` and `.oma/batch/send.lock` directories immediately."""
    cleaned: list[str] = []
    bdir = sub_oma / ".oma" / "batch"
    if not bdir.is_dir():
        return cleaned
    now = time.time()
    for lname in ("lock", "send.lock"):
        ldir = bdir / lname
        if not ldir.is_dir():
            continue
        pid_f = ldir / "pid"
        should_remove = False
        if pid_f.is_file():
            try:
                raw_pid = pid_f.read_text(encoding="utf-8", errors="replace").strip()
                pid = int(raw_pid)
                if pid > 0:
                    if not pid_is_alive(pid, treat_permission_error_alive=(sys.platform == "win32")):
                        should_remove = True
                else:
                    should_remove = after_kill or (now - ldir.stat().st_mtime) > 30.0
            except Exception:
                try:
                    should_remove = after_kill or (now - ldir.stat().st_mtime) > 30.0
                except OSError:
                    should_remove = after_kill
        else:
            try:
                should_remove = after_kill or (now - ldir.stat().st_mtime) > 30.0
            except OSError:
                should_remove = after_kill

        if should_remove:
            shutil.rmtree(ldir, ignore_errors=True)
            if not ldir.exists():
                cleaned.append(f".oma/batch/{lname}")
    return cleaned


def _cleanup_stale_git_and_batch_locks(cfg: FleetConfig, sub_oma: Path) -> list[str]:
    """Remove leftover Git ref locks and dead-PID `.oma/batch/{lock,send.lock}` dirs on recovery."""
    cleaned = _cleanup_dead_batch_locks(sub_oma, after_kill=False)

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


def _is_remote_unavailable(exit_code: int, output: str) -> bool:
    """Return True when a remote offload backend reports temporary unavailability (`REMOTE_UNAVAILABLE` / exit 75)."""
    if exit_code == 75:
        return True
    return "REMOTE_UNAVAILABLE" in (output or "")


def _is_transient_verify_error(exit_code: int, output: str) -> bool:
    """Classify transient runtime/network/glibc-NPTL verification failures safe to retry in-place."""
    if exit_code == 0 or _is_remote_unavailable(exit_code, output):
        return False
    if exit_code in (134, -6):
        return True
    return bool(_TRANSIENT_VERIFY_ERROR_RE.search(output or ""))


def _verify_with_inplace_retries(
    backend: Any,
    req: VerifyRequest,
    *,
    batch_dir: Path | None = None,
    sub_oma: Path | None = None,
    max_retries: int = _MAX_INPLACE_VERIFY_RETRIES,
    base_backoff_sec: float = 2.0,
    on_retry: Any = None,
) -> VerifyResult:
    """Run `backend.verify(req)` with up to `max_retries` in-place retries and exponential backoff."""
    attempt = 0
    while True:
        if batch_dir is not None and not req.check_only:
            normalize_batch_tsv_crlf(batch_dir)
        vres = backend.verify(req)
        if vres.exit_code == 0 or _is_remote_unavailable(vres.exit_code, vres.output):
            return vres
        if attempt < max_retries and _is_transient_verify_error(vres.exit_code, vres.output):
            attempt += 1
            if sub_oma is not None:
                _cleanup_dead_batch_locks(sub_oma, after_kill=False)
            delay = min(16.0, base_backoff_sec * (2 ** (attempt - 1)))
            if callable(on_retry):
                on_retry(attempt, max_retries, delay, vres)
            time.sleep(delay)
            continue
        return vres


def _maybe_inject_transfer_batch(cfg: FleetConfig, sub_oma: Path, vres: Any) -> tuple[bool, str]:
    """Inject remote offload `VerifyResult.transfer_batch` blobs into the local warm git object store."""
    tb = getattr(vres, "transfer_batch", None)
    if not isinstance(tb, dict) or not tb:
        return True, ""
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    try:
        inject_transfer_batch_blobs(sub_oma, tb, git_bin=git_bin)
        return True, ""
    except Exception as exc:
        return False, str(exc)


# ---------- 2-hour exact-SHA256 verification cache (live atomic_multi + --verify-only) ----------


def _git_blob_sha1(data: bytes) -> str:
    header = f"blob {len(data)}\x00".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def _normalize_hash_spec(val: Any) -> Any:
    if val is None:
        return []
    if isinstance(val, dict):
        return [[str(k), str(v)] for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))]
    if isinstance(val, (list, tuple)):
        out: list[Any] = []
        for entry in val:
            if isinstance(entry, (list, tuple)) and len(entry) == 2:
                out.append([str(entry[0]), str(entry[1])])
            else:
                out.append(str(entry))
        return out
    return [str(val)]


def _fc_module_to_rel_path(module_name: str) -> Path | None:
    """Map a `FormalConjectures.*` Lean module name to a safe relative `.lean` path."""
    parts: list[str] = []
    for seg in (module_name or "").strip().split("."):
        cleaned = seg.replace("«", "").replace("»", "").strip()
        if not cleaned or cleaned in (".", "..") or "/" in cleaned or "\\" in cleaned:
            return None
        parts.append(cleaned)
    if len(parts) < 2 or parts[0] != "FormalConjectures":
        return None
    parts[-1] = f"{parts[-1]}.lean"
    return Path(*parts)


def _resolve_git_head_sha(repo_dir: Path, *, git_bin: str = "git") -> str:
    """Return `HEAD` commit SHA for `repo_dir` when `.git` exists (with offline `.git/HEAD` fallback)."""
    dot_git = repo_dir / ".git"
    if not dot_git.exists():
        return ""
    try:
        res = run_managed_subprocess(
            [git_bin, "-C", str(repo_dir), "rev-parse", "HEAD"],
            timeout=5,
        )
        if res.returncode == 0:
            sha = res.stdout.strip()
            if sha:
                return sha
    except Exception:
        pass
    try:
        git_dir = dot_git
        if dot_git.is_file():
            first = dot_git.read_text(encoding="utf-8", errors="replace").strip()
            if first.lower().startswith("gitdir:"):
                raw_gd = first.split(":", 1)[1].strip()
                gd = Path(raw_gd)
                git_dir = gd if gd.is_absolute() else (repo_dir / gd).resolve()
        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            return ""
        head_txt = head_file.read_text(encoding="utf-8", errors="replace").strip()
        if head_txt.startswith("ref:"):
            ref_rel = head_txt.split(":", 1)[1].strip()
            ref_file = git_dir / ref_rel
            if ref_file.is_file():
                val = ref_file.read_text(encoding="utf-8", errors="replace").strip()
                if val:
                    return val
            commondir_f = git_dir / "commondir"
            if commondir_f.is_file():
                cd_raw = commondir_f.read_text(encoding="utf-8", errors="replace").strip()
                cd = Path(cd_raw)
                cd = cd if cd.is_absolute() else (git_dir / cd).resolve()
                ref_file = cd / ref_rel
                if ref_file.is_file():
                    val = ref_file.read_text(encoding="utf-8", errors="replace").strip()
                    if val:
                        return val
        return head_txt
    except OSError:
        return ""


def _atomic_item_cache_key(
    item_id: str,
    rel_path: str,
    file_bytes: bytes,
    prereq_hashes: Any,
    earlier_hashes: Any,
) -> str:
    """Compute a deterministic SHA-256 verification cache key for an atomic batch item."""
    file_sha = hashlib.sha256(file_bytes).hexdigest()
    payload = {
        "v": 3,
        "item_id": clean_problem_id(str(item_id)),
        "rel_path": str(rel_path).replace("\\", "/"),
        "file_sha256": file_sha,
        "prereq_hashes": _normalize_hash_spec(prereq_hashes),
        "earlier_hashes": _normalize_hash_spec(earlier_hashes),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _collect_item_prereq_hashes(
    oma_dir: Path,
    item_id: str,
    *,
    fc_dir: Path | None = None,
    file_bytes: bytes | None = None,
    git_bin: str = "git",
) -> dict[str, str]:
    """Hash statement, ancestor reductions, toolchain, lint, catalog, problem metadata, and FormalConjectures deps."""
    pid = clean_problem_id(item_id)
    root_id, reds = prerequisite_chain(pid)
    hashes: dict[str, str] = {}

    def _hash_if_file(key: str, path: Path) -> None:
        if path.is_file():
            try:
                hashes[key] = _sha256_file(path)
            except OSError:
                pass

    eff_fc = fc_dir
    if eff_fc is None:
        sib_fc = oma_dir.parent / "formal-conjectures"
        if sib_fc.is_dir():
            eff_fc = sib_fc

    lean_texts: list[str] = []
    if file_bytes is not None:
        lean_texts.append(file_bytes.decode("utf-8", errors="replace"))
    else:
        for cand in (oma_dir / "reductions" / f"{pid}.lean", oma_dir / "proofs" / f"{pid}.lean"):
            if cand.is_file():
                try:
                    lean_texts.append(cand.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    pass
                break

    stmt = oma_dir / "statements" / f"{root_id}.lean"
    if stmt.is_file():
        _hash_if_file(f"statements/{root_id}.lean", stmt)
        try:
            lean_texts.append(stmt.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass

    for rid in reds:
        if rid == pid:
            continue
        rf = oma_dir / "reductions" / f"{rid}.lean"
        if rf.is_file():
            _hash_if_file(f"reductions/{rid}.lean", rf)
            try:
                lean_texts.append(rf.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                pass

    if eff_fc is not None:
        _hash_if_file("fc/lean-toolchain", eff_fc / "lean-toolchain")
    _hash_if_file("oma/lean-toolchain", oma_dir / "lean-toolchain")
    _hash_if_file("tools/lint.py", oma_dir / "tools" / "lint.py")
    _hash_if_file("data/catalog.json", oma_dir / "data" / "catalog.json")
    _hash_if_file(f"content/proposals/{root_id}.json", oma_dir / "content" / "proposals" / f"{root_id}.json")
    _hash_if_file(
        f"content/physics/problems/{root_id}.json",
        oma_dir / "content" / "physics" / "problems" / f"{root_id}.json",
    )

    if eff_fc is not None and eff_fc.is_dir():
        fc_head = _resolve_git_head_sha(eff_fc, git_bin=git_bin)
        if fc_head:
            hashes["fc/.git/HEAD"] = fc_head

        pending_rels: list[Path] = []
        seen_rels: set[Path] = set()

        def _enqueue_fc_imports(raw_txt: str) -> None:
            stripped = strip_lean_comments(raw_txt)
            for m in _FC_IMPORT_RE.finditer(stripped):
                rel = _fc_module_to_rel_path(m.group(1))
                if rel is not None and rel not in seen_rels:
                    seen_rels.add(rel)
                    pending_rels.append(rel)

        for txt in lean_texts:
            _enqueue_fc_imports(txt)

        cat_path = oma_dir / "data" / "catalog.json"
        if cat_path.is_file():
            try:
                raw_cat = json.loads(cat_path.read_text(encoding="utf-8", errors="replace"))
                cat_items = raw_cat if isinstance(raw_cat, list) else raw_cat.get("problems", [])
                if isinstance(cat_items, list):
                    for entry in cat_items:
                        if isinstance(entry, dict) and str(entry.get("id", "")) == root_id:
                            mod_name = str(entry.get("module") or "").strip()
                            if mod_name.startswith("FormalConjectures."):
                                rel = _fc_module_to_rel_path(mod_name)
                                if rel is not None and rel not in seen_rels:
                                    seen_rels.add(rel)
                                    pending_rels.append(rel)
                            break
            except Exception:
                pass

        max_fc_files = 64
        idx = 0
        while idx < len(pending_rels) and idx < max_fc_files:
            rel = pending_rels[idx]
            idx += 1
            fc_file = eff_fc / rel
            if fc_file.is_file():
                _hash_if_file(f"fc/{rel.as_posix()}", fc_file)
                if len(pending_rels) < max_fc_files:
                    try:
                        _enqueue_fc_imports(fc_file.read_text(encoding="utf-8", errors="replace"))
                    except OSError:
                        pass

    return hashes


def _load_verify_cache_entry(
    cfg: FleetConfig,
    cache_key: str,
    *,
    expected_bytes: bytes | None = None,
    ttl_sec: int = VERIFY_CACHE_TTL_SEC,
) -> dict[str, Any] | None:
    """Load a fresh (`<= ttl_sec`) verification cache record from `claims/verify_cache/<sha256>.json`."""
    cpath = cfg.paths.verify_cache_dir / f"{cache_key}.json"
    if not cpath.is_file():
        return None
    try:
        rec = json.loads(cpath.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None
    if not isinstance(rec, dict):
        return None
    try:
        ts_epoch = float(rec.get("ts_epoch", 0.0))
    except (TypeError, ValueError):
        return None
    now = time.time()
    if ts_epoch <= 0.0 or (now - ts_epoch) > float(ttl_sec):
        cpath.unlink(missing_ok=True)
        return None

    item_id = clean_problem_id(str(rec.get("item_id") or ""))
    rel_path = str(rec.get("rel_path") or "").replace("\\", "/")
    blob_b64 = rec.get("blob_b64")
    blob_sha = str(rec.get("blob_sha") or "").strip().lower()
    if not item_id or not rel_path or not isinstance(blob_b64, str) or not blob_b64:
        return None
    try:
        raw_blob = base64.b64decode(blob_b64.encode("ascii"), validate=True)
    except Exception:
        return None
    if expected_bytes is not None and raw_blob != expected_bytes:
        return None
    if blob_sha and _HEX_BLOB_RE.fullmatch(blob_sha) and len(blob_sha) == 40:
        if _git_blob_sha1(raw_blob) != blob_sha:
            return None
    return rec


def _save_verify_cache_entry(
    cfg: FleetConfig,
    cache_key: str,
    *,
    item_id: str,
    rel_path: str,
    queue_row: str,
    blob_bytes: bytes,
    blob_sha: str = "",
    ts_epoch: float | None = None,
) -> Path:
    """Atomically write a verified item record into `claims/verify_cache/<sha256>.json`."""
    cfg.paths.verify_cache_dir.mkdir(parents=True, exist_ok=True)
    now = float(time.time() if ts_epoch is None else ts_epoch)
    clean_sha = (blob_sha or "").strip().lower()
    if not _HEX_BLOB_RE.fullmatch(clean_sha):
        clean_sha = _git_blob_sha1(blob_bytes)
    clean_rel = str(rel_path).replace("\\", "/")
    clean_id = clean_problem_id(item_id)
    row_str = (queue_row or "").rstrip("\r\n")
    if not row_str:
        row_str = f"{int(now)}\t{clean_rel}\t{clean_sha}\t{lease_target_id(clean_id)}\tnone"
    rec = {
        "ts_epoch": round(now, 3),
        "item_id": clean_id,
        "rel_path": clean_rel,
        "queue_row": row_str,
        "blob_sha": clean_sha,
        "blob_b64": base64.b64encode(blob_bytes).decode("ascii"),
    }
    dst = cfg.paths.verify_cache_dir / f"{cache_key}.json"
    atomic_write_text(dst, json.dumps(rec, separators=(",", ":")) + "\n")
    return dst


def _extract_queued_row_and_blob(
    oma_dir: Path,
    item_id: str,
    rel_path: str,
    file_bytes: bytes,
    lease_token: str = "",
) -> tuple[str, str, bytes]:
    """Extract the verified `queue.tsv` row and blob bytes for `rel_path` (synthesizing canonical 5-col row if needed)."""
    batch_dir = oma_dir / ".oma" / "batch"
    q_path = batch_dir / "queue.tsv"
    clean_rel = str(rel_path).replace("\\", "/")
    matched_row = ""
    if q_path.is_file():
        try:
            for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines():
                s = ln.rstrip("\r\n")
                if not s:
                    continue
                cols = s.split("\t")
                if (len(cols) >= 2 and cols[1] == clean_rel) or (cols and cols[0] == clean_rel):
                    matched_row = s
        except OSError:
            pass

    blob_sha = ""
    blob_bytes = file_bytes
    if matched_row:
        cols = matched_row.split("\t")
        if len(cols) == 5 and cols[0].isdigit() and _HEX_BLOB_RE.fullmatch(cols[2].strip().lower()):
            blob_sha = cols[2].strip().lower()
            bf = batch_dir / "files" / blob_sha
            if bf.is_file():
                try:
                    blob_bytes = bf.read_bytes()
                except OSError:
                    blob_bytes = file_bytes
            return matched_row, blob_sha, blob_bytes

    blob_sha = _git_blob_sha1(file_bytes)
    eff_lease = re.sub(r"[\t\r\n]+", "", (lease_token or "").strip()) or "none"
    synth_row = f"{int(time.time())}\t{clean_rel}\t{blob_sha}\t{lease_target_id(item_id)}\t{eff_lease}"
    return synth_row, blob_sha, blob_bytes


def _materialize_cached_batch_item(
    cfg: FleetConfig,
    oma_dir: Path,
    entry: dict[str, Any],
    *,
    lease_token: str = "",
) -> str:
    """Materialize a cached verified item directly into `.oma/batch/` with refreshed epoch and active lease."""
    blob_bytes = base64.b64decode(str(entry["blob_b64"]).encode("ascii"), validate=True)
    rel_path = str(entry["rel_path"]).replace("\\", "/")
    item_id = clean_problem_id(str(entry["item_id"]))
    blob_sha = str(entry.get("blob_sha") or "").strip().lower()

    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    if (oma_dir / ".git").exists():
        proc = subprocess.run(
            [git_bin, "-C", str(oma_dir), "hash-object", "-w", "--stdin"],
            input=blob_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
        if proc.returncode != 0:
            err = (
                proc.stderr.decode("utf-8", errors="replace")
                or proc.stdout.decode("utf-8", errors="replace")
            ).strip()[:200]
            raise RuntimeError(f"git hash-object -w failed while materializing cached {rel_path}: {err}")
        actual_sha = proc.stdout.decode("utf-8", errors="replace").strip().lower()
        if not _HEX_BLOB_RE.fullmatch(actual_sha):
            raise RuntimeError(f"Unexpected git blob sha for cached {rel_path}: {actual_sha!r}")
        if blob_sha and len(blob_sha) == len(actual_sha) and blob_sha != actual_sha:
            raise ValueError(f"Cached blob SHA mismatch for {rel_path}: {blob_sha} != {actual_sha}")
        blob_sha = actual_sha
    elif not _HEX_BLOB_RE.fullmatch(blob_sha):
        blob_sha = _git_blob_sha1(blob_bytes)

    batch_dir = oma_dir / ".oma" / "batch"
    files_dir = batch_dir / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    bf = files_dir / blob_sha
    if not bf.is_file() or bf.stat().st_size != len(blob_bytes):
        atomic_write_bytes(bf, blob_bytes)

    now_epoch = str(int(time.time()))
    eff_lease = re.sub(r"[\t\r\n]+", "", (lease_token or "").strip()) or "none"
    raw_row = str(entry.get("queue_row") or "").rstrip("\r\n")
    cols = raw_row.split("\t") if raw_row else []
    if len(cols) == 5:
        target_col = cols[3].strip() or lease_target_id(item_id)
        refreshed_row = "\t".join([now_epoch, rel_path, blob_sha, target_col, eff_lease])
    else:
        refreshed_row = "\t".join([now_epoch, rel_path, blob_sha, lease_target_id(item_id), eff_lease])

    q_path = batch_dir / "queue.tsv"
    existing_lines: list[str] = []
    if q_path.is_file():
        try:
            for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines():
                s = ln.rstrip("\r\n")
                if not s:
                    continue
                row_cols = s.split("\t")
                row_rel = row_cols[1] if len(row_cols) >= 2 and row_cols[0].isdigit() else row_cols[0]
                if row_rel == rel_path:
                    continue
                existing_lines.append(s)
        except OSError:
            existing_lines = []
    existing_lines.append(refreshed_row)
    atomic_write_bytes(q_path, ("\n".join(existing_lines) + "\n").encode("utf-8"))

    if eff_lease != "none" and _is_safe_lease_filename(eff_lease):
        beats_dir = batch_dir / "beats"
        beats_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(beats_dir / eff_lease, now_epoch + "\n")
    return refreshed_row


def _is_safe_lease_filename(token: str) -> bool:
    return bool(token) and token not in (".", "..") and "/" not in token and "\\" not in token


def _collect_tsv_leases(raw_bytes: bytes | None) -> set[str]:
    out: set[str] = set()
    if not raw_bytes:
        return out
    for ln in raw_bytes.decode("utf-8", errors="replace").splitlines():
        s = ln.strip()
        if not s:
            continue
        cols = s.split("\t")
        if len(cols) >= 5:
            tok = cols[4].strip()
            if tok and tok.lower() != "none":
                out.add(tok)
    return out


# ---------- 2-phase upstream-conflict guard, foreign-claim guard, & lock heartbeating ----------


def _check_upstream_conflicts(
    cfg: FleetConfig,
    oma_dir: Path,
    rel_paths: list[str],
    *,
    fetch: bool = True,
    timeout_sec: int = 25,
) -> list[str]:
    """Run shallow blobless fetch + `git ls-tree --name-only upstream/main -- <rel_paths>` (bounded, non-fatal)."""
    clean_paths = list(
        dict.fromkeys(str(p).replace("\\", "/").lstrip("/") for p in rel_paths if str(p).strip())
    )
    if not clean_paths:
        return []
    repo_dir: Path | None = None
    if (oma_dir / ".git").exists():
        repo_dir = oma_dir
    elif (cfg.paths.oma_root / ".git").exists():
        repo_dir = cfg.paths.oma_root
    if repo_dir is None:
        return []

    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    if fetch:
        try:
            rem = run_managed_subprocess(
                [git_bin, "-C", str(repo_dir), "remote", "get-url", "upstream"],
                timeout=5,
            )
            if rem.returncode == 0 and rem.stdout.strip():
                fres = run_managed_subprocess(
                    [
                        git_bin,
                        "-C",
                        str(repo_dir),
                        "fetch",
                        "--depth=1",
                        "--filter=blob:none",
                        "--no-tags",
                        "upstream",
                        "+refs/heads/main:refs/remotes/upstream/main",
                    ],
                    timeout=timeout_sec,
                )
                if fres.returncode != 0 and re.search(
                    r"filter|uploadpack\.allowFilter|does not support",
                    f"{fres.stderr}\n{fres.stdout}",
                    re.I,
                ):
                    run_managed_subprocess(
                        [
                            git_bin,
                            "-C",
                            str(repo_dir),
                            "fetch",
                            "--depth=1",
                            "--no-tags",
                            "upstream",
                            "+refs/heads/main:refs/remotes/upstream/main",
                        ],
                        timeout=timeout_sec,
                    )
        except Exception:
            pass

    try:
        ls_res = run_managed_subprocess(
            [git_bin, "-C", str(repo_dir), "ls-tree", "--name-only", "upstream/main", "--", *clean_paths],
            timeout=min(15, timeout_sec),
        )
        if ls_res.returncode != 0:
            return []
        hits: list[str] = []
        seen: set[str] = set()
        for line in ls_res.stdout.splitlines():
            p = line.strip()
            if p and p not in seen:
                seen.add(p)
                hits.append(p)
        return hits
    except Exception:
        return []


def _atomic_conflict_rel_paths(items: list[tuple[str, str]]) -> list[str]:
    """Build relative paths to check on `upstream/main` for an atomic batch.

    Includes every submitted item's exact path (including reductions being submitted) plus
    non-reduction ancestor proofs (e.g., root `proofs/<root>.lean`), without falsely flagging
    an already-merged prerequisite reduction when only its child leaves are being submitted.
    """
    paths: list[str] = []
    seen: set[str] = set()

    def _add(rp: str) -> None:
        if rp not in seen:
            seen.add(rp)
            paths.append(rp)

    for raw_pid, kind in items:
        pid = clean_problem_id(raw_pid)
        if not pid:
            continue
        _add(f"{'reductions' if kind == 'reduction' else 'proofs'}/{pid}.lean")
        for anc in ancestor_ids(pid):
            if anc != pid and not is_reduction_id(anc):
                _add(f"proofs/{anc}.lean")
    return paths


def _item_and_ancestor_lock_ids(item_ids: list[str]) -> list[tuple[str, list[str]]]:
    """For each item ID, return `(clean_id, [clean_id, reduction_parent?, ancestors..., root])`."""
    out: list[tuple[str, list[str]]] = []
    for raw in item_ids:
        pid = clean_problem_id(raw)
        if not pid:
            continue
        chain: list[str] = []
        for cid in ancestor_ids(pid):
            if cid not in chain:
                chain.append(cid)
            rpref = reduction_prefix_of(cid)
            if rpref and rpref not in chain:
                chain.append(rpref)
        out.append((pid, chain))
    return out


def _compute_top_level_parents(item_ids: list[str]) -> list[str]:
    """Return top-most reduction parent targets across `item_ids` (excluding nested sub-reductions)."""
    parents: set[str] = set()
    for raw in item_ids:
        pid = clean_problem_id(raw)
        if not pid:
            continue
        m = re.match(r"^(.+)\.R\d+$", pid)
        if m:
            parents.add(m.group(1))
    top: list[str] = []
    for p in sorted(parents):
        if not any(other != p and p.startswith(f"{other}.") for other in parents):
            top.append(p)
    return top


def _find_foreign_claim_conflicts(
    cfg: FleetConfig,
    worker: str,
    item_ids: list[str],
) -> list[tuple[str, str, str]]:
    """Return `[(item_id, locked_id, foreign_solver), ...]` if any item/ancestor/descendant is locked by another worker."""
    try:
        w = normalize_worker_id(worker, allow_empty=True)
    except ValueError:
        w = ""
    active = list_active_locks(cfg)
    foreign_by_prob: dict[str, str] = {}
    for lock in active:
        solver = str(lock.get("solver") or "").strip()
        prob = clean_problem_id(str(lock.get("problem") or ""))
        if prob and solver and solver != w:
            foreign_by_prob[prob] = solver
    if not foreign_by_prob:
        return []

    conflicts: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    top_parents = _compute_top_level_parents(item_ids)
    for pid, chain in _item_and_ancestor_lock_ids(item_ids):
        for anc in chain:
            owner = foreign_by_prob.get(anc)
            if owner:
                rec = (pid, anc, owner)
                if rec not in seen:
                    seen.add(rec)
                    conflicts.append(rec)
        # Descendant conflict: another solver holds a child inside an item we are submitting
        pref = f"{pid}."
        for f_prob, f_owner in foreign_by_prob.items():
            if f_prob.startswith(pref):
                rec = (pid, f_prob, f_owner)
                if rec not in seen:
                    seen.add(rec)
                    conflicts.append(rec)
    for tp in top_parents:
        tp_owner = foreign_by_prob.get(tp)
        if tp_owner:
            rec = (tp, tp, tp_owner)
            if rec not in seen:
                seen.add(rec)
                conflicts.append(rec)
        tp_pref = f"{tp}."
        for f_prob, f_owner in foreign_by_prob.items():
            if f_prob.startswith(tp_pref):
                rec = (tp, f_prob, f_owner)
                if rec not in seen:
                    seen.add(rec)
                    conflicts.append(rec)
    return conflicts


def _ensure_atomic_parent_locks(
    cfg: FleetConfig,
    worker: str,
    item_ids: list[str],
) -> tuple[bool, list[str], str]:
    """Atomically ensure `claims/<top_parent>.lock` exists for `worker` so in-flight atomic batches are visible to siblings."""
    w = normalize_worker_id(worker, allow_empty=False)
    top_parents = _compute_top_level_parents(item_ids)
    if not top_parents:
        return True, [], ""
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    auto_created: list[str] = []
    for tp in top_parents:
        lp = cfg.paths.claims_dir / f"{tp}.lock"
        payload = (
            json.dumps(
                {
                    "problem": tp,
                    "solver": w,
                    "claimed_utc": utc_now_iso(),
                    "pid": os.getpid(),
                    "source": "atomic_submit",
                },
                separators=(",", ":"),
            )
            + "\n"
        )
        try:
            fd = os.open(str(lp), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, payload.encode("utf-8"))
                try:
                    os.fsync(fd)
                except OSError:
                    pass
            finally:
                os.close(fd)
            auto_created.append(tp)
        except FileExistsError:
            try:
                meta = json.loads(lp.read_text(encoding="utf-8", errors="replace"))
                owner = normalize_worker_id(str(meta.get("solver", ""))) if isinstance(meta, dict) and meta.get("solver") else ""
            except Exception:
                owner = ""
            if owner == w:
                try:
                    os.utime(lp, None)
                except OSError:
                    pass
                continue
            for created_tp in auto_created:
                (cfg.paths.claims_dir / f"{created_tp}.lock").unlink(missing_ok=True)
            return False, [], f"FOREIGN_CLAIM_ABORT: top-level parent {tp} is already claimed by worker '{owner or 'unknown'}'"
    return True, auto_created, ""


def _heartbeat_atomic_batch_locks(cfg: FleetConfig, worker: str, item_ids: list[str]) -> int:
    """Refresh mtime on worker claim locks (batch items, reduction parents, and roots) during long atomic batches."""
    try:
        w = normalize_worker_id(worker, allow_empty=True)
    except ValueError:
        return 0
    if not w:
        return 0
    touched = 0
    try:
        touched = heartbeat_worker_locks(cfg, w)
    except Exception:
        touched = 0

    # Ensure matching claims/*.lock files owned by `w` for batch items + reduction parents + roots are touched
    related_ids: set[str] = set()
    for _, chain in _item_and_ancestor_lock_ids(item_ids):
        related_ids.update(chain)
    for lock in list_active_locks(cfg):
        if lock.get("solver") != w:
            continue
        if clean_problem_id(str(lock.get("problem") or "")) in related_ids:
            lp = lock.get("lock_path")
            if isinstance(lp, Path):
                try:
                    os.utime(lp, None)
                except OSError:
                    pass
    return touched


# ---------- Strict nanosecond FIFO ticket queue for multi-lane atomic verification ----------


def _ticket_sort_key(path: Path) -> tuple[int, int, str]:
    m = _TICKET_NAME_RE.match(path.name)
    if m:
        return (int(m.group(1)), int(m.group(2)), path.name)
    return (sys.maxsize, sys.maxsize, path.name)


def _atomic_ticket_owner_is_alive(ticket_path: Path) -> bool:
    """Check whether the process owning `ticket_path` is still alive (using `resources.pid_is_alive`)."""
    allow_perm = sys.platform == "win32"
    meta: dict[str, Any] | None = None
    read_transient_err = False
    try:
        raw = ticket_path.read_text(encoding="utf-8", errors="replace").strip()
        if raw.startswith("{"):
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                meta = parsed
    except FileNotFoundError:
        return False
    except OSError:
        # Windows sharing violation (PermissionError) or transient I/O error while a peer writes/flushes:
        # fall back to filename PID check, and conservatively return True if unparseable!
        read_transient_err = True
    except Exception:
        meta = None

    if meta is not None and meta.get("pid") is not None:
        try:
            pid = int(meta["pid"])
        except (TypeError, ValueError):
            pid = 0
        if pid <= 0:
            return False
        rec_boot = str(meta.get("boot_id") or "")
        cur_boot = host_boot_id()
        if rec_boot and cur_boot and rec_boot != cur_boot:
            return False
        if not pid_is_alive(pid, treat_permission_error_alive=allow_perm):
            return False
        rec_start = str(meta.get("proc_start") or "")
        if rec_start:
            cur_start = process_start_id(pid)
            if cur_start and cur_start != rec_start:
                return False
        return True

    m = _TICKET_NAME_RE.match(ticket_path.name)
    if m:
        pid = int(m.group(2))
        if pid <= 0:
            return False
        return pid_is_alive(pid, treat_permission_error_alive=allow_perm)

    if read_transient_err:
        return True

    try:
        return (time.time() - ticket_path.stat().st_mtime) < 15.0
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _acquire_atomic_fifo_ticket(
    cfg: FleetConfig,
    label: str,
    timeout_sec: float = 900.0,
    *,
    poll_sec: float = 0.1,
) -> Path:
    """Acquire a strict nanosecond FIFO verification ticket in `cfg.paths.atomic_tickets_dir`."""
    tdir = cfg.paths.atomic_tickets_dir
    tdir.mkdir(parents=True, exist_ok=True)
    pid = os.getpid()
    boot = host_boot_id()
    pstart = process_start_id(pid)

    my_ticket: Path | None = None
    for _ in range(10):
        ts_ns = time.time_ns()
        nonce = uuid.uuid4().hex[:8]
        cand = tdir / f"{ts_ns:020d}_{pid}_{nonce}.ticket"
        payload = (
            json.dumps(
                {
                    "label": str(label or "atomic"),
                    "pid": pid,
                    "boot_id": boot,
                    "proc_start": pstart,
                    "ts_ns": ts_ns,
                    "ts_epoch": round(time.time(), 3),
                },
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
        try:
            fd = os.open(str(cand), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, payload)
                try:
                    os.fsync(fd)
                except OSError:
                    pass
            finally:
                os.close(fd)
            my_ticket = cand
            break
        except FileExistsError:
            continue

    if my_ticket is None:
        raise RuntimeError(f"Could not allocate atomic FIFO ticket in {tdir}")

    deadline = time.monotonic() + max(0.05, float(timeout_sec))
    try:
        while True:
            tickets = sorted(tdir.glob("*.ticket"), key=_ticket_sort_key)
            blocked = False
            for tp in tickets:
                if tp == my_ticket:
                    break
                if not _atomic_ticket_owner_is_alive(tp):
                    try:
                        tp.unlink(missing_ok=True)
                    except OSError:
                        blocked = True
                        break
                    continue
                blocked = True
                break
            if not blocked:
                return my_ticket
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Timed out after {timeout_sec:.0f}s waiting for atomic FIFO ticket ({label})"
                )
            time.sleep(min(max(0.01, float(poll_sec)), remaining))
    except BaseException:
        _release_atomic_fifo_ticket(my_ticket)
        raise


def _release_atomic_fifo_ticket(ticket_path: Path | None) -> None:
    """Release a previously acquired atomic FIFO verification ticket."""
    if ticket_path is None:
        return
    try:
        Path(ticket_path).unlink(missing_ok=True)
    except OSError:
        pass


def _has_site_wait_rows(batch_dir: Path) -> bool:
    return _count_tsv_rows(batch_dir / "site-wait.tsv") > 0


def _try_sync_fork_upstream(cfg: FleetConfig, reason: str) -> dict[str, Any] | None:
    """Best-effort fork `main` sync when `submission.fork_sync_enabled` is enabled."""
    sub_cfg = cfg.data.get("submission", {}) if isinstance(cfg.data, dict) else {}
    if isinstance(sub_cfg, dict) and not bool(sub_cfg.get("fork_sync_enabled", True)):
        return None
    try:
        res = sync_github_fork_upstream(cfg)
        if not res.get("ok") and not res.get("skipped"):
            print(
                f"[warn] fork sync ({reason}) did not succeed ({res.get('status')}): "
                f"{str(res.get('message') or '')[:160]}",
                file=sys.stderr,
                flush=True,
            )
        return res
    except Exception as exc:
        print(f"[warn] fork sync ({reason}) raised error: {exc}", file=sys.stderr, flush=True)
        return {"ok": False, "status": "error", "message": str(exc)}


def _run_oma_send(
    cfg: FleetConfig,
    sub_oma: Path,
    sub_fc: Path,
    watchdog_sec: int,
    *,
    sync_fork: bool = False,
) -> tuple[int, str]:
    """Run upstream `oma.sh send` with process-tree timeout cleanup, dual lockdir cleanup, fork sync, and CRLF fix."""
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
    _cleanup_dead_batch_locks(sub_oma, after_kill=False)
    normalize_batch_tsv_crlf(batch_dir)

    sub_cfg = cfg.data.get("submission", {}) if isinstance(cfg.data, dict) else {}
    if not isinstance(sub_cfg, dict):
        sub_cfg = {}
    submit_mode = str(sub_cfg.get("mode", "site")).strip().lower()
    fork_sync_enabled = bool(sub_cfg.get("fork_sync_enabled", True))
    fork_synced = False
    if fork_sync_enabled and (sync_fork or submit_mode == "pr" or _has_site_wait_rows(batch_dir)):
        _try_sync_fork_upstream(cfg, reason=("pr_mode" if submit_mode == "pr" else "pre_send_fallback"))
        fork_synced = True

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
        backoff_unit = float(sub_cfg.get("send_retry_backoff_sec", 15.0))
        if not math.isfinite(backoff_unit) or backoff_unit < 0.0:
            backoff_unit = 15.0
    except (TypeError, ValueError):
        backoff_unit = 15.0
    transient_send_re = re.compile(
        r"http\s*429|too many requests|rate limit|temporarily unavailable|connection reset|50[234]\b",
        re.I,
    )

    try:
        for attempt in range(3):
            normalize_batch_tsv_crlf(batch_dir)
            proc = run_managed_subprocess(
                [bash, str(oma_sh), "send"],
                cwd=sub_oma,
                env=env,
                timeout=watchdog_sec,
            )
            out = (proc.stdout + "\n" + proc.stderr).strip()
            if proc.timed_out:
                # Full child process tree is already killed by run_managed_subprocess; clean BOTH dead batch lockdirs!
                cleaned = _cleanup_dead_batch_locks(sub_oma, after_kill=True)
                clean_note = f" [cleaned {', '.join(cleaned)}]" if cleaned else ""
                return 124, f"WATCHDOG_TIMEOUT: oma.sh send exceeded {watchdog_sec}s{clean_note}\n{out}".strip()

            if fork_sync_enabled and not fork_synced and _SITE_CAP_OR_PR_FALLBACK_RE.search(out):
                _try_sync_fork_upstream(cfg, reason="site_cap_or_pr_fallback")
                fork_synced = True
                if attempt == 0 and proc.returncode != 0 and _FORK_STALE_RETRY_RE.search(out):
                    time.sleep(min(2.0, backoff_unit))
                    continue

            if proc.returncode == 0:
                return 0, out
            # Retry ONCE for local ref/index lock contention
            if attempt == 0 and re.search(r"cannot lock ref|index\.lock|Another git process", out, re.I):
                _cleanup_stale_git_and_batch_locks(cfg, sub_oma)
                time.sleep(min(3.0, backoff_unit))
                continue
            # Bounded LF-normalized retry (up to 3 total attempts) on transient HTTP 429 / network errors
            # while sending.tsv / queue.tsv still holds unsent rows
            has_pending = (_count_tsv_rows(batch_dir / "sending.tsv") > 0) or (_count_tsv_rows(batch_dir / "queue.tsv") > 0)
            if attempt < 2 and has_pending and transient_send_re.search(out):
                normalize_batch_tsv_crlf(batch_dir)
                delay = backoff_unit * (attempt + 1)
                if delay > 0:
                    time.sleep(delay)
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


def _move_atomic_bundle_to_dir(
    dst_dir: Path,
    staged_paths: list[Path],
    claimed_json: Path,
    orig_name: str,
    log_text: str = "",
) -> None:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for sp in staged_paths:
        if sp.is_file():
            try:
                sp.replace(dst_dir / sp.name)
            except OSError:
                pass
    if claimed_json.is_file():
        claimed_json.replace(dst_dir / orig_name)
    if log_text:
        atomic_write_text(dst_dir / f"{Path(orig_name).stem}.log", log_text)


def _process_atomic_multi_bundle(
    cfg: FleetConfig,
    backend: Any,
    sub_name: str,
    sub_oma: Path,
    sub_fc: Path,
    claimed_json: Path,
    orig_name: str,
    meta: dict[str, Any],
    *,
    out_state: dict[str, Any] | None = None,
) -> tuple[bool, bool]:
    """Process a queued atomic multi-file reduction+leaves bundle with 2h cache, FIFO ticket, and 2-phase conflict guards.

    Returns `(succeeded, need_flush)`.
    """
    items = meta.get("items") or []
    worker_tag = str(meta.get("worker", "unknown"))
    solver_raw = str(meta.get("solver") or worker_tag or "")
    try:
        solver_w = normalize_worker_id(solver_raw, allow_empty=True)
    except ValueError:
        solver_w = ""
    batch_dir = sub_oma / ".oma" / "batch"
    q_path = batch_dir / "queue.tsv"
    pre_queue = q_path.read_bytes() if q_path.is_file() else None
    staged_paths: list[Path] = []
    validated_items: list[tuple[str, str, Path, str, bytes]] = []
    staged_worktree_files: list[Path] = []
    staged_lease_files: list[Path] = []
    staged_beat_files: list[Path] = []
    beats_dir = batch_dir / "beats"
    pre_beat_files: set[Path] = (
        {p for p in beats_dir.iterdir() if p.is_file()} if beats_dir.is_dir() else set()
    )
    ticket_path: Path | None = None
    rolled_back = False

    def _release_bundle_desk_leases() -> None:
        seen_leases: set[str] = set()
        for p2, _, _, l2, _ in validated_items:
            eff_l2 = l2 if (l2 and l2 not in seen_leases) else ""
            if eff_l2:
                seen_leases.add(eff_l2)
            _cleanup_lease_on_drop(cfg, sub_oma, p2, eff_l2)

    def _rollback_atomic_stage(*, release_desk: bool = False) -> None:
        nonlocal rolled_back
        if rolled_back and not release_desk:
            return
        _rollback_queue_rows(batch_dir, pre_queue)
        for wf in staged_worktree_files:
            wf.unlink(missing_ok=True)
        for lf in staged_lease_files:
            lf.unlink(missing_ok=True)

        protected_leases = _collect_tsv_leases(pre_queue)
        sending_path = batch_dir / "sending.tsv"
        if sending_path.is_file():
            try:
                protected_leases.update(_collect_tsv_leases(sending_path.read_bytes()))
            except OSError:
                pass

        for bf in staged_beat_files:
            if bf.name not in protected_leases:
                bf.unlink(missing_ok=True)
        if beats_dir.is_dir():
            try:
                for cur_bf in list(beats_dir.iterdir()):
                    if cur_bf.is_file() and cur_bf not in pre_beat_files and cur_bf.name not in protected_leases:
                        cur_bf.unlink(missing_ok=True)
            except OSError:
                pass

        if release_desk:
            _release_bundle_desk_leases()
        rolled_back = True

    try:
        # 1. Validate all staged files + SHA-256 checksums BEFORE writing anything into sub_oma
        for it in items:
            pid = clean_problem_id(str(it["problem"]))
            kind = str(it.get("kind", "proof"))
            st_p = _resolve_stage_path(cfg, str(it["stage_file"]), cfg.paths.handoff_pending)
            staged_paths.append(st_p)
            if not st_p.is_file():
                raise ValueError(f"missing staged file for atomic item {pid}: {st_p.name}")
            if it.get("sha256") and _sha256_file(st_p) != str(it["sha256"]):
                raise ValueError(f"SHA-256 mismatch on staged atomic item {pid}")
            file_bytes = st_p.read_bytes()
            dst = sub_oma / ("reductions" if kind == "reduction" else "proofs") / f"{pid}.lean"
            lease_u = re.sub(r"[\t\r\n]+", "", str(it.get("lease") or "").strip())
            validated_items.append((pid, kind, dst, lease_u, file_bytes))

        item_ids = [p for p, _, _, _, _ in validated_items]
        bundle_root = str(meta.get("root") or (ancestor_ids(item_ids[0])[-1] if item_ids else "atomic"))
        conflict_paths = _atomic_conflict_rel_paths([(p, k) for p, k, _, _, _ in validated_items])

        # 2. Foreign-claim guard (abort before touching sub_oma if another worker holds any target or ancestor lock)
        if solver_w:
            foreign = _find_foreign_claim_conflicts(cfg, solver_w, item_ids)
            if foreign:
                msg = "; ".join(f"{it_id} (lock on {anc} held by '{owner}')" for it_id, anc, owner in foreign)
                _rollback_atomic_stage(release_desk=True)
                _move_atomic_bundle_to_dir(
                    cfg.paths.handoff_raced,
                    staged_paths,
                    claimed_json,
                    orig_name,
                    f"FOREIGN_CLAIM_ABORT: {msg}\n",
                )
                _append_result(
                    cfg,
                    {
                        "ts": utc_now_iso(),
                        "event": "atomic_bundle_raced",
                        "phase": "foreign_claim",
                        "submitter": sub_name,
                        "worker": worker_tag,
                        "detail": msg,
                    },
                )
                return False, False

        # 3. Phase 1 upstream-conflict guard (pre-verify, before touching sub_oma)
        pre_conflicts = _check_upstream_conflicts(cfg, sub_oma, conflict_paths)
        if pre_conflicts:
            detail = f"UPSTREAM_CONFLICT (pre-verify): {', '.join(pre_conflicts)}"
            print(f"[{utc_now_iso()}] [{sub_name}] ABORTED {orig_name} — {detail}", flush=True)
            _rollback_atomic_stage(release_desk=True)
            for cp in pre_conflicts:
                c_stem = Path(cp).stem
                if c_stem:
                    add_raced_cache(cfg, c_stem, detail, permanent=True)
            _move_atomic_bundle_to_dir(
                cfg.paths.handoff_raced,
                staged_paths,
                claimed_json,
                orig_name,
                detail + "\n",
            )
            _append_result(
                cfg,
                {
                    "ts": utc_now_iso(),
                    "event": "atomic_bundle_raced",
                    "phase": "pre_verify",
                    "submitter": sub_name,
                    "worker": worker_tag,
                    "conflicts": pre_conflicts,
                },
            )
            return False, False

        # 4. Acquire strict nanosecond FIFO verification ticket + auto-heartbeat locks, THEN stage into sub_oma
        ticket_path = _acquire_atomic_fifo_ticket(cfg, f"atomic:{sub_name}:{bundle_root}")
        _heartbeat_atomic_batch_locks(cfg, solver_w, item_ids)

        for pid, _kind, dst, lease_u, file_bytes in validated_items:
            atomic_write_bytes(dst, file_bytes)
            if dst not in staged_worktree_files:
                staged_worktree_files.append(dst)
            if lease_u:
                ldir = sub_oma / ".oma" / "leases"
                ldir.mkdir(parents=True, exist_ok=True)
                lf = ldir / lease_target_id(pid)
                atomic_write_text(lf, lease_u + "\n")
                if lf not in staged_lease_files:
                    staged_lease_files.append(lf)
                if _is_safe_lease_filename(lease_u):
                    bf = beats_dir / lease_u
                    if bf not in staged_beat_files:
                        staged_beat_files.append(bf)

        # 5. Verify & queue each item parent-before-children with 2h SHA-256 cache & in-place transient retries
        normalize_batch_tsv_crlf(batch_dir)
        earlier_hashes: list[tuple[str, str]] = []
        cache_hits = 0
        git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"

        for pid, kind, dst, lease_u, file_bytes in validated_items:
            rel_path = f"{'reductions' if kind == 'reduction' else 'proofs'}/{pid}.lean"
            prereq_hashes = _collect_item_prereq_hashes(
                sub_oma,
                pid,
                fc_dir=sub_fc,
                file_bytes=file_bytes,
                git_bin=git_bin,
            )
            cache_key = _atomic_item_cache_key(pid, rel_path, file_bytes, prereq_hashes, earlier_hashes)
            cached_entry = _load_verify_cache_entry(cfg, cache_key, expected_bytes=file_bytes)

            materialized_from_cache = False
            if cached_entry is not None:
                try:
                    _materialize_cached_batch_item(cfg, sub_oma, cached_entry, lease_token=lease_u)
                    cache_hits += 1
                    materialized_from_cache = True
                    print(
                        f"[{utc_now_iso()}] [{sub_name}] [cache-hit] {pid} materialized into .oma/batch/ (<2h exact SHA-256)",
                        flush=True,
                    )
                except Exception as exc:
                    print(
                        f"[{utc_now_iso()}] [{sub_name}] [cache-fallback] {pid} materialization failed ({exc}); re-verifying",
                        file=sys.stderr,
                        flush=True,
                    )

            if not materialized_from_cache:
                def _log_retry(att: int, mx: int, delay: float, vr: VerifyResult, _p: str = pid) -> None:
                    print(
                        f"[{utc_now_iso()}] [{sub_name}] RETRYING atomic item {_p} in-place "
                        f"({att}/{mx}, rc={vr.exit_code}, sleep={delay:.1f}s)",
                        flush=True,
                    )

                vres = _verify_with_inplace_retries(
                    backend,
                    VerifyRequest(
                        submitter_name=sub_name,
                        problem_id=pid,
                        proof_path=dst,
                        oma_dir=sub_oma,
                        fc_dir=sub_fc,
                        check_only=False,
                    ),
                    batch_dir=batch_dir,
                    sub_oma=sub_oma,
                    on_retry=_log_retry,
                )

                # Remote outage: requeue bundle cleanly back to pending/ (never failed/), keeping 2h cache & leases!
                if _is_remote_unavailable(vres.exit_code, vres.output):
                    _rollback_atomic_stage(release_desk=False)
                    if out_state is not None:
                        out_state["remote_unavailable"] = True
                    claimed_json.replace(cfg.paths.handoff_pending / orig_name)
                    log_event(
                        cfg,
                        "fleet",
                        "submit_remote_unavailable_requeue",
                        touch_hb=False,
                        problem=pid,
                        rc=vres.exit_code,
                    )
                    print(
                        f"[{utc_now_iso()}] [{sub_name}] REMOTE_UNAVAILABLE on atomic item {pid} "
                        f"(rc={vres.exit_code}); requeued {orig_name} to pending/",
                        flush=True,
                    )
                    return False, False

                if vres.exit_code != 0 and _INFRA_REQUEUE_RE.search(vres.output):
                    retries = int(meta.get("_retries", 0)) + 1
                    if retries <= _MAX_TRANSIENT_RETRIES:
                        _rollback_atomic_stage(release_desk=False)
                        meta["_retries"] = retries
                        atomic_write_text(
                            cfg.paths.handoff_pending / orig_name,
                            json.dumps(meta, indent=2) + "\n",
                        )
                        claimed_json.unlink(missing_ok=True)
                        log_event(
                            cfg,
                            "fleet",
                            "submit_infra_requeue",
                            touch_hb=False,
                            problem=pid,
                            retries=retries,
                        )
                        print(
                            f"[{utc_now_iso()}] [{sub_name}] REQUEUED atomic bundle {orig_name} "
                            f"(infra/lock retry {retries}/{_MAX_TRANSIENT_RETRIES})",
                            flush=True,
                        )
                        return False, False

                if vres.exit_code == 0:
                    inj_ok, inj_err = _maybe_inject_transfer_batch(cfg, sub_oma, vres)
                    if not inj_ok:
                        vres = VerifyResult(
                            exit_code=1,
                            elapsed_sec=vres.elapsed_sec,
                            wait_sec=vres.wait_sec,
                            output=f"TRANSFER_BATCH_INJECT_FAILED: {inj_err}\n{vres.output}".strip(),
                            backend_name=vres.backend_name,
                            node_id=getattr(vres, "node_id", "local"),
                            transfer_batch=getattr(vres, "transfer_batch", None),
                        )

                if vres.exit_code != 0:
                    _rollback_atomic_stage(release_desk=True)
                    if _PROOF_RACED_RE.search(vres.output):
                        add_raced_cache(cfg, pid, vres.output[-200:], permanent=True)
                        _move_atomic_bundle_to_dir(
                            cfg.paths.handoff_raced,
                            staged_paths,
                            claimed_json,
                            orig_name,
                            vres.output,
                        )
                        _append_result(
                            cfg,
                            {
                                "ts": utc_now_iso(),
                                "event": "atomic_bundle_raced",
                                "phase": "verify",
                                "submitter": sub_name,
                                "failed_item": pid,
                                "rc": vres.exit_code,
                                "tail": vres.output[-600:],
                            },
                        )
                        return False, False

                    _move_atomic_bundle_to_dir(
                        cfg.paths.handoff_failed,
                        staged_paths,
                        claimed_json,
                        orig_name,
                        vres.output,
                    )
                    _append_result(
                        cfg,
                        {
                            "ts": utc_now_iso(),
                            "event": "atomic_bundle_fail",
                            "submitter": sub_name,
                            "failed_item": pid,
                            "rc": vres.exit_code,
                            "tail": vres.output[-600:],
                        },
                    )
                    log_event(cfg, worker_tag, "submit_fail", touch_hb=False, problem=pid, rc=vres.exit_code)
                    return False, False

                # Populate 2h exact-SHA256 verification cache atomically on fresh verified miss
                q_row, b_sha, b_bytes = _extract_queued_row_and_blob(sub_oma, pid, rel_path, file_bytes, lease_u)
                _save_verify_cache_entry(
                    cfg,
                    cache_key,
                    item_id=pid,
                    rel_path=rel_path,
                    queue_row=q_row,
                    blob_bytes=b_bytes,
                    blob_sha=b_sha,
                )

            earlier_hashes.append((rel_path, hashlib.sha256(file_bytes).hexdigest()))
            _heartbeat_atomic_batch_locks(cfg, solver_w, item_ids)

        # 6. Phase 2 upstream-conflict guard (pre-send — right before committing bundle & flushing!)
        post_conflicts = _check_upstream_conflicts(cfg, sub_oma, conflict_paths)
        if post_conflicts:
            detail = f"UPSTREAM_CONFLICT (pre-send): {', '.join(post_conflicts)}"
            print(f"[{utc_now_iso()}] [{sub_name}] ABORTED {orig_name} — {detail}", flush=True)
            _rollback_atomic_stage(release_desk=True)
            for cp in post_conflicts:
                c_stem = Path(cp).stem
                if c_stem:
                    add_raced_cache(cfg, c_stem, detail, permanent=True)
            _move_atomic_bundle_to_dir(
                cfg.paths.handoff_raced,
                staged_paths,
                claimed_json,
                orig_name,
                detail + "\n",
            )
            _append_result(
                cfg,
                {
                    "ts": utc_now_iso(),
                    "event": "atomic_bundle_raced",
                    "phase": "pre_send",
                    "submitter": sub_name,
                    "worker": worker_tag,
                    "conflicts": post_conflicts,
                },
            )
            return False, False

        # All items verified and queued cleanly — move staged files first, then bundle JSON!
        for sp in staged_paths:
            if sp.is_file():
                sp.unlink(missing_ok=True)
        claimed_json.replace(cfg.paths.handoff_done / orig_name)
        for pid in item_ids:
            _record_done_index(cfg, pid)
        _append_result(
            cfg,
            {
                "ts": utc_now_iso(),
                "event": "atomic_bundle_ok",
                "submitter": sub_name,
                "worker": worker_tag,
                "items": item_ids,
                "cache_hits": cache_hits,
            },
        )
        log_event(
            cfg,
            worker_tag,
            "atomic_submit_ok",
            touch_hb=False,
            count=len(item_ids),
            items=item_ids,
            cache_hits=cache_hits,
        )
        return True, True
    except BaseException:
        _rollback_atomic_stage(release_desk=False)
        raise
    finally:
        _release_atomic_fifo_ticket(ticket_path)


def _referenced_pending_stage_names(cfg: FleetConfig) -> set[str]:
    """Collect every stage `.lean` filename referenced by live JSON bundles in `pending/` or `processing/`."""
    names: set[str] = set()
    for hdir in (cfg.paths.handoff_pending, cfg.paths.handoff_processing):
        if not hdir.is_dir():
            continue
        for jf in hdir.glob("*.json"):
            try:
                meta = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
                if not isinstance(meta, dict):
                    continue
                ps = meta.get("proof_stage")
                if isinstance(ps, str) and ps.strip():
                    names.add(Path(ps).name)
                raw_items = meta.get("items")
                if isinstance(raw_items, list):
                    for it in raw_items:
                        if isinstance(it, dict) and isinstance(it.get("stage_file"), str):
                            names.add(Path(it["stage_file"]).name)
            except Exception:
                continue
    return names


def _recover_orphaned_processing(
    cfg: FleetConfig,
    safe_sub: str,
    sub_oma: Path,
    *,
    watchdog_sec: int = 300,
) -> dict[str, Any]:
    """Recover dead batch locks, orphaned `handoff/processing/` items, and stale pending debris on startup."""
    batch_dir = sub_oma / ".oma" / "batch"
    cleaned: list[str] = _cleanup_dead_batch_locks(sub_oma, after_kill=False)
    normalize_batch_tsv_crlf(batch_dir)

    s_tok = _acquire_send_lock(cfg, safe_sub, stale_sec=max(600, watchdog_sec * 2 + 120))
    if s_tok:
        try:
            extra_cleaned = _cleanup_stale_git_and_batch_locks(cfg, sub_oma)
            for c in extra_cleaned:
                if c not in cleaned:
                    cleaned.append(c)
        finally:
            _release_send_lock(cfg, s_tok)

    if cleaned:
        print(f"[{utc_now_iso()}] [{safe_sub}] Cleaned stale locks: {cleaned}", flush=True)

    prefix = f"{safe_sub}__"
    batch_idx = load_sibling_batch_index(cfg)
    promoted: list[str] = []
    recovered: list[str] = []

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
        prob = ""
        promote_ids: list[str] = []
        try:
            m = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            if isinstance(m, dict) and m.get("bundle_type") == "atomic_multi" and isinstance(m.get("items"), list):
                proof_items = [
                    clean_problem_id(str(it.get("problem", "")))
                    for it in m["items"]
                    if isinstance(it, dict) and str(it.get("kind", "proof")) != "reduction" and it.get("problem")
                ]
                if proof_items and all(pid in batch_idx.proof_hits for pid in proof_items):
                    promote_ids = [
                        clean_problem_id(str(it.get("problem", "")))
                        for it in m["items"]
                        if isinstance(it, dict) and it.get("problem")
                    ]
            elif isinstance(m, dict):
                prob = clean_problem_id(str(m.get("problem", "")))
                if prob and prob in batch_idx.proof_hits:
                    promote_ids = [prob]
        except Exception:
            promote_ids = []

        if promote_ids:
            print(f"[{utc_now_iso()}] [{safe_sub}] PROMOTING already-queued item to done: {orig}", flush=True)
            p.replace(cfg.paths.handoff_done / orig)
            for pid in promote_ids:
                _record_done_index(cfg, pid)
            promoted.append(orig)
        else:
            print(f"[{utc_now_iso()}] [{safe_sub}] RECOVERING interrupted item back to pending: {orig}", flush=True)
            p.replace(cfg.paths.handoff_pending / orig)
            recovered.append(orig)

    # Sweep aged orphan .lean / .json.tmp debris in pending/ with no matching live JSON bundle
    now_t = time.time()
    live_stems = {j.stem for j in cfg.paths.handoff_pending.glob("*.json")}
    live_stage_names = _referenced_pending_stage_names(cfg)
    for orphan in list(cfg.paths.handoff_pending.glob("*.lean")) + list(cfg.paths.handoff_pending.glob("*.tmp")):
        try:
            if (
                (now_t - orphan.stat().st_mtime) > _ORPHAN_STAGE_GRACE_SEC
                and orphan.stem not in live_stems
                and orphan.name not in live_stage_names
            ):
                orphan.unlink(missing_ok=True)
        except OSError:
            pass

    return {"cleaned_locks": cleaned, "promoted": promoted, "recovered": recovered}


def _prune_conflicted_atomic_rows_before_send(cfg: FleetConfig, sub_oma: Path) -> list[str]:
    """Pre-send guard: drop any `queue.tsv` proof/reduction rows (and dependent children) conflicted on upstream/main."""
    batch_dir = sub_oma / ".oma" / "batch"
    q_path = batch_dir / "queue.tsv"
    if not q_path.is_file():
        return []
    try:
        rows = [ln.rstrip("\r\n") for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    except OSError:
        return []
    if not rows:
        return []

    parsed_rows: list[tuple[str, str, str]] = []
    check_items: list[tuple[str, str]] = []
    for row in rows:
        cols = row.split("\t")
        rel = ""
        for col in cols:
            c = col.strip().replace("\\", "/")
            if c.startswith(("proofs/", "reductions/", "statements/")) and c.endswith(".lean"):
                rel = c
                break
        row_lease = ""
        if len(cols) >= 5:
            cand_lease = cols[4].strip()
            if cand_lease and cand_lease.lower() != "none":
                row_lease = cand_lease
        parsed_rows.append((row, rel, row_lease))
        if rel.startswith("reductions/") and rel.endswith(".lean"):
            rid = rel[len("reductions/") : -5]
            check_items.append((rid, "reduction"))
        elif rel.startswith("proofs/") and rel.endswith(".lean"):
            pid = rel[len("proofs/") : -5]
            check_items.append((pid, "proof"))

    if not check_items:
        return []

    check_paths = _atomic_conflict_rel_paths(check_items)
    conflicts = _check_upstream_conflicts(cfg, sub_oma, check_paths)
    if not conflicts:
        return []

    conflict_set = {str(cp).replace("\\", "/") for cp in conflicts}
    bad_prefixes: set[str] = set()
    bad_proofs: set[str] = set()
    for cp in conflict_set:
        if cp.startswith("reductions/") and cp.endswith(".lean"):
            bad_prefixes.add(cp[len("reductions/") : -5])
        elif cp.startswith("proofs/") and cp.endswith(".lean"):
            bad_proofs.add(cp[len("proofs/") : -5])

    kept_parsed: list[tuple[str, str, str]] = []
    dropped_parsed: list[tuple[str, str, str]] = []
    for row, rel, row_lease in parsed_rows:
        drop = False
        if rel in conflict_set:
            drop = True
        elif rel.startswith(("proofs/", "reductions/")) and rel.endswith(".lean"):
            stem = Path(rel).stem
            if any(stem == bp or stem.startswith(f"{bp}.") for bp in bad_prefixes):
                drop = True
            elif any(anc in bad_proofs for anc in ancestor_ids(stem)):
                drop = True
        if drop:
            dropped_parsed.append((row, rel, row_lease))
        else:
            kept_parsed.append((row, rel, row_lease))

    if dropped_parsed:
        kept_rows = [r for r, _, _ in kept_parsed]
        if not kept_rows:
            q_path.unlink(missing_ok=True)
        else:
            atomic_write_bytes(q_path, ("\n".join(kept_rows) + "\n").encode("utf-8"))

        # Preserve leases/beats still referenced by remaining queue.tsv or sending.tsv rows
        live_leases: set[str] = {rl for _, _, rl in kept_parsed if rl}
        live_targets: set[str] = set()
        for _, rel, _ in kept_parsed:
            if rel.startswith(("proofs/", "reductions/")) and rel.endswith(".lean"):
                live_targets.add(lease_target_id(Path(rel).stem))

        sending_path = batch_dir / "sending.tsv"
        if sending_path.is_file():
            try:
                sending_bytes = sending_path.read_bytes()
                live_leases.update(_collect_tsv_leases(sending_bytes))
                for ln in sending_bytes.decode("utf-8", errors="replace").splitlines():
                    for sc in ln.split("\t"):
                        c = sc.strip().replace("\\", "/")
                        if c.startswith(("proofs/", "reductions/")) and c.endswith(".lean"):
                            live_targets.add(lease_target_id(Path(c).stem))
                            break
            except OSError:
                pass

        beats_dir = batch_dir / "beats"
        leases_dir = sub_oma / ".oma" / "leases"
        released_leases: set[str] = set()
        for _, rel, row_lease in dropped_parsed:
            stem = Path(rel).stem if rel.endswith(".lean") else ""
            target_id = lease_target_id(stem) if stem else ""
            cand_leases: list[str] = []
            if row_lease:
                cand_leases.append(row_lease)
            if target_id and target_id not in live_targets:
                lf = leases_dir / target_id
                if lf.is_file():
                    try:
                        file_lease = lf.read_text(encoding="utf-8", errors="replace").strip()
                        if file_lease and file_lease.lower() != "none" and file_lease not in cand_leases:
                            cand_leases.append(file_lease)
                    except OSError:
                        pass
                    lf.unlink(missing_ok=True)
            for lu in cand_leases:
                if lu in live_leases:
                    continue
                if beats_dir.is_dir() and _is_safe_lease_filename(lu):
                    (beats_dir / lu).unlink(missing_ok=True)
                if lu not in released_leases:
                    released_leases.add(lu)
                    release_desk_lease(lu, reason="other", cfg=cfg)

        for cp in sorted(conflict_set):
            c_stem = Path(cp).stem
            if c_stem:
                add_raced_cache(cfg, c_stem, f"UPSTREAM_CONFLICT (pre-send): {cp}", permanent=True)

    return conflicts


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
        ext_blk = read_external_blocker(cfg)
        payload: dict[str, Any] = {
            "sub": safe_sub,
            "pid": os.getpid(),
            "boot_id": host_boot_id(),
            "proc_start": process_start_id(os.getpid()),
            "ts": utc_now_iso(),
            "ts_epoch": round(time.time(), 2),
            "state": hb_state["state"],
        }
        if ext_blk:
            payload["blocked_external"] = ext_blk
        elif is_paused(cfg):
            payload["paused"] = True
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
        # 2. Startup recovery: dual dead batch lock cleanup, CRLF fix, stale ref locks, dead-submitter adoption
        batch_dir = sub_oma / ".oma" / "batch"
        _recover_orphaned_processing(cfg, safe_sub, sub_oma, watchdog_sec=watchdog_sec)

        backend = load_backend(cfg)
        last_queue_activity = time.monotonic()
        send_cooldown = 30.0
        # Initialize negative so freshly booted hosts and `--once` flush immediately!
        last_send_attempt = time.monotonic() - send_cooldown - 1.0
        send_consec_fails = 0
        last_unsent_digest = ""
        force_flush_next = False
        need_fork_sync = False

        print(
            f"[{utc_now_iso()}] Submitter '{safe_sub}' started (backend={backend.name}, "
            f"flush>={f_min} or idle>={f_idle}s, watchdog={watchdog_sec}s, mode={sub_cfg.get('mode', 'site')})",
            flush=True,
        )

        while True:
            claimed_json: Path | None = None
            orig_name = ""
            saw_remote_unavailable = False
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
                            bundle_state: dict[str, Any] = {}
                            ok_b, need_f = _process_atomic_multi_bundle(
                                cfg,
                                backend,
                                safe_sub,
                                sub_oma,
                                sub_fc,
                                claimed_json,
                                orig_name,
                                meta,
                                out_state=bundle_state,
                            )
                            claimed_json = None
                            if bundle_state.get("remote_unavailable"):
                                saw_remote_unavailable = True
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

                            # Refresh live config before race check & verification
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

                                def _log_single_retry(att: int, mx: int, delay: float, vr: VerifyResult, _p: str = prob) -> None:
                                    print(
                                        f"[{utc_now_iso()}] [{safe_sub}] RETRYING {_p} in-place "
                                        f"({att}/{mx}, rc={vr.exit_code}, sleep={delay:.1f}s)",
                                        flush=True,
                                    )

                                vres = _verify_with_inplace_retries(
                                    backend,
                                    VerifyRequest(
                                        submitter_name=safe_sub,
                                        problem_id=prob,
                                        proof_path=dst_proof,
                                        oma_dir=sub_oma,
                                        fc_dir=sub_fc,
                                        check_only=False,
                                    ),
                                    batch_dir=batch_dir,
                                    sub_oma=sub_oma,
                                    on_retry=_log_single_retry,
                                )

                                # Remote outage: requeue cleanly back to pending/ (never failed!) and STILL flush local queue.tsv!
                                if _is_remote_unavailable(vres.exit_code, vres.output):
                                    claimed_json.replace(cfg.paths.handoff_pending / orig_name)
                                    claimed_json = None
                                    saw_remote_unavailable = True
                                    log_event(
                                        cfg,
                                        "fleet",
                                        "submit_remote_unavailable_requeue",
                                        touch_hb=False,
                                        problem=prob,
                                        rc=vres.exit_code,
                                    )
                                    print(
                                        f"[{utc_now_iso()}] [{safe_sub}] REMOTE_UNAVAILABLE on {prob} "
                                        f"(rc={vres.exit_code}); requeued to pending/ (continuing local batch flush)",
                                        flush=True,
                                    )
                                # Infrastructure / batch-manifest errors must requeue cleanly, NOT dump valid proofs to failed/!
                                elif vres.exit_code != 0 and _INFRA_REQUEUE_RE.search(vres.output):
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
                                    else:
                                        _cleanup_lease_on_drop(cfg, sub_oma, prob, lease_uuid)
                                        if stage_lean.is_file():
                                            stage_lean.replace(cfg.paths.handoff_failed / stage_lean.name)
                                        claimed_json.replace(cfg.paths.handoff_failed / orig_name)
                                        atomic_write_text(cfg.paths.handoff_failed / f"{Path(orig_name).stem}.log", vres.output)
                                        _append_result(
                                            cfg,
                                            {"ts": utc_now_iso(), "event": "submit_fail", "submitter": safe_sub, "problem": prob, "worker": worker_tag, "rc": vres.exit_code, "elapsed_s": vres.elapsed_sec, "tail": vres.output[-600:]},
                                        )
                                        log_event(cfg, worker_tag, "submit_fail", touch_hb=False, problem=prob, rc=vres.exit_code)
                                        claimed_json = None
                                else:
                                    if vres.exit_code == 0:
                                        inj_ok, inj_err = _maybe_inject_transfer_batch(cfg, sub_oma, vres)
                                        if not inj_ok:
                                            vres = VerifyResult(
                                                exit_code=1,
                                                elapsed_sec=vres.elapsed_sec,
                                                wait_sec=vres.wait_sec,
                                                output=f"TRANSFER_BATCH_INJECT_FAILED: {inj_err}\n{vres.output}".strip(),
                                                backend_name=vres.backend_name,
                                                node_id=getattr(vres, "node_id", "local"),
                                                transfer_batch=getattr(vres, "transfer_batch", None),
                                            )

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
                                        # Drop redundant staged .lean copy once sub_oma/proofs/ and .oma/batch/ hold it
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
                            or (saw_remote_unavailable and unsent >= 1)
                            or (pending_cnt == 0 and (now_m - last_queue_activity) >= f_idle)
                        )
                    )
                )
                if should_flush:
                    lock_tok = _acquire_send_lock(cfg, safe_sub, stale_sec=max(600, watchdog_sec * 2 + 120))
                    if lock_tok:
                        try:
                            f_min, f_idle, watchdog_sec = _reload_submit_cfg()
                            # Pre-send upstream-conflict guard for any queued atomic reduction trees
                            pre_send_conflicts = _prune_conflicted_atomic_rows_before_send(cfg, sub_oma)
                            if pre_send_conflicts:
                                print(
                                    f"[{utc_now_iso()}] [{safe_sub}] PRE_SEND_UPSTREAM_CONFLICT dropped conflicted rows: "
                                    f"{', '.join(pre_send_conflicts)}",
                                    flush=True,
                                )
                                _append_result(
                                    cfg,
                                    {
                                        "ts": utc_now_iso(),
                                        "event": "pre_send_upstream_conflict",
                                        "submitter": safe_sub,
                                        "conflicts": pre_send_conflicts,
                                    },
                                )
                                q_cnt = _count_tsv_rows(batch_dir / "queue.tsv")
                                s_cnt = _count_tsv_rows(batch_dir / "sending.tsv")
                                unsent = q_cnt + s_cnt
                                if unsent == 0:
                                    force_flush_next = False
                                    last_unsent_digest = ""

                            if unsent >= 1:
                                hb_state["state"] = "sending"
                                _write_hb()
                                force_flush_next = False
                                pre_digest = _batch_state_digest(batch_dir)
                                print(f"[{utc_now_iso()}] [{safe_sub}] FLUSHING {unsent} file(s) (queue={q_cnt}, sending={s_cnt})...", flush=True)
                                t0 = time.monotonic()
                                if need_fork_sync:
                                    src_rc, send_out = _run_oma_send(
                                        cfg, sub_oma, sub_fc, watchdog_sec, sync_fork=True
                                    )
                                else:
                                    src_rc, send_out = _run_oma_send(cfg, sub_oma, sub_fc, watchdog_sec)
                                el = round(time.monotonic() - t0, 1)
                                post_digest = _batch_state_digest(batch_dir)
                                post_unsent = _count_tsv_rows(batch_dir / "queue.tsv") + _count_tsv_rows(batch_dir / "sending.tsv")
                                last_unsent_digest = post_digest if post_unsent > 0 else ""

                                need_fork_sync = bool(_SITE_CAP_OR_PR_FALLBACK_RE.search(send_out))
                                if src_rc == 0:
                                    send_consec_fails = 0
                                    # Detect site.later / held rows with zero forward progress -> avoid 14-day 30-90s busy loop!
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
                if saw_remote_unavailable:
                    time.sleep(max(poll_sec, 10))
                elif claimed_json is None:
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


run_submitter_loop = run_submitter_daemon


def run_atomic_submit(
    cfg: FleetConfig,
    worker: str,
    items: list[str],
    *,
    verify_only: bool = False,
) -> int:
    """Verify (`--verify-only`, pure `oma.sh check`) or queue an atomic multi-file bundle to the submitter daemon.

    Behavior:
      - Enforces the foreign-claim guard (exit 3) and pre-verify upstream-conflict guard (exit 4).
      - `--verify-only` runs side-effect-free `oma.sh check` under the FIFO ticket queue with the shared
        2-hour exact-SHA256 verification cache (`claims/verify_cache/`, never mutating `queue.tsv`).
      - Live mode stages an atomic multi-file bundle into `handoff/pending/` so solvers stay non-blocking
        while the background submitter verifies with the 2h cache, auto-heartbeats locks, and enforces
        both pre-verify and pre-send upstream-conflict guards.
    """
    cfg.paths.ensure_runtime_dirs()
    w = normalize_worker_id(worker, allow_empty=False)
    w_dir = worker_dir_name(w)
    surface_unread_notices(cfg, w)
    w_oma = cfg.paths.worker_oma(w)
    w_fc = cfg.paths.worker_fc(w)

    # 0. Foreign-Claim Guard: abort cleanly (exit 3) if ANY target item or its ancestor is locked by another worker
    foreign = _find_foreign_claim_conflicts(cfg, w, items)
    if foreign:
        details = "; ".join(f"{it_id} (lock on {anc} held by worker '{owner}')" for it_id, anc, owner in foreign)
        print(f"FOREIGN_CLAIM_ABORT: refusing atomic-submit for worker '{w}' — {details}.", file=sys.stderr)
        return 3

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

    item_ids = [pid for pid, _, _ in resolved]
    _heartbeat_atomic_batch_locks(cfg, w, item_ids)

    # 2. Pre-verify upstream-conflict guard (exit 4 if any submitted reduction/target or root proof already merged!)
    conflict_paths = _atomic_conflict_rel_paths([(pid, kind) for pid, kind, _ in resolved])
    conflicts = _check_upstream_conflicts(cfg, w_oma, conflict_paths)
    if conflicts:
        detail = f"UPSTREAM_CONFLICT_ABORT (pre-verify): already merged on upstream/main: {', '.join(conflicts)}"
        print(detail, file=sys.stderr)
        for cp in conflicts:
            c_stem = Path(cp).stem
            if c_stem:
                add_raced_cache(cfg, c_stem, detail, permanent=True)
        return 4

    # 2b. Auto-ensure top-level reduction parent claim locks so in-flight atomic verification is visible to siblings
    ok_pl, auto_created_parents, pl_err = _ensure_atomic_parent_locks(cfg, w, item_ids)
    if not ok_pl:
        print(pl_err, file=sys.stderr)
        return 3

    # 3. If `--verify-only`, run check_only=True under FIFO ticket queue with the 2h exact-SHA256 cache (no queue.tsv writes)
    if verify_only:
        backend = load_backend(cfg)
        ticket_path = _acquire_atomic_fifo_ticket(cfg, f"verify-only:{w}")
        try:
            earlier_hashes: list[tuple[str, str]] = []
            git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
            for pid, kind, fpath in resolved:
                rel_path = f"{'reductions' if kind == 'reduction' else 'proofs'}/{pid}.lean"
                file_bytes = fpath.read_bytes()
                prereq_hashes = _collect_item_prereq_hashes(
                    w_oma,
                    pid,
                    fc_dir=w_fc,
                    file_bytes=file_bytes,
                    git_bin=git_bin,
                )
                cache_key = _atomic_item_cache_key(pid, rel_path, file_bytes, prereq_hashes, earlier_hashes)
                cached = _load_verify_cache_entry(cfg, cache_key, expected_bytes=file_bytes)
                if cached is not None:
                    print(f"[cached] {pid} already verified (<2h ago, exact SHA-256 unchanged)")
                    earlier_hashes.append((rel_path, hashlib.sha256(file_bytes).hexdigest()))
                    _heartbeat_atomic_batch_locks(cfg, w, item_ids)
                    continue

                print(f"[atomic-check] {pid} ({len(file_bytes) / 1024:.1f} KiB)...")
                vres = _verify_with_inplace_retries(
                    backend,
                    VerifyRequest(
                        submitter_name=f"atomic-{w}",
                        problem_id=pid,
                        proof_path=fpath,
                        oma_dir=w_oma,
                        fc_dir=w_fc,
                        check_only=True,
                    ),
                )
                if vres.exit_code != 0:
                    print(f"ATOMIC_VERIFY_FAILED on {pid} (rc={vres.exit_code}, {vres.elapsed_sec:.1f}s):", file=sys.stderr)
                    print(vres.output[-1500:], file=sys.stderr)
                    return vres.exit_code

                blob_sha = _git_blob_sha1(file_bytes)
                q_row = f"{int(time.time())}\t{rel_path}\t{blob_sha}\t{lease_target_id(pid)}\tnone"
                _save_verify_cache_entry(
                    cfg,
                    cache_key,
                    item_id=pid,
                    rel_path=rel_path,
                    queue_row=q_row,
                    blob_bytes=file_bytes,
                    blob_sha=blob_sha,
                )
                earlier_hashes.append((rel_path, hashlib.sha256(file_bytes).hexdigest()))
                _heartbeat_atomic_batch_locks(cfg, w, item_ids)
                print(f"[ok] {pid} checked in {vres.elapsed_sec:.1f}s")
        finally:
            _release_atomic_fifo_ticket(ticket_path)
            for tp in auto_created_parents:
                release_problem(cfg, w, tp)

        print(f"ATOMIC_VERIFY_ONLY_PASS: all {len(resolved)} item(s) clean (queue.tsv untouched).")
        return 0

    # 4. Live mode: queue one atomic multi-file bundle into handoff/pending/ for the background submitter daemon!
    epoch = int(time.time())
    nonce = uuid.uuid4().hex[:6]
    bundle_root = ancestor_ids(resolved[0][0])[-1] if resolved else "atomic"
    bundle_tag = f"{epoch}_{os.getpid()}_{nonce}_{w_dir}_{bundle_root}__atomic"

    bundle_items: list[dict[str, Any]] = []
    leases_to_unlink: list[Path] = []
    bundle_reduction_ids = {pid for pid, kind, _ in resolved if kind == "reduction"}
    for idx, (pid, kind, fpath) in enumerate(resolved):
        _sync_prereqs_to_submitters(cfg, w, pid, exclude_reductions=bundle_reduction_ids)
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

    # Release item locks, reduction parent locks, AND any shared ancestor/root lock owned by worker `w`
    to_release: list[str] = []
    for _, chain in _item_and_ancestor_lock_ids(item_ids):
        for cid in chain:
            if cid not in to_release:
                to_release.append(cid)
    for pid in to_release:
        lp = cfg.paths.claims_dir / f"{pid}.lock"
        if lp.is_file():
            release_problem(cfg, w, pid)

    log_event(cfg, w, "atomic_handoff", count=len(resolved), items=item_ids)
    print(f"ATOMIC_HANDED_OFF: {len(resolved)} ordered item(s) -> submitter daemon ({final_json.name})")
    print("Move immediately to your next target!")
    return 0
