"""Unified cross-platform CLI entrypoint (`lts-fleet`) for LeftToSolve Fleet."""
from __future__ import annotations

import argparse
import contextlib
import inspect
import io
import json
import math
import os
import signal
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from . import __version__
from .auditor import audit_statement_file
from .backend import QueueRefreshRequest, load_backend
from .backends.http_worker import run_compile_worker_server
from .claims import (
    RC_ALREADY_CLAIMED,
    add_fleet_skip,
    block_external,
    claim_problem,
    clean_problem_id,
    clear_worker_cooldown,
    get_active_cooldowns,
    halt_state,
    is_reduction_id,
    list_active_locks,
    prune_stale,
    read_lock_meta,
    release_problem,
    renew_problem,
    set_worker_cooldown,
    unblock_external,
)
from .config import (
    VALID_HARNESSES,
    VALID_POOL_TIERS,
    FleetConfig,
    atomic_write_text,
    find_config_path,
    normalize_worker_id,
)
from .daemon_ctl import daemon_status, down_fleet, up_fleet
from .discover import next_targets
from .events import (
    ack_inbox,
    post_inbox_message,
    publish_bus_event,
    read_bus_events,
    read_inbox,
    surface_unread_notices,
    utc_now_iso,
)
from .gui_server import run_gui_server
from .harnesses import (
    detect_installed_harnesses,
    pool_runtime_status,
    register_all_configured_harnesses,
    register_harness_mcp,
    start_pool_workers,
    stop_pool_workers,
)
from .hygiene import read_hygiene_snapshot, run_hygiene_loop
from .inliner import DEFAULT_MAX_INLINED_BYTES, inline_root_proof
from .lean_ops import compile_lean_file, stage_target
from .mcp_server import run_mcp_http, run_mcp_stdio
from .overseer import (
    ack_step_back,
    pause_fleet,
    prune_merged_artifacts,
    prune_scratch,
    resume_fleet,
    run_audit,
    run_race_check,
    run_spot_check,
    validate_config,
)
from .rescue import (
    create_rescue_bundle,
    get_rescue_bundle,
    list_rescue_bundles,
    prune_stale_rescues,
    resolve_rescue_bundle,
)
from .resources import (
    AGGRESSIVENESS_PROFILES,
    CompileSlotGate,
    compute_budget,
    host_boot_id,
    lock_owner_is_alive,
    probe_host,
    process_start_id,
)
from .setup_init import generate_ready_prompts, run_doctor, run_init
from .submitter import handoff_proof, run_atomic_submit, run_submitter_daemon
from .systematize import (
    log_sys_fix,
    log_sys_harvest,
    log_sys_nudge,
    summarize_ledger,
)


class _RefresherStop(BaseException):
    """Raised on SIGTERM so active refresh subprocesses and singleton locks unwind cleanly."""


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2))


def _validate_known_worker(cfg: FleetConfig, raw_worker: str) -> str | None:
    """Normalize and verify `raw_worker` is in `cfg.worker_names`, printing a clear error if not."""
    try:
        w = normalize_worker_id(raw_worker)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return None
    if w not in cfg.worker_names:
        print(
            f"ERROR: unknown worker '{w}' (configured workers: {', '.join(cfg.worker_names)}).",
            file=sys.stderr,
        )
        return None
    return w


def _cmd_resources(cfg: FleetConfig, args: argparse.Namespace) -> int:
    snap = probe_host()
    mode = args.aggressiveness or cfg.aggressiveness
    budget = compute_budget(mode, host=snap, overrides=cfg.data.get("resources"))
    slots = CompileSlotGate(cfg, budget=budget).active_slots()
    backend_name = "local"
    try:
        backend = load_backend(cfg)
        backend_name = getattr(backend, "name", "unknown")
    except Exception as exc:
        backend_name = f"error ({exc})"

    if args.json:
        _print_json({"backend": backend_name, "budget": budget.to_dict(), "active_compile_slots": slots})
        return 0
    print(
        f"Host: {snap.platform} | {snap.logical_cpus} CPUs | "
        f"RAM {snap.avail_ram_gb:.1f}/{snap.total_ram_gb:.1f} GiB free ({snap.ram_used_pct}% used) | backend={backend_name}"
    )
    print(
        f"Active profile: {budget.aggressiveness} -> slots={len(slots)}/{budget.max_concurrent_compiles}, "
        f"lean -j {budget.lean_threads} -M {budget.lean_memory_mb}, ram_reserve={budget.ram_reserve_gb} GiB, "
        f"recommended_workers={budget.recommended_workers}"
    )
    if args.compare:
        print("\nProfile comparison for this machine:")
        for m in ("quiet", "balanced", "max"):
            b = compute_budget(m, host=snap)
            print(
                f"  {m:8s} | slots={b.max_concurrent_compiles:2d} | -j {b.lean_threads} -M {b.lean_memory_mb:5d} | "
                f"reserve={b.ram_reserve_gb:4.1f} GiB | rec_workers={b.recommended_workers:2d} | "
                f"{AGGRESSIVENESS_PROFILES[m]['description']}"
            )
    return 0


def _cmd_discover(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.action == "refresh":
        disc_cfg = cfg.data.get("discovery", {})
        if not isinstance(disc_cfg, dict):
            disc_cfg = {}
        max_depth = (
            int(args.max_depth)
            if args.max_depth is not None
            else int(disc_cfg.get("max_depth", 2))
        )
        if max_depth < 0:
            print(f"ERROR: --max-depth must be >= 0 (got {max_depth}).", file=sys.stderr)
            return 2
        backend = load_backend(cfg)
        kinds = ("tree", "root") if args.mode == "all" else (args.mode,)
        res = backend.refresh_queues(
            QueueRefreshRequest(
                kinds=kinds,
                max_depth=max_depth,
            )
        )
        if args.json:
            _print_json(
                {
                    "backend": res.backend_name,
                    "elapsed_sec": round(res.elapsed_sec, 2),
                    "tree_counts": res.tree_counts,
                    "root_counts": res.root_counts,
                }
            )
            return 0
        print(f"Refreshed queues in {res.elapsed_sec:.2f}s [{res.backend_name}]: tree={res.tree_counts} root={res.root_counts}")
        return 0

    items = next_targets(
        cfg,
        worker=args.worker,
        mode="root" if args.mode == "root" else "tree",
        tier=args.tier,
        top=args.top,
        live_pending_check=not args.no_live_check,
        unsharded=args.unsharded,
    )
    if args.json:
        _print_json(items)
        return 0
    if not items:
        print(f"No unclaimed targets found (mode={args.mode}, tier={args.tier}). Try `lts-fleet discover refresh` or `--unsharded`.")
        return 0
    print(f"Top {len(items)} uncontested {args.mode} target(s) [worker={args.worker or 'any'}]:")
    for idx, it in enumerate(items, 1):
        print(
            f"  {idx:2d}. [{it['tier']}] {it['target']} "
            f"(depth={it['depth']}, open={it['open_leaves']}/{it['total_leaves']}, kind={it['kind']})"
        )
    return 0


def _cmd_init(cfg: FleetConfig, args: argparse.Namespace) -> int:
    harness = (getattr(args, "harness", "") or "").strip().lower()
    model = (getattr(args, "model", "") or "").strip()
    tier = (getattr(args, "tier", "") or "").strip().lower()
    mode = (getattr(args, "mode", "") or "").strip().lower()

    if mode:
        if not isinstance(cfg.data.get("submission"), dict):
            cfg.data["submission"] = {}
        cfg.data["submission"]["mode"] = mode

    if (model or tier) and isinstance(cfg.data.get("pools"), list) and cfg.data["pools"]:
        if isinstance(cfg.data["pools"][0], dict):
            if model:
                cfg.data["pools"][0]["model"] = model
            if tier:
                cfg.data["pools"][0]["tier"] = tier

    init_kwargs: dict[str, Any] = {
        "handle": args.handle,
        "aggressiveness": args.aggressiveness,
        "workers": args.workers,
        "submitters": args.submitters,
        "non_interactive": args.non_interactive,
        "skip_clone": args.skip_clone,
        "skip_cache": args.skip_cache,
        "generate_ssh_key": args.generate_ssh_key,
    }
    try:
        sig = inspect.signature(run_init)
        params = sig.parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        params = {}
        has_var_kw = False

    if "harness" in params or has_var_kw:
        init_kwargs["harness"] = harness
    if model and ("model" in params or has_var_kw):
        init_kwargs["model"] = model
    if tier and ("tier" in params or has_var_kw):
        init_kwargs["tier"] = tier
    if mode and ("mode" in params or has_var_kw):
        init_kwargs["mode"] = mode

    return run_init(cfg, **init_kwargs)


def _resolve_release_proof_path(cfg: FleetConfig, worker: str, problem_id: str, raw_path: str) -> Path:
    cleaned = (raw_path or "").strip()
    if cleaned:
        cand = Path(cleaned).expanduser()
        if not cand.is_absolute() and not cand.exists():
            for base in (cfg.paths.worker_oma(worker), cfg.paths.worker_base(worker), cfg.paths.root):
                joined = base / cand
                if joined.exists():
                    return joined
        return cand
    area = "reductions" if is_reduction_id(problem_id) else "proofs"
    return cfg.paths.worker_oma(worker) / area / f"{problem_id}.lean"


def _execute_release(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if not args.problem:
        print("ERROR: --problem is required for release.", file=sys.stderr)
        return 2
    if not args.worker:
        print("ERROR: --worker is required for release.", file=sys.stderr)
        return 2

    w = normalize_worker_id(args.worker, allow_empty=False)
    pid = clean_problem_id(args.problem)
    if not pid:
        print("ERROR: --problem cannot be empty.", file=sys.stderr)
        return 2

    force = bool(getattr(args, "force", False))
    reason = str(getattr(args, "reason", "") or "").strip()
    want_rescue = bool(getattr(args, "rescue", False))
    allow_transient = bool(getattr(args, "allow_transient", False))

    # Pre-check lock ownership before creating a rescue bundle or recording a skip entry.
    lock_path = cfg.paths.claims_dir / f"{pid}.lock"
    if lock_path.is_file():
        meta = read_lock_meta(lock_path)
        owner_raw = str(meta.get("solver", "")).strip()
        owner = normalize_worker_id(owner_raw) if owner_raw else ""
        if owner and owner != w and not force and w != "overseer":
            msg = (
                f"OWNERSHIP_ERROR: refusing to release {pid} owned by worker '{owner}' "
                f"(caller='{w}'; pass --force to override)."
            )
            if args.json:
                _print_json({"ok": False, "exit_code": RC_ALREADY_CLAIMED, "message": msg})
            else:
                print(msg)
            return RC_ALREADY_CLAIMED

    if want_rescue:
        proof_file = _resolve_release_proof_path(cfg, w, pid, str(getattr(args, "proof_path", "") or ""))
        rescue_res = create_rescue_bundle(
            cfg,
            w,
            pid,
            proof_file,
            diagnostics=str(getattr(args, "diagnostics", "") or ""),
            attempted_notes=str(getattr(args, "attempted_notes", "") or ""),
            reason=reason or "timeout",
            force=force,
        )
        rescue_ok = bool(rescue_res.get("ok"))
        rescue_reason = str(rescue_res.get("reason") or "")
        if not rescue_ok and rescue_reason in ("proof_not_found", "symlink_not_allowed", "proof_unreadable"):
            err_msg = f"RESCUE_FAILED ({rescue_reason}): {pid} ({proof_file}); claim lock preserved."
            if args.json:
                _print_json(
                    {
                        "ok": False,
                        "exit_code": 2,
                        "released": False,
                        "message": err_msg,
                        "rescue": rescue_res,
                    }
                )
            else:
                print(err_msg, file=sys.stderr)
            return 2

        # Release without adding to skip_targets.jsonl so rescue pools can pick up the target.
        res = release_problem(cfg, w, pid, reason="", force=force)
        if args.json:
            _print_json(
                {
                    "ok": res.ok,
                    "exit_code": res.exit_code,
                    "message": res.message,
                    "rescue": rescue_res,
                }
            )
        else:
            if rescue_ok:
                bundle = rescue_res.get("bundle") or {}
                analysis = bundle.get("analysis") or {}
                print(
                    f"RESCUE_CREATED: {pid} "
                    f"(helpers={analysis.get('proven_helper_count', 0)}, "
                    f"sorries={analysis.get('sorry_count', 0)}, "
                    f"path={bundle.get('lean_path', '')})"
                )
            else:
                print(f"RESCUE_SKIPPED ({rescue_reason or 'not_created'}): {pid}")
            print(res.message)
        return res.exit_code

    skip_added: bool | None = None
    if allow_transient and reason:
        skip_added = add_fleet_skip(cfg, pid, w, reason, allow_transient=True)
        res = release_problem(cfg, w, pid, reason="", force=force)
        msg = res.message + (f" [logged skip: {reason}]" if skip_added else "")
    else:
        res = release_problem(cfg, w, pid, reason=reason, force=force)
        msg = res.message

    if args.json:
        payload: dict[str, Any] = {"ok": res.ok, "exit_code": res.exit_code, "message": msg}
        if skip_added is not None:
            payload["skip_added"] = skip_added
        _print_json(payload)
    else:
        print(msg)
    return res.exit_code


def _cmd_claim(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.action == "list":
        locks = list_active_locks(cfg)
        if args.json:
            _print_json([{k: v for k, v in l.items() if k != "lock_path"} for l in locks])
            return 0
        if not locks:
            print("Active claims: 0")
            return 0
        for l in locks:
            hb_part = f" (hb={l['heartbeat_age_min']}m)" if "heartbeat_age_min" in l else ""
            print(f"  {l['problem']} | worker={l['solver']} | age={l['age_min']}m{hb_part} | claimed={l['claimed_utc']}")
        return 0

    if args.action == "prune":
        pl, ple = prune_stale(cfg, stale_minutes=args.stale_minutes)
        if args.json:
            _print_json({"pruned_locks": pl, "pruned_leases": ple})
            return 0
        print(f"Pruned {pl} stale claim lock(s) and {ple} expired desk lease file(s).")
        return 0

    if not args.problem:
        print("ERROR: --problem is required for this action.", file=sys.stderr)
        return 2

    if args.action == "skip":
        if args.worker:
            surface_unread_notices(cfg, args.worker)
        added = add_fleet_skip(
            cfg,
            args.problem,
            args.worker or "fleet",
            args.reason or "marked skip",
            allow_transient=bool(getattr(args, "allow_transient", False)),
        )
        if args.json:
            _print_json({"problem": args.problem, "added": added})
            return 0
        print(f"{'SKIPPED' if added else 'SKIP_UNCHANGED'}: {args.problem}")
        return 0

    if not args.worker:
        print("ERROR: --worker is required for claim/renew/release.", file=sys.stderr)
        return 2

    if args.action == "release":
        return _execute_release(cfg, args)

    if args.action == "claim":
        res = claim_problem(
            cfg,
            args.worker,
            args.problem,
            allow_overlap=args.allow_overlap,
            allow_tier3=args.allow_tier3,
            allow_deep=args.allow_deep,
            force_skip=args.force_skip,
            skip_remote_check=args.skip_remote_check,
        )
    elif args.action == "renew":
        res = renew_problem(cfg, args.worker, args.problem, force=args.force)
    else:
        return 2

    if args.json:
        _print_json({"ok": res.ok, "exit_code": res.exit_code, "message": res.message})
    else:
        print(res.message)
    return res.exit_code


def _write_refresher_heartbeat(
    cfg: FleetConfig,
    *,
    backend_name: str,
    tree_counts: dict[str, int] | None = None,
    root_counts: dict[str, int] | None = None,
    last_error: str = "",
) -> None:
    try:
        cfg.paths.heartbeats_dir.mkdir(parents=True, exist_ok=True)
        hb_path = cfg.paths.heartbeats_dir / "refresher.json"
        payload = {
            "pid": os.getpid(),
            "ts": utc_now_iso(),
            "ts_epoch": round(time.time(), 3),
            "backend": backend_name,
            "tree_counts": tree_counts or {},
            "root_counts": root_counts or {},
            "last_error": last_error,
        }
        atomic_write_text(hb_path, json.dumps(payload) + "\n")
    except OSError:
        pass


def _acquire_refresher_singleton_lock(cfg: FleetConfig) -> tuple[Path | None, str]:
    """Acquire atomic PID-verified singleton lock `claims/heartbeats/refresher.lock`."""
    lock_p = cfg.paths.heartbeats_dir / "refresher.lock"
    lock_p.parent.mkdir(parents=True, exist_ok=True)
    if lock_p.is_file():
        try:
            meta = json.loads(lock_p.read_text(encoding="utf-8", errors="replace"))
            if isinstance(meta, dict) and lock_owner_is_alive(meta):
                return None, f"Refresher is already running (pid={meta.get('pid')})."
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
                "pid": os.getpid(),
                "boot_id": host_boot_id(),
                "proc_start": process_start_id(os.getpid()),
                "started_at": utc_now_iso(),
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
        return None, "Refresher lock held concurrently."


def _release_refresher_singleton_lock(lock_p: Path | None, token: str) -> None:
    if lock_p is None or not lock_p.is_file():
        return
    try:
        meta = json.loads(lock_p.read_text(encoding="utf-8", errors="replace"))
        if isinstance(meta, dict) and meta.get("token") == token:
            lock_p.unlink(missing_ok=True)
    except Exception:
        pass


def _resolve_refresher_params(
    cfg: FleetConfig,
    args: argparse.Namespace,
    *,
    fallback_interval: int | None = None,
    fallback_max_depth: int | None = None,
) -> tuple[int, int]:
    disc_cfg = cfg.data.get("discovery", {})
    if not isinstance(disc_cfg, dict):
        disc_cfg = {}
    if args.interval is not None:
        cur_interval = int(args.interval)
    else:
        try:
            cur_interval = int(disc_cfg.get("refresh_interval_sec", 480))
        except (TypeError, ValueError):
            cur_interval = fallback_interval if fallback_interval is not None else 480
    if args.max_depth is not None:
        cur_max_depth = int(args.max_depth)
    else:
        try:
            cur_max_depth = int(disc_cfg.get("max_depth", 2))
        except (TypeError, ValueError):
            cur_max_depth = fallback_max_depth if fallback_max_depth is not None else 2
    return cur_interval, cur_max_depth


def _cmd_refresher(cfg: FleetConfig, args: argparse.Namespace) -> int:
    interval, max_depth = _resolve_refresher_params(cfg, args)
    if interval <= 0:
        print(f"ERROR: --interval must be strictly greater than 0 (got {interval}).", file=sys.stderr)
        return 2
    if max_depth < 0:
        print(f"ERROR: --max-depth must be >= 0 (got {max_depth}).", file=sys.stderr)
        return 2

    lock_path: Path | None = None
    lock_token = ""
    if not args.once:
        lock_path, lock_token = _acquire_refresher_singleton_lock(cfg)
        if lock_path is None:
            print(f"[{utc_now_iso()}] [refresher] {lock_token} Exiting cleanly.", flush=True)
            return 0

    prev_sigterm: Any = None
    installed_sigterm = False
    shutting_down = False
    if hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread():
        def _handle_sigterm(signum: int, _frame: Any) -> None:
            nonlocal shutting_down
            if shutting_down:
                return
            shutting_down = True
            raise _RefresherStop(f"Received SIGTERM ({signum})")

        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
            installed_sigterm = True
        except (OSError, ValueError):
            installed_sigterm = False

    try:
        backend = load_backend(cfg)
        print(f"Queue refresher started (interval={interval}s, max_depth={max_depth}, backend={backend.name})", flush=True)
        while True:
            reload_fn = getattr(cfg, "reload_if_changed", None)
            if callable(reload_fn):
                try:
                    reload_fn()
                except Exception:
                    pass
            new_interval, new_max_depth = _resolve_refresher_params(
                cfg,
                args,
                fallback_interval=interval,
                fallback_max_depth=max_depth,
            )
            if new_interval > 0:
                interval = new_interval
            if new_max_depth >= 0:
                max_depth = new_max_depth

            had_error = False
            try:
                res = backend.refresh_queues(QueueRefreshRequest(kinds=("tree", "root"), max_depth=max_depth))
                _write_refresher_heartbeat(
                    cfg,
                    backend_name=res.backend_name,
                    tree_counts=res.tree_counts,
                    root_counts=res.root_counts,
                )
                print(f"[refresh] {res.elapsed_sec:.1f}s | tree={res.tree_counts} | root={res.root_counts}", flush=True)
            except (KeyboardInterrupt, _RefresherStop):
                return 0
            except Exception as exc:
                had_error = True
                _write_refresher_heartbeat(cfg, backend_name=backend.name, last_error=str(exc))
                print(f"[refresh] ERROR: {exc}", file=sys.stderr, flush=True)
            if args.once:
                return 1 if had_error else 0
            try:
                time.sleep(interval)
            except (KeyboardInterrupt, _RefresherStop):
                return 0
    except (KeyboardInterrupt, _RefresherStop):
        return 0
    finally:
        _release_refresher_singleton_lock(lock_path, lock_token)
        if installed_sigterm and hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (OSError, ValueError):
                pass


def _cmd_hygiene(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.interval is not None:
        if not math.isfinite(args.interval) or args.interval <= 0.0:
            print(
                f"ERROR: --interval must be a finite number strictly greater than 0 (got {args.interval}).",
                file=sys.stderr,
            )
            return 2

    if args.json and args.once:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_hygiene_loop(cfg, once=True, interval_sec=args.interval)
        if rc == 0:
            snap = read_hygiene_snapshot(cfg, max_age_sec=300.0)
            if snap is not None:
                _print_json(snap)
                return 0
        _print_json({"ok": rc == 0, "rc": rc, "output": buf.getvalue().strip()})
        return rc

    return run_hygiene_loop(cfg, once=args.once, interval_sec=args.interval)


def _cmd_mcp(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.transport == "stdio":
        return run_mcp_stdio(cfg)
    if args.port < 0 or args.port > 65535:
        print(f"ERROR: --port must be between 0 and 65535 (got {args.port}).", file=sys.stderr)
        return 2
    try:
        return run_mcp_http(cfg, host=args.host, port=args.port, token=args.token)
    except OSError as exc:
        print(f"ERROR: Could not start MCP HTTP server on {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 2


def _cmd_inline(_cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.max_bytes <= 0:
        print(f"ERROR: --max-bytes must be strictly greater than 0 (got {args.max_bytes}).", file=sys.stderr)
        return 2
    res = inline_root_proof(
        args.root,
        Path(args.reduction),
        [Path(hp) for hp in args.helpers],
        out_path=Path(args.out) if args.out else None,
        max_bytes=args.max_bytes,
        required_import=args.required_import,
    )
    if args.json:
        _print_json(res)
        return 0 if res.get("ok") else 1
    if res.get("ok"):
        if args.out:
            print(
                f"INLINED: {res['root_id']} ({res['bytes']} bytes, {res['helper_count']} helper(s)) -> {res['out_path']}"
            )
        else:
            sys.stdout.write(str(res.get("content", "")))
        return 0
    if res.get("fallback") == "atomic_bundle":
        print(f"FALLBACK (atomic_bundle): {res.get('reason', '')}", file=sys.stderr)
    else:
        errs = res.get("errors") or []
        for err in errs:
            print(f"ERROR: {err}", file=sys.stderr)
        if not errs and res.get("reason"):
            print(f"ERROR: {res['reason']}", file=sys.stderr)
    return 1


def _cmd_audit_statement(_cfg: FleetConfig, args: argparse.Namespace) -> int:
    res = audit_statement_file(args.problem_id, Path(args.file_path))
    if args.json:
        _print_json(res)
        return 0 if res.get("ok") else 1
    sev = str(res.get("severity", "pass")).upper()
    flags_str = ", ".join(res.get("flags") or []) or "none"
    print(
        f"STATEMENT_AUDIT [{sev}]: {res['problem_id']} "
        f"(family={res['family']}, score={res['score']}/{res['threshold']}, flags={flags_str})"
    )
    for reason in res.get("reasons") or []:
        print(f"  - {reason}")
    return 0 if res.get("ok") else 1


def _cmd_rescue(cfg: FleetConfig, args: argparse.Namespace) -> int:
    action = args.action
    if action in ("list", "prune") and getattr(args, "target", ""):
        print(f"ERROR: unexpected positional argument {args.target!r} for `rescue {action}`.", file=sys.stderr)
        return 2

    if action == "list":
        inc_claimed = bool(args.include_claimed or args.all)
        inc_closed = bool(args.include_closed or args.all)
        bundles = list_rescue_bundles(cfg, include_claimed=inc_claimed, include_closed=inc_closed)
        if args.json:
            _print_json(bundles)
            return 0
        if not bundles:
            print("Rescue bundles: 0")
            return 0
        print(f"Rescue bundles ({len(bundles)}):")
        for b in bundles:
            an = b.get("analysis") if isinstance(b.get("analysis"), dict) else {}
            print(
                f"  {b.get('problem_id', '?')} | status={b.get('status', 'open')} | "
                f"src=worker-{b.get('source_worker', '?')} | helpers={an.get('proven_helper_count', 0)} "
                f"sorries={an.get('sorry_count', 0)} | attempts={b.get('attempts', 1)} | "
                f"reason={b.get('reason', '')}"
            )
        return 0

    if action == "show":
        pid = (args.problem or getattr(args, "target", "") or "").strip()
        if not pid:
            print("ERROR: --problem is required for `rescue show`.", file=sys.stderr)
            return 2
        bundle = get_rescue_bundle(cfg, pid)
        if bundle is None:
            if args.json:
                _print_json({"ok": False, "problem_id": pid, "error": "not_found"})
            else:
                print(f"NOT_FOUND: no active rescue bundle for {pid}", file=sys.stderr)
            return 1
        if args.json:
            _print_json(bundle)
            return 0
        an = bundle.get("analysis") if isinstance(bundle.get("analysis"), dict) else {}
        print(
            f"RESCUE {bundle.get('problem_id')} | status={bundle.get('status')} | "
            f"source=worker-{bundle.get('source_worker')} ({bundle.get('source_pool') or 'default'}/{bundle.get('source_harness')})"
        )
        print(
            f"  created={bundle.get('created_utc')} | attempts={bundle.get('attempts')} | "
            f"helpers={an.get('proven_helper_count', 0)} sorries={an.get('sorry_count', 0)} "
            f"lines={an.get('line_count', 0)} bytes={an.get('byte_size', 0)}"
        )
        print(f"  reason: {bundle.get('reason', '')}")
        print(f"  lean_path: {bundle.get('lean_path', '')}")
        if bundle.get("attempted_notes"):
            print(f"  notes: {bundle['attempted_notes']}")
        if bundle.get("diagnostics"):
            print("  diagnostics:")
            for ln in str(bundle["diagnostics"]).splitlines()[:15]:
                print(f"    | {ln}")
        return 0

    if action == "resolve":
        pid = (args.problem or getattr(args, "target", "") or "").strip()
        if not pid:
            print("ERROR: --problem is required for `rescue resolve`.", file=sys.stderr)
            return 2
        ok = resolve_rescue_bundle(cfg, pid, status=args.status, worker=args.worker)
        if args.json:
            _print_json({"ok": ok, "problem_id": pid, "status": args.status})
        elif ok:
            print(f"RESCUE_RESOLVED: {pid} -> {args.status}")
        else:
            print(f"NOT_FOUND: no rescue bundle for {pid}", file=sys.stderr)
        return 0 if ok else 1

    if action == "prune":
        if not math.isfinite(args.hours) or args.hours <= 0.0:
            print("ERROR: --hours must be a finite number strictly greater than 0.", file=sys.stderr)
            return 2
        pruned = prune_stale_rescues(cfg, max_age_hours=args.hours)
        if args.json:
            _print_json({"pruned": pruned, "max_age_hours": args.hours})
            return 0
        print(f"Pruned {pruned} stale rescue bundle(s) older than {args.hours}h.")
        return 0

    return 2


def _cmd_block(cfg: FleetConfig, args: argparse.Namespace) -> int:
    reason = (args.reason or "").strip()
    if not reason:
        print("ERROR: --reason cannot be empty.", file=sys.stderr)
        return 2
    flag = block_external(cfg, reason, worker=args.worker or "fleet")
    hs = halt_state(cfg)
    if args.json:
        _print_json({"ok": True, "flag_path": str(flag), "reason": hs["blocked_reason"], "halt_state": hs})
        return 0
    print(f"BLOCKED_EXTERNAL: wrote {flag} ({hs['blocked_reason']})")
    return 0


def _cmd_unblock(cfg: FleetConfig, args: argparse.Namespace) -> int:
    removed = unblock_external(cfg, worker=args.worker or "fleet")
    hs = halt_state(cfg)
    if args.json:
        _print_json({"ok": True, "removed": removed, "halt_state": hs})
        return 0
    msg = "removed BLOCKED_EXTERNAL.flag" if removed else "no active BLOCKED_EXTERNAL.flag"
    print(f"UNBLOCKED_EXTERNAL: {msg}")
    return 0


def _cmd_worker(cfg: FleetConfig, args: argparse.Namespace) -> int:
    action = args.worker_action
    if action == "cooldown":
        if not (args.until or "").strip() and args.seconds <= 0:
            print("ERROR: --seconds must be strictly greater than 0 when --until is not set.", file=sys.stderr)
            return 2
        rec = set_worker_cooldown(
            cfg,
            worker=args.worker or "",
            pool=args.pool or "",
            seconds=args.seconds,
            until_utc=args.until or "",
            reason=args.reason,
            release_locks=not args.keep_claim,
        )
        if args.json:
            _print_json(rec)
            return 0
        print(
            f"COOLDOWN_SET: {rec['scope']}={rec['target']} until {rec['until_utc']} "
            f"(reason={rec['reason']}, released_locks={len(rec.get('released_locks', []))})"
        )
        return 0

    if action == "clear-cooldown":
        cleared = clear_worker_cooldown(
            cfg,
            worker=args.worker or "",
            pool=args.pool or "",
        )
        if args.json:
            _print_json(
                {
                    "ok": True,
                    "cleared": cleared,
                    "worker": args.worker or "",
                    "pool": args.pool or "",
                }
            )
            return 0
        print(f"COOLDOWN_CLEARED: removed {cleared} cooldown record(s).")
        return 0

    if action == "cooldowns":
        info = get_active_cooldowns(cfg, prune_expired=args.prune)
        if args.json:
            _print_json(info)
            return 0
        w_cds = info.get("workers") or {}
        p_cds = info.get("pools") or {}
        if not w_cds and not p_cds:
            print("Active cooldowns: 0")
            return 0
        print(f"Active cooldowns (cooling_workers={info.get('cooling_worker_ids', [])}):")
        for pname, rec in sorted(p_cds.items()):
            print(
                f"  [pool]   {pname} | until={rec.get('until_utc')} "
                f"(rem={rec.get('remaining_sec')}s) | reason={rec.get('reason', '')}"
            )
        for wid, rec in sorted(w_cds.items()):
            print(
                f"  [worker] {wid} | until={rec.get('until_utc')} "
                f"(rem={rec.get('remaining_sec')}s) | reason={rec.get('reason', '')}"
            )
        return 0

    return 2


def _cmd_harness(cfg: FleetConfig, args: argparse.Namespace) -> int:
    action = args.harness_action
    if action == "detect":
        items = detect_installed_harnesses(cfg)
        if args.json:
            _print_json(items)
            return 0
        for item in items:
            inst = "installed" if item.get("installed") else "missing"
            reg = f"mcp={item.get('registered_scope', 'none')}" if item.get("mcp_registered") else "mcp=unregistered"
            in_fleet = " [configured]" if item.get("configured_in_fleet") else ""
            print(
                f"  {item['id']:12s} | {inst:9s} | {reg:16s} | "
                f"bin={item.get('cli_binary') or 'n/a'}{in_fleet}"
            )
        return 0

    if action == "register":
        target_harness = (args.harness or "").strip()
        if bool(target_harness) == bool(args.all):
            print("ERROR: specify either a HARNESS name or --all (not both).", file=sys.stderr)
            return 2
        if args.all:
            results = register_all_configured_harnesses(cfg, scope=args.scope, dry_run=args.dry_run)
            if args.json:
                _print_json(results)
                return 0 if all(r.get("ok") for r in results) else 1
            for r in results:
                tag = (
                    "DRY_RUN"
                    if r.get("dry_run")
                    else ("WRITTEN" if r.get("written") else ("ALREADY_REGISTERED" if r.get("already_registered") else "SNIPPET"))
                )
                print(f"  [{tag:18s}] {r['harness']:12s} | path={r.get('config_path') or '(manual)'}")
                if r.get("message"):
                    print(f"    {r['message']}")
            return 0 if all(r.get("ok") for r in results) else 1

        res = register_harness_mcp(cfg, target_harness, scope=args.scope, dry_run=args.dry_run)
        if args.json:
            _print_json(res)
            return 0 if res.get("ok") else 1
        tag = (
            "DRY_RUN"
            if res.get("dry_run")
            else ("WRITTEN" if res.get("written") else ("ALREADY_REGISTERED" if res.get("already_registered") else "SNIPPET"))
        )
        print(f"[{tag}] {res['harness']} (scope={res['scope']}) -> {res.get('config_path') or '(manual snippet)'}")
        if res.get("backup_path"):
            print(f"  backup: {res['backup_path']}")
        if res.get("message"):
            print(f"  {res['message']}")
        if res.get("dry_run") or not res.get("config_path"):
            preview = str(res.get("preview") or "").rstrip()
            if preview:
                print(preview)
        return 0 if res.get("ok") else 1

    return 2


def _cmd_pool(cfg: FleetConfig, args: argparse.Namespace) -> int:
    action = args.pool_action
    if action == "status":
        rep = pool_runtime_status(cfg, pool_name=args.pool)
        if args.json:
            _print_json(rep)
            return 0
        print(
            f"Pools: {rep['total_pools']} | Running CLI workers: {rep['running_workers']}/{rep['total_workers']}"
            + (f" | Cooling pools: {', '.join(rep['cooling_pools'])}" if rep.get("cooling_pools") else "")
        )
        for p in rep.get("pools", []):
            cd_tag = " [COOLDOWN]" if p.get("cooling_down") else ""
            print(
                f"  pool '{p['name']}' | harness={p['harness']} model={p['model']} tier={p['tier']} "
                f"mode={p['mode']} running={p['running_count']}/{p['configured_workers']}{cd_tag}"
            )
            for w in p.get("workers", []):
                if w.get("running"):
                    st = f"UP (pid={w.get('pid')})"
                elif w.get("stale"):
                    st = "STALE"
                elif w.get("mode") == "mcp_attached":
                    st = "MCP_ATTACHED"
                else:
                    st = "DOWN"
                w_cd = " [COOLDOWN]" if w.get("cooling_down") else ""
                print(f"    worker-{w['worker']:6s} | {st:18s}{w_cd} | log={w.get('log_path', '')}")
        return 0

    if action == "up":
        rep = start_pool_workers(cfg, args.pool, dry_run=args.dry_run)
        if args.json:
            _print_json(rep)
            return 0 if rep.get("ok") else 1
        if rep.get("mode") == "mcp_attached":
            print(rep.get("message") or f"Pool '{rep['pool']}' is MCP-attached.")
            for w in rep.get("workers", []):
                print(f"  [MCP_ATTACHED   ] worker-{w['worker']} -> prompt `{w.get('mcp_prompt_name', '')}`")
            return 0
        if not rep.get("ok") and rep.get("error"):
            print(f"ERROR: {rep['error']}", file=sys.stderr)
        for w in rep.get("workers", []):
            st = str(w.get("status") or "").upper()
            pid_note = f" pid={w['pid']}" if w.get("pid") else ""
            err_note = f" {w['error']}" if w.get("error") else ""
            stream = sys.stdout if w.get("ok", True) else sys.stderr
            print(f"  [{st:15s}] worker-{w['worker']}{pid_note}{err_note}", file=stream)
        return 0 if rep.get("ok") else 1

    if action == "down":
        if not math.isfinite(args.timeout) or args.timeout <= 0.0:
            print("ERROR: --timeout must be a finite number strictly greater than 0.", file=sys.stderr)
            return 2
        rep = stop_pool_workers(cfg, pool_name=args.pool, timeout_sec=args.timeout)
        if args.json:
            _print_json(rep)
            return 0 if rep.get("ok") else 1
        workers = rep.get("workers") or []
        if not workers:
            print("No running CLI pool workers found.")
            return 0
        for w in workers:
            st = str(w.get("status") or "").upper()
            pid_note = f" pid={w['pid']}" if w.get("pid") else ""
            err_note = f" {w['error']}" if w.get("error") else ""
            stream = sys.stdout if w.get("ok", True) else sys.stderr
            print(f"  [{st:15s}] pool={w.get('pool')} worker-{w.get('worker')}{pid_note}{err_note}", file=stream)
        return 0 if rep.get("ok") else 1

    return 2


def _cmd_compile_worker(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.port < 0 or args.port > 65535:
        print(f"ERROR: --port must be between 0 and 65535 (got {args.port}).", file=sys.stderr)
        return 2
    try:
        return run_compile_worker_server(
            cfg,
            host=args.host,
            port=args.port,
            token=args.token,
            node_id=args.node_id,
            max_slots=args.max_slots,
            verbose=args.verbose,
        )
    except OSError as exc:
        print(f"ERROR: Could not start compile worker on {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 2


def _cmd_overseer(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.action == "audit":
        rep = run_audit(
            cfg,
            window_minutes=args.window_minutes,
            from_snapshot=bool(getattr(args, "from_snapshot", False)),
        )
        if args.json:
            _print_json(rep)
            return 0
        h = rep["host"]
        s = rep["submitter"]
        ref = rep.get("refresher", {})
        vel = rep.get("verified_solves_per_hour", {})
        vf = vel.get("fleet", {}) if isinstance(vel, dict) else {}
        vf_counts = vf.get("counts", {}) if isinstance(vf.get("counts"), dict) else {}
        sys_sum = rep.get("systematization", {}) if isinstance(rep.get("systematization"), dict) else {}
        fixes_by_rung = sys_sum.get("fixes_by_rung", {}) if isinstance(sys_sum.get("fixes_by_rung"), dict) else {}
        un_rep = sys_sum.get("unsystematized_repeats") or []
        inc_fix = sys_sum.get("incomplete_fixes") or []
        blocked_ext = rep.get("blocked_external") or "NO"
        rescue_cnt = int(rep.get("rescue_count") or 0)
        snap_tag = (
            f" | snapshot_age={rep.get('snapshot_age_sec', 0)}s"
            if rep.get("from_snapshot")
            else ""
        )
        load_str = "n/a" if h.get("load_1m") is None else f"{h['load_1m']}"
        print(
            f"=== OVERSEER AUDIT @ {rep['ts']}{snap_tag} | paused={rep['paused'] or 'NO'} | "
            f"blocked_external={blocked_ext} | rescue_count={rescue_cnt} | "
            f"backend={rep.get('backend', 'local')} | fleet_flags={rep['fleet_flags']} ==="
        )
        print(
            f"Verified solves/hr: 1h={vf.get('1h', 0.0)} ({vf_counts.get('1h', 0)}), "
            f"4h={vf.get('4h', 0.0)} ({vf_counts.get('4h', 0)}), "
            f"24h={vf.get('24h', 0.0)} ({vf_counts.get('24h', 0)}) | "
            f"total_verified={vf.get('total_verified', 0)}"
        )
        rep_note = (
            " | repeats=[" + ", ".join(f"{r['category']}({r['open_nudges']})" for r in un_rep[:5]) + "]"
            if un_rep
            else ""
        )
        print(
            f"Systematization: nudges={sys_sum.get('total_nudges', 0)} "
            f"fixes={sys_sum.get('total_fixes', 0)} "
            f"(R2={fixes_by_rung.get('2', 0)}, R3={fixes_by_rung.get('3', 0)}, R4={fixes_by_rung.get('4', 0)}) "
            f"harvests={sys_sum.get('total_harvests', 0)} | "
            f"repeat_debt={len(un_rep)} incomplete_fixes={len(inc_fix)}{rep_note}"
        )
        print(
            f"Host: {h['platform']} {h['cpus']} CPUs | RAM {h['ram_used_gb']}/{h['ram_total_gb']} GiB "
            f"(avail={h['ram_avail_gb']} GiB, {h['ram_used_pct']}%) | load1m={load_str} | "
            f"mode={h['aggressiveness']} | slots={h['compile_slots_active']}/{h['compile_slots_max']}"
        )
        print(
            f"Submitter: done={s['handoff']['done']} pending={s['handoff']['pending']} "
            f"processing={s['handoff']['processing']} raced={s['handoff']['raced']} failed={s['handoff']['failed']} | "
            f"site_receipts={s['batch']['site_receipts']} (rej={s['batch']['site_rejected']}) "
            f"sent_prs={s['batch']['sent_prs']} queue={s['batch']['queue']} sending={s['batch']['sending']} | "
            f"hb_age={s['heartbeats_age_sec']}"
        )
        def _fmt_sec(val: Any) -> str:
            return "n/a" if val is None else f"{val}s"

        print(
            f"Refresher: hb_age={_fmt_sec(ref.get('heartbeat_age_sec'))} | "
            f"tree_age={_fmt_sec(ref.get('tree_age_sec'))} | root_age={_fmt_sec(ref.get('root_age_sec'))}"
        )
        daemons_info = rep.get("daemons", {}).get("daemons", [])
        if daemons_info:
            d_parts = [
                f"{d['name']}={'up(pid=' + str(d['pid']) + ')' if d['running'] else ('stale' if d['stale'] else 'down')}"
                for d in daemons_info
            ]
            print(f"Daemons: {', '.join(d_parts)}")
        cd_info = rep.get("cooldowns") if isinstance(rep.get("cooldowns"), dict) else {}
        cooling_ids = cd_info.get("cooling_worker_ids") or []
        if cooling_ids:
            print(f"Cooldowns: cooling_workers={cooling_ids}")
        for w in rep["workers"]:
            claims_str = ", ".join(f"{c['problem']}({c['age_min']}m)" for c in w["active_claims"]) or "none"
            st = w["window_stats"]
            w_vel = w.get("verified_solves_per_hour") if isinstance(w.get("verified_solves_per_hour"), dict) else {}
            idle_str = "n/a" if w["idle_min"] is None else f"{w['idle_min']}m"
            unread_tag = f" unread={w['unread_inbox']}" if w.get("unread_inbox") else ""
            state_tag = f" [{w['state']}]" if w.get("state") else ""
            print(
                f"  worker-{w['worker']}{state_tag}: solves/hr={w_vel.get('1h', 0.0)}/1h,{w_vel.get('4h', 0.0)}/4h | "
                f"idle={idle_str}{unread_tag} | claims=[{claims_str}] | "
                f"disc={st['discover']} claim={st['claim']} comp={st['compile']}(fail={st['compile_fail']}) "
                f"handoff={st['handoff']} | FLAGS={w['flags']}"
            )
        return 0

    if args.action == "check-config":
        res = validate_config(cfg)
        if args.json:
            _print_json(res)
            return 0 if res.get("ok") else 1
        status = "OK" if res.get("ok") else "INVALID"
        print(
            f"CONFIG CHECK [{status}]: schema_version={res.get('schema_version')} "
            f"({len(res['errors'])} error(s), {len(res['warnings'])} warning(s))"
        )
        for err in res["errors"]:
            print(f"  [ERROR] {err}", file=sys.stderr)
        for warn in res["warnings"]:
            print(f"  [WARN]  {warn}")
        return 0 if res.get("ok") else 1

    if args.action == "ack-step-back":
        res = ack_step_back(cfg)
        if args.json:
            _print_json(res)
            return 0
        print(
            f"STEP_BACK_ACKED: total_verified={res['last_step_back_solves']} at {res['acked_utc']} "
            f"(next due at {res['next_due_at_solves']} solves)"
        )
        return 0

    if args.action == "sys":
        sa = args.sys_action
        if sa == "nudge":
            rec = log_sys_nudge(cfg, args.category, args.worker, args.summary)
            if args.json:
                _print_json(rec)
                return 0
            print(f"SYS_NUDGE_LOGGED: category={rec['category']} worker={rec['worker'] or 'fleet'}")
            return 0
        if sa == "fix":
            rec = log_sys_fix(
                cfg,
                args.category,
                args.rung,
                args.files,
                args.smoke_test,
                kind=args.kind,
                purged_poisoned_state=args.purged_poisoned_state,
                propagated=args.propagated,
                summary=args.summary,
            )
            if args.json:
                _print_json(rec)
                return 0
            print(f"SYS_FIX_LOGGED: category={rec['category']} rung={rec['rung']} files={len(rec['files'])}")
            return 0
        if sa == "harvest":
            rec = log_sys_harvest(
                cfg,
                args.source_worker,
                args.pattern,
                args.rung,
                args.files,
                args.smoke_test,
                propagated=args.propagated,
                impact_solves_per_hr=args.impact_solves_per_hr,
                summary=args.summary,
            )
            if args.json:
                _print_json(rec)
                return 0
            print(
                f"SYS_HARVEST_LOGGED: source={rec['source_worker'] or 'fleet'} "
                f"rung={rec['rung']} pattern={rec['pattern']}"
            )
            return 0
        if sa == "status":
            rep = summarize_ledger(cfg)
            if args.json:
                _print_json(rep)
                return 0
            fbr = rep.get("fixes_by_rung") or {}
            print(
                f"Systematization Ledger: entries={rep['entries_count']} | "
                f"nudges={rep['total_nudges']} fixes={rep['total_fixes']} "
                f"(R2={fbr.get('2', 0)}, R3={fbr.get('3', 0)}, R4={fbr.get('4', 0)}) "
                f"harvests={rep['total_harvests']}"
            )
            if rep["unsystematized_repeats"]:
                print("  Unsystematized repeats (Rule-of-Two debt):")
                for item in rep["unsystematized_repeats"]:
                    print(
                        f"    - {item['category']}: {item['open_nudges']} open nudge(s) "
                        f"(total={item['total_nudges']}, highest_rung={item['highest_rung_fix']})"
                    )
            if rep["incomplete_fixes"]:
                print(f"  Incomplete Rung 3/4 fixes: {len(rep['incomplete_fixes'])}")
                for item in rep["incomplete_fixes"]:
                    print(
                        f"    - {item.get('category', '?')} (R{item.get('rung', '?')}): "
                        f"{', '.join(item.get('incomplete_reasons', []))}"
                    )
            return 0
        return 2

    if args.action == "bus":
        ba = args.bus_action
        if ba == "read":
            if not math.isfinite(args.since_epoch) or args.since_epoch < 0.0:
                print("ERROR: --since-epoch must be a finite number >= 0.", file=sys.stderr)
                return 2
            if args.limit <= 0:
                print("ERROR: --limit must be strictly greater than 0.", file=sys.stderr)
                return 2
            ev_types = {t.strip().upper() for t in args.event_types if t.strip()} if args.event_types else None
            events = read_bus_events(
                cfg,
                since_epoch=args.since_epoch,
                event_types=ev_types or None,
                limit=args.limit,
            )
            if args.json:
                _print_json(events)
                return 0
            if not events:
                print("Bus events: 0")
                return 0
            for ev in events:
                print(
                    f"  [{ev.get('ts', '')}] ({ev.get('source_harness', 'fleet')}) "
                    f"{ev.get('event_type', 'ADVISORY')}: {ev.get('summary', '')}"
                )
            return 0
        if ba == "publish":
            payload_dict: dict[str, Any] | None = None
            if args.payload:
                try:
                    parsed = json.loads(args.payload)
                except (json.JSONDecodeError, ValueError) as exc:
                    print(f"ERROR: --payload must be valid JSON ({exc}).", file=sys.stderr)
                    return 2
                if not isinstance(parsed, dict):
                    print("ERROR: --payload must be a JSON object.", file=sys.stderr)
                    return 2
                payload_dict = parsed
            rec = publish_bus_event(
                cfg,
                args.source_harness,
                args.event_type,
                summary=args.summary,
                payload=payload_dict,
            )
            if args.json:
                _print_json(rec)
                return 0
            print(
                f"BUS_PUBLISHED: id={rec['id']} [{rec['source_harness']}] "
                f"{rec['event_type']}: {rec['summary']}"
            )
            return 0
        return 2

    if args.action == "spot-check":
        target_worker = ""
        if args.worker:
            validated = _validate_known_worker(cfg, args.worker)
            if validated is None:
                return 2
            target_worker = validated
        rep = run_spot_check(cfg, recent_minutes=args.recent_minutes, worker=target_worker)
        if args.json:
            _print_json(rep)
            return 1 if rep["flagged_files"] > 0 and args.strict else 0
        print(
            f"=== PRIMARY-ARTIFACT SPOT-CHECK @ {rep['ts']} "
            f"(last {rep['recent_minutes']}m: checked={rep['checked_files']}, flagged={rep['flagged_files']}) ==="
        )
        for w, files in rep["workers"].items():
            if not files:
                continue
            print(f"  [worker-{w}] ({len(files)} recent .lean file(s)):")
            for f in files:
                iss = f" !! {', '.join(f['issues'])}" if f["issues"] else " OK"
                print(
                    f"    {f['area']}/{f['name']} | {f['kib']} KiB | {f['lines']}L | "
                    f"sorry={f['sorry']} ax={f['axiom']} nd={f['native_decide']} sol={f['has_solution']}{iss}"
                )
        return 1 if rep["flagged_files"] > 0 and args.strict else 0

    if args.action == "race-check":
        rep = run_race_check(cfg, auto_nudge=args.auto_nudge, touch_unraced=args.touch_unraced)
        if args.json:
            _print_json(rep)
            return 0
        api_tag = "OK" if rep.get("api_ok", True) else f"API_ERROR({rep.get('api_error', '')})"
        print(
            f"=== RACE CHECK @ {rep['ts']} | api={api_tag} "
            f"(active={rep['active_locks']}, raced={len(rep['raced'])}, "
            f"unverified={len(rep.get('unverified', []))}, clean={len(rep['clean'])}) ==="
        )
        for r in rep["raced"]:
            print(f"  [RACED] worker-{r['solver'] or '?'} {r['problem']}: {r['reason']}")
        for u in rep.get("unverified", []):
            print(f"  [UNVERIFIED] worker-{u['solver'] or '?'} {u['problem']} (age={u['age_min']}m): {u['reason']}")
        for c in rep["clean"]:
            t_tag = " [touched]" if c["touched"] else ""
            print(f"  [CLEAN] worker-{c['solver'] or '?'} {c['problem']} (age={c['age_min']}m){t_tag}")
        return 0

    if args.action == "nudge":
        if not args.worker or not args.message:
            print("ERROR: --worker and --message are required for `overseer nudge`.", file=sys.stderr)
            return 2
        validated = _validate_known_worker(cfg, args.worker)
        if validated is None:
            return 2
        rec = post_inbox_message(cfg, validated, args.message, severity=args.severity)
        if args.json:
            _print_json(rec)
            return 0
        print(f"NUDGE_QUEUED: id={rec['id']} -> worker-{rec['worker']} [{rec['severity']}]")
        return 0

    if args.action == "prune-scratch":
        if not math.isfinite(args.hours) or args.hours <= 0:
            print("ERROR: --hours must be a finite number strictly greater than 0.", file=sys.stderr)
            return 2
        target_worker = ""
        if args.worker:
            validated = _validate_known_worker(cfg, args.worker)
            if validated is None:
                return 2
            target_worker = validated
        res = prune_scratch(cfg, older_than_hours=args.hours, dry_run=args.dry_run, worker=target_worker)
        if args.json:
            _print_json(res)
            return 0
        tag = "DRY-RUN would remove" if res["dry_run"] else "Removed"
        print(
            f"{tag} {res['files']} scratch file(s) [worker={res['worker']}] "
            f"older than {res['older_than_hours']}h ({res['reclaimed_mb']} MiB)."
        )
        return 0

    if args.action == "prune-artifacts":
        if not math.isfinite(args.hours) or args.hours <= 0:
            print("ERROR: --hours must be a finite number strictly greater than 0.", file=sys.stderr)
            return 2
        if args.worker:
            print(
                "ERROR: --worker is supported for prune-scratch only; "
                "prune-artifacts operates on fleet-wide completed staged artifacts.",
                file=sys.stderr,
            )
            return 2
        res = prune_merged_artifacts(cfg, older_than_hours=args.hours, dry_run=args.dry_run)
        if args.json:
            _print_json(res)
            return 0
        tag = "DRY-RUN would remove" if res["dry_run"] else "Removed"
        print(f"{tag} {res['files']} aged staged artifact(s) older than {res['older_than_hours']}h ({res['reclaimed_mb']} MiB).")
        return 0

    return 2


def _cmd_inbox(cfg: FleetConfig, args: argparse.Namespace) -> int:
    w = normalize_worker_id(args.worker)
    if args.action == "ack":
        msg_ids = args.ids if getattr(args, "ids", None) else None
        n = ack_inbox(cfg, w, msg_ids=msg_ids)
        if args.json:
            _print_json({"worker": w, "acked": n, "ids": msg_ids})
            return 0
        print(f"Acknowledged {n} inbox message(s) for worker '{w}'.")
        return 0
    msgs = read_inbox(cfg, w, unread_only=not args.all)
    if args.json:
        _print_json(msgs)
        return 0
    if not msgs:
        print(f"No {'messages' if args.all else 'unread messages'} for worker '{w}'.")
        return 0
    for m in msgs:
        st = "ACK" if m.get("acked") else "NEW"
        print(f"  [{st} {str(m.get('severity','info')).upper()} @ {m.get('ts','')}] ({m.get('id')}) {m.get('message')}")
    return 0


def _cmd_prompts(cfg: FleetConfig, args: argparse.Namespace) -> int:
    try:
        res = generate_ready_prompts(cfg, out_dir=args.out_dir or None)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.json:
        _print_json(res)
        return 0
    print(
        f"Generated {len(res['solver_files'])} ready solver prompt(s) + overseer.md in {res['out_dir']} "
        f"(workers: {', '.join(res['workers'])})."
    )
    if res["pruned_stale"]:
        print(f"  Pruned stale prompt file(s): {', '.join(res['pruned_stale'])}")
    print("  Solver prompts:  solver-<id>.md  (paste one per solver chat)")
    print("  Overseer prompt: overseer.md     (required core pillar — run on a 15-20m schedule)")
    return 0


def _cmd_up(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.status:
        rep = daemon_status(cfg, only=args.only)
        if args.json:
            _print_json(rep)
            return 0 if rep["all_running"] else 1
        print(f"Managed daemons ({rep['running_count']}/{rep['expected_count']} running):")
        for d in rep["daemons"]:
            st = f"UP (pid={d['pid']})" if d["running"] else ("STALE" if d["stale"] else "DOWN")
            print(f"  {d['name']:14s} | {st:18s} | log={d['log_path']}")
        return 0 if rep["all_running"] else 1

    rep = up_fleet(cfg, only=args.only)
    if args.json:
        _print_json(rep)
        return 0 if rep["ok"] else 1
    for d in rep["daemons"]:
        if d["ok"]:
            tag = "ALREADY_RUNNING" if d["status"] == "already_running" else "STARTED"
            print(f"  [{tag:15s}] {d['name']:12s} pid={d['pid']} log={d['log_path']}")
        else:
            print(f"  [FAILED         ] {d['name']:12s} {d.get('error', '')} (log={d['log_path']})", file=sys.stderr)
            for ln in d.get("log_tail", [])[-5:]:
                print(f"    | {ln}", file=sys.stderr)
    return 0 if rep["ok"] else 1


def _cmd_down(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        print("ERROR: --timeout must be a finite number strictly greater than 0.", file=sys.stderr)
        return 2
    rep = down_fleet(cfg, only=args.only, timeout_sec=args.timeout)
    if args.json:
        _print_json(rep)
        return 0 if rep["ok"] else 1
    for d in rep["daemons"]:
        if d["ok"]:
            tag = "STOPPED" if d["status"] == "stopped" else "ALREADY_STOPPED"
            stale_note = " (reaped stale record)" if d.get("reaped_stale") else ""
            pid_note = f" pid={d['pid']}" if d.get("pid") else ""
            print(f"  [{tag:15s}] {d['name']:12s}{pid_note}{stale_note}")
        else:
            print(f"  [STOP_FAILED    ] {d['name']:12s} {d.get('error', '')}", file=sys.stderr)
    return 0 if rep["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lts-fleet",
        description="Self-improving, self-tuning Lean 4 solver-fleet orchestration engine for lefttosolve.com",
    )
    p.add_argument("--config", default=None, help="Path to fleet.config.json (auto-discovered by default)")
    p.add_argument("--version", action="version", version=f"lefttosolve-fleet {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # init
    p_init = sub.add_parser("init", help="Interactive setup wizard & workspace provisioner")
    p_init.add_argument("--handle", default="", help="GitHub handle")
    p_init.add_argument("--aggressiveness", choices=("quiet", "balanced", "max"), default="")
    p_init.add_argument("--workers", type=int, default=0)
    p_init.add_argument("--submitters", type=int, default=0)
    p_init.add_argument("--harness", choices=VALID_HARNESSES, default="", help="Primary agent harness for default pool")
    p_init.add_argument("--model", default="", help="Model name for default worker pool")
    p_init.add_argument("--tier", choices=VALID_POOL_TIERS, default="", help="Target queue tier for default worker pool")
    p_init.add_argument("--mode", choices=("site", "pr"), default="", help="Submission mode (site or pr)")
    p_init.add_argument("--non-interactive", action="store_true")
    p_init.add_argument("--skip-clone", action="store_true")
    p_init.add_argument("--skip-cache", action="store_true")
    p_init.add_argument("--generate-ssh-key", action="store_true")

    # doctor
    sub.add_parser("doctor", help="Preflight health check for OS, toolchain, repos, and config")

    # prompts
    p_pr = sub.add_parser("prompts", help="Generate ready-to-paste per-worker solver prompts and overseer.md")
    p_pr.add_argument("--out-dir", default="", help="Override output directory (default: prompts/ready/)")
    p_pr.add_argument("--json", action="store_true")

    # up / down (detached daemon lifecycle)
    p_up = sub.add_parser("up", help="Start background refresher, hygiene & submitter daemon(s) in detached mode")
    p_up.add_argument("--detach", action="store_true", help="Run detached in background (default behavior)")
    p_up.add_argument("--only", choices=("all", "refresher", "submitter", "hygiene"), default="all")
    p_up.add_argument("--status", action="store_true", help="Inspect managed daemon status without starting")
    p_up.add_argument("--json", action="store_true")

    p_dn = sub.add_parser("down", help="Stop managed background daemon(s) using strict PID-identity verification")
    p_dn.add_argument("--only", choices=("all", "refresher", "submitter", "hygiene"), default="all")
    p_dn.add_argument("--timeout", type=float, default=5.0, help="Graceful shutdown wait seconds before kill")
    p_dn.add_argument("--json", action="store_true")

    # resources
    p_res = sub.add_parser("resources", help="Inspect host RAM/CPU and aggressiveness compile budgets")
    p_res.add_argument("--aggressiveness", choices=("quiet", "balanced", "max"), default="")
    p_res.add_argument("--compare", action="store_true", help="Compare quiet, balanced, and max profiles")
    p_res.add_argument("--json", action="store_true")

    # discover
    p_disc = sub.add_parser("discover", help="Refresh or query sharded shallow-tree and direct-root queues")
    p_disc.add_argument("action", choices=("next", "refresh"))
    p_disc.add_argument("--mode", choices=("tree", "root", "all"), default="tree")
    p_disc.add_argument("--worker", default="")
    p_disc.add_argument("--tier", default="all")
    p_disc.add_argument("--top", type=int, default=10)
    p_disc.add_argument("--max-depth", type=int, default=None)
    p_disc.add_argument("--no-live-check", action="store_true")
    p_disc.add_argument("--unsharded", action="store_true")
    p_disc.add_argument("--json", action="store_true")

    # claim
    p_cl = sub.add_parser("claim", help="Atomic workspace claim locks, skip registry, and collision guards")
    p_cl.add_argument("action", choices=("claim", "renew", "release", "skip", "list", "prune"))
    p_cl.add_argument("--worker", default="")
    p_cl.add_argument("--problem", default="")
    p_cl.add_argument("--reason", default="")
    p_cl.add_argument("--stale-minutes", type=int, default=None)
    p_cl.add_argument("--allow-overlap", action="store_true")
    p_cl.add_argument("--allow-tier3", action="store_true")
    p_cl.add_argument("--allow-deep", action="store_true")
    p_cl.add_argument("--force-skip", action="store_true")
    p_cl.add_argument("--skip-remote-check", action="store_true")
    p_cl.add_argument("--force", action="store_true", help="Force renew/release even if another worker holds the lock")
    p_cl.add_argument("--rescue", action="store_true", help="Snapshot partial Lean progress into claims/rescue/ before release")
    p_cl.add_argument("--proof-path", default="", help="Optional partial .lean file path for --rescue")
    p_cl.add_argument("--attempted-notes", default="", help="Concise notes on attempted strategies for --rescue")
    p_cl.add_argument("--diagnostics", default="", help="Optional compiler diagnostic tail for --rescue")
    p_cl.add_argument("--allow-transient", action="store_true", help="Allow logging transient failure reason to skip_targets.jsonl")
    p_cl.add_argument("--json", action="store_true")

    # release (top-level shorthand for claim release + structured --rescue)
    p_rel = sub.add_parser("release", help="Release an active claim lock (optionally saving a partial-work --rescue bundle)")
    p_rel.add_argument("--worker", required=True)
    p_rel.add_argument("--problem", required=True)
    p_rel.add_argument("--reason", default="")
    p_rel.add_argument("--force", action="store_true", help="Force release even if another worker holds the lock")
    p_rel.add_argument("--rescue", action="store_true", help="Snapshot partial Lean progress into claims/rescue/ before release")
    p_rel.add_argument("--proof-path", default="", help="Optional partial .lean file path for --rescue")
    p_rel.add_argument("--attempted-notes", default="", help="Concise notes on attempted strategies for --rescue")
    p_rel.add_argument("--diagnostics", default="", help="Optional compiler diagnostic tail for --rescue")
    p_rel.add_argument("--allow-transient", action="store_true", help="Allow logging transient failure reason to skip_targets.jsonl")
    p_rel.add_argument("--json", action="store_true")

    # stage
    p_st = sub.add_parser("stage", help="Fast upstream prerequisite fetcher, brief/skeleton generator, and .olean builder")
    p_st.add_argument("--worker", required=True)
    p_st.add_argument("--target", required=True)
    p_st.add_argument("--no-compile", action="store_true")
    p_st.add_argument("--no-brief", action="store_true", help="Skip downloading agent.txt brief")
    p_st.add_argument("--lease", action="store_true", help="Also attempt to acquire an advisory server desk lease")

    # compile
    p_co = sub.add_parser("compile", help="Fast lint + mid-flight race check + resource-gated Lean 4 compile")
    p_co.add_argument("--worker", required=True)
    p_co.add_argument("--file", required=True)
    p_co.add_argument("--max-heartbeats", type=int, default=0)
    p_co.add_argument("--skip-lint", action="store_true")
    p_co.add_argument("--ignore-race", action="store_true")

    # inline
    p_inl = sub.add_parser("inline", help="Deterministically inline verified helper proofs H1..Hk into one standalone root proof")
    p_inl.add_argument("--root", required=True, help="Root problem ID")
    p_inl.add_argument("--reduction", required=True, help="Path to root reduction/combining .lean file")
    p_inl.add_argument("--helpers", nargs="+", required=True, help="Ordered path(s) to verified helper proof .lean files")
    p_inl.add_argument("--out", default="", help="Optional output file path (written atomically)")
    p_inl.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_INLINED_BYTES, help="Max assembled byte size (default: 491520)")
    p_inl.add_argument("--required-import", default="", help="Optional required import pinned to line 1")
    p_inl.add_argument("--json", action="store_true")

    # audit-statement
    p_aud = sub.add_parser("audit-statement", help="Zero-cost pre-flight static formalization audit on a Lean statement file")
    p_aud.add_argument("problem_id", help="Problem ID (selects family-calibrated risk threshold)")
    p_aud.add_argument("file_path", help="Path to the .lean statement file")
    p_aud.add_argument("--json", action="store_true")

    # rescue
    p_rsc = sub.add_parser("rescue", help="Inspect, resolve, or prune partial-work rescue bundles in claims/rescue/")
    p_rsc.add_argument("action", choices=("list", "show", "resolve", "prune"))
    p_rsc.add_argument("target", nargs="?", default="", help="Optional positional problem ID (shorthand for --problem)")
    p_rsc.add_argument("--problem", default="", help="Problem ID (required for show/resolve)")
    p_rsc.add_argument("--status", choices=("solved", "abandoned"), default="solved", help="Resolution status (default: solved)")
    p_rsc.add_argument("--worker", default="", help="Optional worker ID attributing resolution")
    p_rsc.add_argument("--hours", type=float, default=72.0, help="Max age in hours for prune (default: 72.0)")
    p_rsc.add_argument("--include-claimed", action="store_true", help="Include claimed bundles in list")
    p_rsc.add_argument("--include-closed", action="store_true", help="Include solved/abandoned bundles in list")
    p_rsc.add_argument("--all", action="store_true", help="Include claimed and closed bundles in list")
    p_rsc.add_argument("--json", action="store_true")

    # handoff
    p_ho = sub.add_parser("handoff", help="Instant (<1s) non-blocking handoff to background submitter")
    p_ho.add_argument("--worker", required=True)
    p_ho.add_argument("--problem", required=True)
    p_ho.add_argument("--allow-shorter", action="store_true")

    # atomic-submit
    p_at = sub.add_parser("atomic-submit", help="SHA256-cached atomic multi-file reduction + leaves verification/handoff")
    p_at.add_argument("--worker", required=True)
    p_at.add_argument("--items", nargs="+", required=True, help="Ordered problem IDs (parents before children)")
    p_at.add_argument("--verify-only", action="store_true")

    # submitter daemon
    p_sub = sub.add_parser("submitter", help="Run dedicated background verification & batch flush daemon")
    p_sub.add_argument("--name", default="submitter")
    p_sub.add_argument("--poll-sec", type=int, default=5)
    p_sub.add_argument("--flush-min", type=int, default=None)
    p_sub.add_argument("--flush-idle", type=int, default=None)
    p_sub.add_argument("--once", action="store_true")

    # refresher daemon
    p_ref = sub.add_parser("refresher", help="Run periodic background queue refresher daemon")
    p_ref.add_argument("--interval", type=int, default=None)
    p_ref.add_argument("--max-depth", type=int, default=None)
    p_ref.add_argument("--once", action="store_true")

    # hygiene daemon
    p_hyg = sub.add_parser("hygiene", help="Run deterministic zero-token background hygiene daemon")
    p_hyg.add_argument("--once", action="store_true", help="Run one full hygiene tick and exit")
    p_hyg.add_argument("--interval", type=float, default=None, help="Tick interval in seconds (must be > 0)")
    p_hyg.add_argument("--json", action="store_true", help="Emit JSON snapshot output (with --once)")

    # mcp server
    p_mcp = sub.add_parser("mcp", help="Run the shared JSON-RPC 2.0 MCP tool server (stdio or loopback HTTP)")
    p_mcp.add_argument("--transport", choices=("stdio", "http"), default="stdio", help="MCP transport mode (default: stdio)")
    p_mcp.add_argument("--host", default="127.0.0.1", help="Loopback host for HTTP transport (default: 127.0.0.1)")
    p_mcp.add_argument("--port", type=int, default=8766, help="Loopback port for HTTP transport (default: 8766)")
    p_mcp.add_argument("--token", default="", help="Optional X-LTS-Token secret for HTTP transport")

    # compile-worker server
    p_cw = sub.add_parser("compile-worker", help="Run persistent HTTP+JSON remote Lean compile worker daemon")
    p_cw.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_cw.add_argument("--port", type=int, default=8790, help="Bind port (default: 8790)")
    p_cw.add_argument("--token", default=None, help="Shared X-LTS-Worker-Token secret (auto-generated if omitted)")
    p_cw.add_argument("--node-id", default=None, help="Optional worker node identifier")
    p_cw.add_argument("--max-slots", type=int, default=None, help="Override concurrent compile slot cap")
    p_cw.add_argument("--verbose", action="store_true", help="Log HTTP worker requests to stderr")

    # worker cooldowns
    p_wk = sub.add_parser("worker", help="Manage per-worker and per-pool quota cooldowns")
    wk_sub = p_wk.add_subparsers(dest="worker_action", required=True)

    p_wk_cd = wk_sub.add_parser("cooldown", help="Place a worker or pool in quota cooldown")
    wk_cd_grp = p_wk_cd.add_mutually_exclusive_group(required=True)
    wk_cd_grp.add_argument("--worker", default="", help="Worker ID to cool down")
    wk_cd_grp.add_argument("--pool", default="", help="Pool name to cool down")
    p_wk_cd.add_argument("--seconds", type=int, default=3600, help="Cooldown duration in seconds (default: 3600)")
    p_wk_cd.add_argument("--until", default="", help="Explicit ISO-8601 UTC expiry timestamp (overrides --seconds)")
    p_wk_cd.add_argument("--reason", default="quota", help="Cooldown reason (default: quota)")
    p_wk_cd.add_argument("--keep-claim", action="store_true", help="Keep active claim locks instead of releasing them")
    p_wk_cd.add_argument("--json", action="store_true")

    p_wk_clr = wk_sub.add_parser("clear-cooldown", help="Clear an active worker or pool cooldown")
    wk_clr_grp = p_wk_clr.add_mutually_exclusive_group(required=True)
    wk_clr_grp.add_argument("--worker", default="", help="Worker ID to clear")
    wk_clr_grp.add_argument("--pool", default="", help="Pool name to clear")
    wk_clr_grp.add_argument("--all", action="store_true", help="Clear all active worker and pool cooldowns")
    p_wk_clr.add_argument("--json", action="store_true")

    p_wk_ls = wk_sub.add_parser("cooldowns", help="List active worker and pool quota cooldowns")
    p_wk_ls.add_argument("--prune", action="store_true", help="Also prune expired cooldown files")
    p_wk_ls.add_argument("--json", action="store_true")

    # harness detect / register
    p_har = sub.add_parser("harness", help="Detect installed agent harnesses and register the lts-fleet MCP server")
    har_sub = p_har.add_subparsers(dest="harness_action", required=True)

    p_hd = har_sub.add_parser("detect", help="Detect installed Tier-1 agent harnesses and MCP status")
    p_hd.add_argument("--json", action="store_true")

    p_hr = har_sub.add_parser("register", help="Register lefttosolve-fleet MCP server for a harness or --all configured harnesses")
    p_hr.add_argument("harness", nargs="?", default="", help=f"Harness ID ({', '.join(VALID_HARNESSES)})")
    p_hr.add_argument("--all", action="store_true", help="Register every harness configured in fleet.config.json pools")
    p_hr.add_argument("--scope", choices=("workspace", "user"), default="workspace", help="Config scope (default: workspace)")
    p_hr.add_argument("--dry-run", action="store_true", help="Preview changes without writing files")
    p_hr.add_argument("--json", action="store_true")

    # pool status / up / down
    p_pool = sub.add_parser("pool", help="Inspect, start, or stop configured harness worker pools")
    pool_sub = p_pool.add_subparsers(dest="pool_action", required=True)

    p_ps = pool_sub.add_parser("status", help="Inspect runtime status and cooldowns of configured pools")
    p_ps.add_argument("--pool", default="", help="Optional pool name filter")
    p_ps.add_argument("--json", action="store_true")

    p_pu = pool_sub.add_parser("up", help="Start CLI pool workers (or display MCP launch bundles for IDE pools)")
    p_pu.add_argument("--pool", required=True, help="Configured pool name")
    p_pu.add_argument("--dry-run", action="store_true", help="Preview launch plan without spawning processes")
    p_pu.add_argument("--json", action="store_true")

    p_pd = pool_sub.add_parser("down", help="Stop verified running CLI pool worker processes")
    p_pd.add_argument("--pool", default="", help="Pool name (omit to stop all CLI pool workers)")
    p_pd.add_argument("--timeout", type=float, default=10.0, help="Graceful shutdown timeout in seconds (default: 10.0)")
    p_pd.add_argument("--json", action="store_true")

    # overseer
    p_ov = sub.add_parser(
        "overseer",
        help="Built-in active fleet overseer (audit, spot-check, race-check, nudge, check-config, ack-step-back, sys, bus)",
    )
    ov_sub = p_ov.add_subparsers(dest="action", required=True)

    p_ov_aud = ov_sub.add_parser("audit", help="Run full fleet telemetry, velocity, and systematization audit")
    p_ov_aud.add_argument("--window-minutes", type=int, default=20)
    p_ov_aud.add_argument("--from-snapshot", action="store_true", help="Return fresh hygiene snapshot (<120s) when available")
    p_ov_aud.add_argument("--json", action="store_true")

    p_ov_sc = ov_sub.add_parser("spot-check", help="Inspect actual recent .lean files for soundness and lint traps")
    p_ov_sc.add_argument("--recent-minutes", type=int, default=45)
    p_ov_sc.add_argument("--worker", default="")
    p_ov_sc.add_argument("--strict", action="store_true")
    p_ov_sc.add_argument("--json", action="store_true")

    p_ov_rc = ov_sub.add_parser("race-check", help="Check active claim locks against upstream, /api/pending, and /api/desk/taken")
    p_ov_rc.add_argument("--auto-nudge", action="store_true")
    p_ov_rc.add_argument("--touch-unraced", action="store_true")
    p_ov_rc.add_argument("--json", action="store_true")

    p_ov_nu = ov_sub.add_parser("nudge", help="Deliver an evidence-backed advisory to a worker's Maildir inbox")
    p_ov_nu.add_argument("--worker", default="")
    p_ov_nu.add_argument("--message", default="")
    p_ov_nu.add_argument("--severity", choices=("info", "warn", "urgent"), default="warn")
    p_ov_nu.add_argument("--json", action="store_true")

    p_ov_ps = ov_sub.add_parser("prune-scratch", help="Delete worker scratch files older than --hours")
    p_ov_ps.add_argument("--worker", default="")
    p_ov_ps.add_argument("--hours", type=float, default=24.0)
    p_ov_ps.add_argument("--dry-run", action="store_true")
    p_ov_ps.add_argument("--json", action="store_true")

    p_ov_pa = ov_sub.add_parser("prune-artifacts", help="Delete aged staged handoff .lean copies older than --hours")
    p_ov_pa.add_argument("--worker", default="", help=argparse.SUPPRESS)
    p_ov_pa.add_argument("--hours", type=float, default=48.0)
    p_ov_pa.add_argument("--dry-run", action="store_true")
    p_ov_pa.add_argument("--json", action="store_true")

    p_ov_cc = ov_sub.add_parser("check-config", help="Validate schema_version 2 fleet.config.json settings")
    p_ov_cc.add_argument("--json", action="store_true")

    p_ov_sb = ov_sub.add_parser("ack-step-back", help="Acknowledge a completed systemic step-back review")
    p_ov_sb.add_argument("--json", action="store_true")

    p_ov_sys = ov_sub.add_parser("sys", help="Manage the 4-rung systematization & Rule-of-Two ledger")
    sys_sub = p_ov_sys.add_subparsers(dest="sys_action", required=True)

    p_sys_nu = sys_sub.add_parser("nudge", help="Log a Rung 1 one-off nudge category in the systematization ledger")
    p_sys_nu.add_argument("--category", required=True)
    p_sys_nu.add_argument("--worker", default="")
    p_sys_nu.add_argument("--summary", default="")
    p_sys_nu.add_argument("--json", action="store_true")

    p_sys_fx = sys_sub.add_parser("fix", help="Log a Rung 2/3/4 systematization fix (--smoke-test required for Rung 3/4)")
    p_sys_fx.add_argument("--category", required=True)
    p_sys_fx.add_argument("--rung", type=int, required=True, help="Systematization rung (2, 3, or 4)")
    p_sys_fx.add_argument("--files", "--file", dest="files", nargs="+", action="extend", default=[], help="Modified file path(s)")
    p_sys_fx.add_argument("--smoke-test", default="", help="E2E smoke test command/result (required for Rung 3/4)")
    p_sys_fx.add_argument("--kind", default="guardrail", help="Fix kind (guardrail, cache_fix, skip_fix, filter_fix)")
    p_sys_fx.add_argument("--purged-poisoned-state", action="store_true")
    p_sys_fx.add_argument("--propagated", action="store_true")
    p_sys_fx.add_argument("--summary", default="")
    p_sys_fx.add_argument("--json", action="store_true")

    p_sys_hv = sys_sub.add_parser("harvest", help="Log a harvested top-worker pattern systematized at Rung 2/3/4")
    p_sys_hv.add_argument("--worker", "--source-worker", dest="source_worker", default="")
    p_sys_hv.add_argument("--pattern", required=True)
    p_sys_hv.add_argument("--rung", type=int, required=True, help="Systematization rung (2, 3, or 4)")
    p_sys_hv.add_argument("--files", "--file", dest="files", nargs="+", action="extend", default=[], help="Modified file path(s)")
    p_sys_hv.add_argument("--smoke-test", default="", help="E2E smoke test command/result (required for Rung 3/4)")
    p_sys_hv.add_argument("--propagated", action="store_true")
    p_sys_hv.add_argument("--impact", "--impact-solves-per-hr", dest="impact_solves_per_hr", default="")
    p_sys_hv.add_argument("--summary", default="")
    p_sys_hv.add_argument("--json", action="store_true")

    p_sys_st = sys_sub.add_parser("status", help="Summarize systematization ledger and Rule-of-Two repeat debt")
    p_sys_st.add_argument("--json", action="store_true")

    p_ov_bus = ov_sub.add_parser("bus", help="Read or publish neutral cross-harness advisories (claims/armada_bus.jsonl)")
    bus_sub = p_ov_bus.add_subparsers(dest="bus_action", required=True)

    p_bus_rd = bus_sub.add_parser("read", help="Read recent neutral cross-harness bus events")
    p_bus_rd.add_argument("--since-epoch", type=float, default=0.0)
    p_bus_rd.add_argument("--type", "--event-type", dest="event_types", action="append", default=None)
    p_bus_rd.add_argument("--limit", type=int, default=50)
    p_bus_rd.add_argument("--json", action="store_true")

    p_bus_pb = bus_sub.add_parser("publish", help="Publish a neutral cross-harness advisory event")
    p_bus_pb.add_argument("--source-harness", "--harness", dest="source_harness", default="fleet")
    p_bus_pb.add_argument("--type", "--event-type", dest="event_type", required=True)
    p_bus_pb.add_argument("--summary", default="")
    p_bus_pb.add_argument("--payload", default="", help="Optional JSON object string")
    p_bus_pb.add_argument("--json", action="store_true")

    # inbox
    p_in = sub.add_parser("inbox", help="Read or acknowledge Overseer inbox messages for a worker")
    p_in.add_argument("action", choices=("read", "ack"))
    p_in.add_argument("--worker", required=True)
    p_in.add_argument("--id", action="append", dest="ids", default=None, help="Acknowledge specific message ID(s)")
    p_in.add_argument("--all", action="store_true")
    p_in.add_argument("--json", action="store_true")

    # block / unblock (external infra/cluster/API blockers)
    p_blk = sub.add_parser("block", help="Write claims/BLOCKED_EXTERNAL.flag for a verified external blocker")
    p_blk.add_argument("--reason", required=True, help="Concise 1-line external blocker reason")
    p_blk.add_argument("--worker", default="fleet", help="Worker or actor recording the blocker")
    p_blk.add_argument("--json", action="store_true")

    p_ublk = sub.add_parser("unblock", help="Remove claims/BLOCKED_EXTERNAL.flag after recovery")
    p_ublk.add_argument("--worker", default="fleet", help="Worker or actor clearing the blocker")
    p_ublk.add_argument("--json", action="store_true")

    # pause / resume / status
    p_pa = sub.add_parser("pause", help="Activate PAUSED.flag so workers drain cleanly and stop claiming new work")
    p_pa.add_argument("--reason", default="owner_pause")
    p_pa.add_argument("--project", action="store_true", help="Write PROJECT_PAUSED.flag")

    p_resm = sub.add_parser("resume", help="Remove pause flag so workers can claim new work")
    p_resm.add_argument("--project", action="store_true", help="Also remove PROJECT_PAUSED.flag")

    p_stat = sub.add_parser("status", help="Compact live fleet status (alias for `overseer audit`)")
    p_stat.add_argument("--window-minutes", type=int, default=20)
    p_stat.add_argument("--from-snapshot", action="store_true", help="Return fresh hygiene snapshot (<120s) when available")
    p_stat.add_argument("--json", action="store_true")

    # ui (local web GUI & graphical setup wizard)
    p_ui = sub.add_parser("ui", help="Launch the local desktop GUI, setup wizard, and fleet monitor (127.0.0.1)")
    p_ui.add_argument("--config", dest="ui_config", default=None, help="Path to fleet.config.json (auto-discovered by default)")
    p_ui.add_argument("--version", action="version", version=f"lefttosolve-fleet {__version__}")
    p_ui.add_argument("--workspace", default="", help="Workspace directory containing (or to receive) fleet.config.json")
    p_ui.add_argument(
        "--default-workspace",
        default="",
        help="Fallback workspace directory used only when --config, --workspace, LTS_FLEET_CONFIG, and ancestor discovery are absent",
    )
    p_ui.add_argument("--host", default="127.0.0.1", help="Loopback host to bind (default: 127.0.0.1)")
    p_ui.add_argument("--port", type=int, default=0, help="Loopback port (default: 0 = auto-select free port)")
    p_ui.add_argument("--no-browser", action="store_true", help="Do not auto-open browser/app window")
    p_ui.add_argument("--browser", action="store_true", help="Open in a normal browser tab instead of app window mode")
    p_ui.add_argument("--verbose", action="store_true", help="Log HTTP requests to stderr")

    return p


def _resolve_ui_config_path(args: argparse.Namespace) -> Path:
    """Resolve `fleet.config.json` for `ui` with explicit flags > env > ancestor discovery > --default-workspace > CWD."""
    explicit_cfg = str(args.config or getattr(args, "ui_config", None) or "").strip()
    workspace_arg = str(getattr(args, "workspace", "") or "").strip()

    if explicit_cfg and workspace_arg:
        raise ValueError("Cannot specify both --config and --workspace.")

    if workspace_arg:
        if "\x00" in workspace_arg:
            raise ValueError("Invalid --workspace path containing NUL byte.")
        ws_p = Path(workspace_arg).expanduser().resolve()
        if ws_p.is_file():
            if ws_p.name != "fleet.config.json":
                raise ValueError(
                    f"--workspace must be a directory or a fleet.config.json file, got file: {ws_p}"
                )
            return ws_p
        if ws_p.exists() and not ws_p.is_dir():
            raise ValueError(f"--workspace must be a directory or a fleet.config.json file: {ws_p}")
        return ws_p / "fleet.config.json"

    if explicit_cfg:
        if "\x00" in explicit_cfg:
            raise ValueError("Invalid --config path containing NUL byte.")
        return Path(explicit_cfg).expanduser().resolve()

    if os.environ.get("LTS_FLEET_CONFIG", "").strip():
        return find_config_path()

    cwd = Path.cwd().resolve()
    for candidate in (cwd, *cwd.parents):
        cand_file = candidate / "fleet.config.json"
        if cand_file.is_file():
            return cand_file

    default_ws = str(getattr(args, "default_workspace", "") or "").strip()
    if default_ws:
        if "\x00" in default_ws:
            raise ValueError("Invalid --default-workspace path containing NUL byte.")
        return Path(default_ws).expanduser().resolve() / "fleet.config.json"

    return cwd / "fleet.config.json"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    allow_corrupt = args.command in ("init", "doctor", "ui") or (
        args.command == "overseer" and getattr(args, "action", "") == "check-config"
    )
    cfg_arg: str | Path | None = args.config
    if args.command == "ui":
        try:
            cfg_arg = _resolve_ui_config_path(args)
        except (ValueError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    try:
        cfg = FleetConfig.load(explicit_path=cfg_arg, allow_corrupt=allow_corrupt)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if cfg.load_error:
        print(f"[warn] {cfg.load_error}", file=sys.stderr)

    try:
        if args.command == "init":
            return _cmd_init(cfg, args)
        if args.command == "doctor":
            return run_doctor(cfg)
        if args.command == "prompts":
            return _cmd_prompts(cfg, args)
        if args.command == "up":
            return _cmd_up(cfg, args)
        if args.command == "down":
            return _cmd_down(cfg, args)
        if args.command == "resources":
            return _cmd_resources(cfg, args)
        if args.command == "discover":
            return _cmd_discover(cfg, args)
        if args.command == "claim":
            return _cmd_claim(cfg, args)
        if args.command == "release":
            return _execute_release(cfg, args)
        if args.command == "stage":
            return stage_target(
                cfg,
                args.worker,
                args.target,
                compile_oleans=not args.no_compile,
                fetch_brief=not args.no_brief,
                acquire_lease=args.lease,
            )
        if args.command == "compile":
            return compile_lean_file(
                cfg,
                args.worker,
                args.file,
                max_heartbeats=args.max_heartbeats,
                skip_lint=args.skip_lint,
                ignore_race=args.ignore_race,
            )
        if args.command == "inline":
            return _cmd_inline(cfg, args)
        if args.command == "audit-statement":
            return _cmd_audit_statement(cfg, args)
        if args.command == "rescue":
            return _cmd_rescue(cfg, args)
        if args.command == "handoff":
            return handoff_proof(cfg, args.worker, args.problem, allow_shorter=args.allow_shorter)
        if args.command == "atomic-submit":
            return run_atomic_submit(cfg, args.worker, args.items, verify_only=args.verify_only)
        if args.command == "submitter":
            return run_submitter_daemon(
                cfg,
                sub_name=args.name,
                poll_sec=args.poll_sec,
                flush_min=args.flush_min,
                flush_idle=args.flush_idle,
                once=args.once,
            )
        if args.command == "refresher":
            return _cmd_refresher(cfg, args)
        if args.command == "hygiene":
            return _cmd_hygiene(cfg, args)
        if args.command == "mcp":
            return _cmd_mcp(cfg, args)
        if args.command == "compile-worker":
            return _cmd_compile_worker(cfg, args)
        if args.command == "worker":
            return _cmd_worker(cfg, args)
        if args.command == "harness":
            return _cmd_harness(cfg, args)
        if args.command == "pool":
            return _cmd_pool(cfg, args)
        if args.command == "overseer":
            return _cmd_overseer(cfg, args)
        if args.command == "inbox":
            return _cmd_inbox(cfg, args)
        if args.command == "block":
            return _cmd_block(cfg, args)
        if args.command == "unblock":
            return _cmd_unblock(cfg, args)
        if args.command == "pause":
            flag = pause_fleet(cfg, reason=args.reason, project_wide=args.project)
            print(f"PAUSED: wrote {flag}")
            return 0
        if args.command == "resume":
            rem = resume_fleet(cfg, project_wide=args.project)
            if not args.project and cfg.paths.project_paused_flag.is_file():
                print(
                    f"RESUMED_LOCAL: removed {rem or ['(none)']}, "
                    "but PROJECT_PAUSED.flag is still active (use `lts-fleet resume --project` to clear)."
                )
            else:
                print(f"RESUMED: removed {rem or ['(none)']}")
            return 0
        if args.command == "status":
            args.action = "audit"
            return _cmd_overseer(cfg, args)
        if args.command == "ui":
            gui_kwargs: dict[str, Any] = {
                "config_path": cfg.config_path,
                "host": args.host,
                "port": args.port,
                "open_browser": not args.no_browser,
                "prefer_app_window": not args.browser,
                "verbose": args.verbose,
            }
            try:
                sig = inspect.signature(run_gui_server)
                if "reuse_existing" in sig.parameters or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                ):
                    gui_kwargs["reuse_existing"] = bool(not args.no_browser and int(args.port) == 0)
            except (TypeError, ValueError):
                pass
            try:
                return run_gui_server(**gui_kwargs)
            except OSError as exc:
                print(f"ERROR: Could not start GUI server on {args.host}:{args.port}: {exc}", file=sys.stderr)
                return 2
        return 2
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def gui_main(argv: list[str] | None = None) -> int:
    """Direct entrypoint for `lts-fleet-gui` console script / desktop app launchers."""
    raw = list(sys.argv[1:] if argv is None else argv)
    return main(["ui", *raw])
