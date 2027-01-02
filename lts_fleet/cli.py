"""Unified cross-platform CLI entrypoint (`lts-fleet`) for LeftToSolve Fleet."""
from __future__ import annotations

import argparse
import contextlib
import copy
import gc
import inspect
import io
import json
import math
import os
import re
import signal
import sys
import tempfile
import threading
import time
import traceback
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import __version__
from . import auditor as _auditor_mod
from .auditor import audit_statement_file
from .backend import QueueRefreshRequest, load_backend
from .backends.http_worker import run_compile_worker_server
from .claims import (
    RC_ALREADY_CLAIMED,
    RC_SKIP_TRANSIENT,
    _release_worker_desk_lease,
    add_fleet_skip,
    add_fleet_skip_status,
    block_external,
    claim_problem,
    clean_problem_id,
    clear_worker_cooldown,
    get_active_cooldowns,
    halt_state,
    is_claim_lock_active,
    is_reduction_id,
    list_active_locks,
    match_transient_skip_reason,
    prune_stale,
    read_lock_meta,
    release_problem,
    renew_problem,
    set_worker_cooldown,
    unblock_external,
    validate_cooldown_reason,
)
from .config import (
    CONFIG_FIELD_BOUNDS,
    DEFAULT_ARMADA_PORT,
    DEFAULT_COMPILE_WORKER_PORT,
    MAX_SUBMITTERS,
    MAX_WORKERS,
    VALID_HARNESSES,
    VALID_POOL_TIERS,
    FleetConfig,
    acquire_reapable_lock,
    atomic_write_bytes,
    atomic_write_text,
    ensure_contained_path,
    ensure_portable_path_in_env,
    find_config_path,
    is_link_or_junction,
    is_loopback_host,
    is_v1_config_dict,
    migrate_v1_config_dict,
    normalize_worker_id,
    redact_text_secrets,
    reject_json_constant,
    release_reapable_lock,
    validate_pool_model,
    validate_problem_id,
)
from .daemon_ctl import (
    daemon_status,
    down_fleet,
    ensure_shared_mcp_daemon,
    extended_daemon_status,
    should_stop_daemon,
    up_fleet,
)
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
    overseer_runtime_status,
    pool_runtime_status,
    register_all_configured_harnesses,
    register_harness_mcp,
    start_harness_overseer,
    start_pool_workers,
    stop_harness_overseer,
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
    _DEFAULT_RESCUE_PRUNE_HOURS,
    create_rescue_bundle,
    get_rescue_bundle,
    list_rescue_bundles,
    prune_stale_rescues,
    resolve_rescue_bundle,
)
from .resources import (
    AGGRESSIVENESS_PROFILES,
    CompileSlotGate,
    boot_id_or_win_start_matches,
    compute_budget,
    host_boot_id,
    lock_owner_is_alive,
    probe_host,
    process_start_id,
)
from .setup_init import (
    _materialize_workspace_assets,
    collect_doctor_report,
    generate_ready_prompts,
    recover_interrupted_workspace,
    run_doctor,
    run_init,
)
from .submitter import handoff_proof, run_atomic_submit, run_submitter_daemon
from .systematize import (
    log_sys_fix,
    log_sys_harvest,
    log_sys_nudge,
    summarize_ledger,
)


class _RefresherStop(BaseException):
    """Raised on SIGTERM so active refresh subprocesses and singleton locks unwind cleanly."""


class _ForegroundStop(BaseException):
    """Raised on SIGTERM so foreground compile, stage, and atomic-submit clean up safely."""


class _SingleConfigAction(argparse.Action):
    """Accept `--config` at most once per option destination."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        seen_attr = f"_seen_{self.dest}"
        if getattr(namespace, seen_attr, False):
            parser.error(f"duplicate {option_string or '--config'} option is not allowed")
        setattr(namespace, seen_attr, True)
        setattr(namespace, self.dest, values)


@contextlib.contextmanager
def _foreground_sigterm_guard() -> Iterator[None]:
    """Install a main-thread flag-guarded SIGTERM handler that unwinds outside signal context."""
    if not hasattr(signal, "SIGTERM") or threading.current_thread() is not threading.main_thread():
        yield
        return
    prev_handler: Any = None
    installed = False
    terminating = False

    def _on_sigterm(signum: int, _frame: Any) -> None:
        nonlocal terminating
        if terminating:
            return
        terminating = True
        raise _ForegroundStop(f"Received SIGTERM ({signum})")

    try:
        prev_handler = signal.signal(signal.SIGTERM, _on_sigterm)
        installed = True
    except (OSError, ValueError):
        installed = False
    try:
        yield
    finally:
        if installed:
            try:
                signal.signal(signal.SIGTERM, prev_handler)
            except (OSError, ValueError):
                pass


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2), flush=True)


def _emit_cli_error(
    args: argparse.Namespace | None,
    msg: str,
    *,
    code: str = "invalid_argument",
    rc: int = 2,
) -> int:
    if args is not None and getattr(args, "json", False):
        _print_json({"ok": False, "error": code, "message": msg})
    else:
        print(f"ERROR: {msg}", file=sys.stderr)
    return rc


def _parse_submitters_arg(raw: str) -> str | int:
    s = str(raw).strip().lower()
    if s == "auto":
        return "auto"
    try:
        val = int(s)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid submitters value {raw!r}: expected 'auto' or integer 1..{MAX_SUBMITTERS}"
        ) from exc
    if val != 0 and (val < 1 or val > MAX_SUBMITTERS):
        raise argparse.ArgumentTypeError(
            f"submitters must be 'auto' or between 1 and {MAX_SUBMITTERS} (got {val})"
        )
    return val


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


_is_loopback_host = is_loopback_host


def _validate_cli_problem_and_lock(cfg: FleetConfig, raw_problem: str) -> tuple[str, Path]:
    """Validate `--problem` via `validate_problem_id` and contain `<claims_dir>/<pid>.lock`."""
    pid = validate_problem_id(raw_problem)
    claims_dir = cfg.paths.claims_dir.resolve()
    lock_path = ensure_contained_path(
        claims_dir / f"{pid}.lock",
        claims_dir,
        allow_missing=True,
    )
    return pid, lock_path


def _resolve_cli_secret_token(
    *,
    token_file: str = "",
    token_stdin: bool = False,
    env_var: str = "",
    argv_token: str | None = None,
) -> tuple[str | None, str]:
    """Resolve a bearer secret with priority: `--token-file` > `--token-stdin` > env var > `--token`."""
    raw_argv = "" if argv_token is None else str(argv_token)
    if raw_argv.strip():
        alt = f"{env_var} or --token-file" if env_var else "--token-file"
        print(
            f"WARNING: passing --token on the command line exposes secrets in process listings "
            f"and shell history; prefer {alt} instead.",
            file=sys.stderr,
        )

    tf = (token_file or "").strip()
    if tf:
        try:
            content = Path(tf).expanduser().read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"Could not read --token-file {tf!r}: {exc}") from exc
        tok = content.strip()
        if not tok:
            raise ValueError(f"--token-file {tf!r} is empty.")
        if any(ord(c) < 32 or ord(c) == 127 for c in tok):
            raise ValueError(f"--token-file {tf!r} contains invalid control characters or newlines.")
        return tok, "token-file"

    if token_stdin:
        line = sys.stdin.readline()
        tok = line.strip()
        if not tok:
            raise ValueError("--token-stdin received an empty token.")
        if any(ord(c) < 32 or ord(c) == 127 for c in tok):
            raise ValueError("--token-stdin contains invalid control characters.")
        return tok, "token-stdin"

    if env_var:
        raw_env = os.environ.get(env_var, "")
        tok = raw_env.strip()
        if tok:
            if any(ord(c) < 32 or ord(c) == 127 for c in tok):
                raise ValueError(f"{env_var} contains invalid control characters.")
            return tok, env_var

    if argv_token is not None:
        tok = raw_argv.strip()
        if tok:
            if any(ord(c) < 32 or ord(c) == 127 for c in tok):
                raise ValueError("--token contains invalid control characters.")
            return tok, "argv"

    return None, ""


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
        if max_depth < 0 or max_depth > 10:
            print(f"ERROR: --max-depth must be between 0 and 10 (got {max_depth}).", file=sys.stderr)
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

    if args.top < 1 or args.top > 100:
        return _emit_cli_error(args, f"--top must be between 1 and 100 (got {args.top}).", rc=2)

    if args.mode in ("all", "both"):
        items = next_targets(
            cfg,
            worker=args.worker,
            mode="both",
            tier=args.tier,
            top=args.top,
            live_pending_check=not args.no_live_check,
            unsharded=args.unsharded,
        )
    elif args.mode == "rescue":
        raw_items = next_targets(
            cfg,
            worker=args.worker,
            mode="tree",
            tier="rescue",
            top=args.top,
            live_pending_check=not args.no_live_check,
            unsharded=args.unsharded,
        )
        items = [
            it
            for it in raw_items
            if isinstance(it, dict)
            and (it.get("source") == "rescue" or str(it.get("tier", "")).upper() == "RESCUE")
        ][: args.top]
    else:
        items = next_targets(
            cfg,
            worker=args.worker,
            mode=args.mode,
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
        tags = it.get("fast_tags") or []
        tag_str = ""
        if it.get("has_urgent_fast_win"):
            tag_str = " [URGENT-FAST-WIN]" + (f" [{','.join(str(t) for t in tags)}]" if tags else "")
        elif tags:
            tag_str = f" [{','.join(str(t) for t in tags)}]"
        pts_val = it.get("points")
        pts_str = f", pts={pts_val}" if isinstance(pts_val, (int, float)) else ""
        print(
            f"  {idx:2d}. [{it['tier']}]{tag_str} {it['target']} "
            f"(depth={it['depth']}, open={it['open_leaves']}/{it['total_leaves']}, kind={it['kind']}{pts_str})"
        )
        preview = str(it.get("body_preview") or "").strip()
        if preview:
            print(f"      {preview[:160]}")
    return 0


def _cmd_init(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.workers != 0 and (args.workers < 1 or args.workers > MAX_WORKERS):
        print(f"ERROR: --workers must be between 1 and {MAX_WORKERS} (got {args.workers}).", file=sys.stderr)
        return 2
    raw_submitters = getattr(args, "submitters", None)
    if raw_submitters is None:
        submitters_val = 0
    elif isinstance(raw_submitters, str) and raw_submitters.strip().lower() == "auto":
        eff_agg = args.aggressiveness or cfg.aggressiveness
        submitters_val = compute_budget(eff_agg, host=probe_host(), overrides=cfg.data.get("resources")).recommended_submitters
    else:
        submitters_int = int(raw_submitters)
        if submitters_int != 0 and (submitters_int < 1 or submitters_int > MAX_SUBMITTERS):
            print(f"ERROR: --submitters must be 'auto' or between 1 and {MAX_SUBMITTERS} (got {submitters_int}).", file=sys.stderr)
            return 2
        submitters_val = submitters_int
    harness = (getattr(args, "harness", "") or "").strip().lower()
    raw_model = getattr(args, "model", "")
    model = ""
    if raw_model is not None and str(raw_model) != "":
        try:
            validated_model = validate_pool_model(raw_model)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if str(raw_model).strip():
            model = validated_model
    tier = (getattr(args, "tier", "") or "").strip().lower()
    mode = (getattr(args, "mode", "") or "").strip().lower()

    if mode:
        if not isinstance(cfg.data.get("submission"), dict):
            cfg.data["submission"] = {}
        cfg.data["submission"]["mode"] = mode

    preserve_multi_pools = len(cfg.pools) > 1
    if preserve_multi_pools:
        pool_override_flags: list[str] = []
        if harness:
            pool_override_flags.append("--harness")
        if model:
            pool_override_flags.append("--model")
        if tier:
            pool_override_flags.append("--tier")
        if args.workers and int(args.workers) != cfg.worker_count:
            pool_override_flags.append("--workers")
        if pool_override_flags:
            pool_names = ", ".join(str(p.get("name") or "?") for p in cfg.pools)
            print(
                f"ERROR: Refusing single-pool flag(s) {', '.join(pool_override_flags)} on multi-pool config "
                f"({len(cfg.pools)} pools: {pool_names}) to avoid collapsing pools. "
                "Edit `pools` in fleet.config.json or use the GUI Settings panel.",
                file=sys.stderr,
            )
            return 2

    if (not preserve_multi_pools) and (model or tier) and isinstance(cfg.data.get("pools"), list) and cfg.data["pools"]:
        if isinstance(cfg.data["pools"][0], dict):
            if model:
                cfg.data["pools"][0]["model"] = model
            if tier:
                cfg.data["pools"][0]["tier"] = tier

    init_kwargs: dict[str, Any] = {
        "handle": args.handle,
        "aggressiveness": args.aggressiveness,
        "workers": args.workers,
        "submitters": submitters_val,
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

    if preserve_multi_pools and ("pools" in params or has_var_kw):
        init_kwargs["pools"] = copy.deepcopy(cfg.pools)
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

    try:
        w = normalize_worker_id(args.worker, allow_empty=False)
        pid, lock_path = _validate_cli_problem_and_lock(cfg, args.problem)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    force = bool(getattr(args, "force", False))
    reason = str(getattr(args, "reason", "") or "").strip()
    breaks_at = str(getattr(args, "breaks_at", "") or "").strip()
    salvage = str(getattr(args, "salvage", "") or "").strip()
    want_rescue = bool(getattr(args, "rescue", False))
    allow_transient = bool(getattr(args, "allow_transient", False))

    # Pre-check symlink/junction and lock ownership before creating a rescue bundle or recording a skip entry.
    if is_link_or_junction(lock_path):
        msg = f"ERROR: refusing to operate on symlink/junction claim lock: {lock_path}"
        if args.json:
            _print_json({"ok": False, "exit_code": RC_ALREADY_CLAIMED, "released": False, "message": msg})
        else:
            print(msg, file=sys.stderr)
        return RC_ALREADY_CLAIMED
    if not force and lock_path.is_file():
        try:
            lock_st = os.lstat(lock_path)
            meta = read_lock_meta(lock_path)
        except FileNotFoundError:
            lock_st = None
            meta = {}
        except (OSError, ValueError) as exc:
            msg = f"LOCK_READ_ERROR: could not read claim lock for {pid}: {exc}"
            if args.json:
                _print_json({"ok": False, "exit_code": RC_ALREADY_CLAIMED, "released": False, "message": msg})
            else:
                print(msg, file=sys.stderr)
            return RC_ALREADY_CLAIMED
        if not isinstance(meta, dict):
            msg = f"LOCK_READ_ERROR: corrupt claim lock metadata for {pid}."
            if args.json:
                _print_json({"ok": False, "exit_code": RC_ALREADY_CLAIMED, "released": False, "message": msg})
            else:
                print(msg, file=sys.stderr)
            return RC_ALREADY_CLAIMED
        owner_raw = str(meta.get("solver", "")).strip()
        try:
            owner = normalize_worker_id(owner_raw) if owner_raw else ""
        except ValueError:
            owner = owner_raw
        if owner and owner != w:
            msg = (
                f"OWNERSHIP_ERROR: refusing to release {pid} owned by worker '{owner}' "
                f"(caller='{w}'; pass --force to override)."
            )
            if args.json:
                _print_json({"ok": False, "exit_code": RC_ALREADY_CLAIMED, "released": False, "message": msg})
            else:
                print(msg)
            return RC_ALREADY_CLAIMED
        if not owner and lock_st is not None and w != "overseer" and (time.time() - lock_st.st_mtime) <= 15.0:
            msg = (
                f"OWNERSHIP_ERROR: refusing to release fresh ownerless lock {pid} "
                f"(caller='{w}'; pass --force to override)."
            )
            if args.json:
                _print_json({"ok": False, "exit_code": RC_ALREADY_CLAIMED, "released": False, "message": msg})
            else:
                print(msg)
            return RC_ALREADY_CLAIMED

    if want_rescue:
        proof_file = _resolve_release_proof_path(cfg, w, pid, str(getattr(args, "proof_path", "") or ""))
        if proof_file.suffix.lower() != ".lean":
            err_msg = (
                f"RESCUE_FAILED (invalid_extension): {pid} ({proof_file}) must be a .lean file; "
                "claim lock preserved."
            )
            if reason:
                err_msg += f" (reason={reason})"
            if args.json:
                _print_json(
                    {
                        "ok": False,
                        "exit_code": 1,
                        "released": False,
                        "reason": reason,
                        "message": err_msg,
                        "rescue": {"ok": False, "reason": "invalid_extension"},
                    }
                )
            else:
                print(err_msg, file=sys.stderr)
            return 1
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
        if not rescue_ok:
            err_msg = f"RESCUE_FAILED ({rescue_reason or 'not_created'}): {pid} ({proof_file}); claim lock preserved."
            if reason:
                err_msg += f" (reason={reason})"
            if args.json:
                _print_json(
                    {
                        "ok": False,
                        "exit_code": 1,
                        "released": False,
                        "reason": reason,
                        "message": err_msg,
                        "rescue": rescue_res,
                    }
                )
            else:
                print(err_msg, file=sys.stderr)
            return 1

        # Release without adding to skip_targets.jsonl or imposing a cooldown that blocks rescue pickup.
        res = release_problem(
            cfg,
            w,
            pid,
            reason="",
            force=force,
            breaks_at=breaks_at,
            salvage=salvage,
            cooldown_sec=0.0,
        )
        if args.json:
            _print_json(
                {
                    "ok": res.ok,
                    "exit_code": res.exit_code,
                    "released": res.ok,
                    "message": res.message,
                    "rescue": rescue_res,
                }
            )
        else:
            bundle = rescue_res.get("bundle") or {}
            analysis = bundle.get("analysis") or {}
            print(
                f"RESCUE_CREATED: {pid} "
                f"(helpers={analysis.get('proven_helper_count', 0)}, "
                f"sorries={analysis.get('sorry_count', 0)}, "
                f"path={bundle.get('lean_path', '')})"
            )
            print(res.message)
        return res.exit_code

    skip_added: bool | None = None
    try:
        rel_params = inspect.signature(release_problem).parameters
        rel_supports_transient = "allow_transient" in rel_params or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in rel_params.values()
        )
    except (TypeError, ValueError):
        rel_supports_transient = False

    if allow_transient and reason:
        if rel_supports_transient:
            res = release_problem(
                cfg,
                w,
                pid,
                reason=reason,
                force=force,
                allow_transient=True,
                breaks_at=breaks_at,
                salvage=salvage,
            )
            msg = res.message
            if res.ok:
                skip_added = f"[logged skip: {reason}]" in msg
        else:
            # Verify ownership and forward reason inside release_problem before logging any transient skip.
            res = release_problem(
                cfg,
                w,
                pid,
                reason=reason,
                force=force,
                breaks_at=breaks_at,
                salvage=salvage,
            )
            msg = res.message
            if res.ok:
                skip_added = add_fleet_skip(cfg, pid, w, reason, allow_transient=True)
                transient_note = f" [transient reason not added to skip list: {reason}]"
                if skip_added:
                    if transient_note in msg:
                        msg = msg.replace(transient_note, f" [logged skip: {reason}]")
                    elif f"[logged skip: {reason}]" not in msg:
                        msg += f" [logged skip: {reason}]"
    else:
        res = release_problem(
            cfg,
            w,
            pid,
            reason=reason,
            force=force,
            breaks_at=breaks_at,
            salvage=salvage,
        )
        msg = res.message

    if args.json:
        payload: dict[str, Any] = {
            "ok": res.ok,
            "exit_code": res.exit_code,
            "released": res.ok,
            "message": msg,
        }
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
        if args.stale_minutes is not None and (args.stale_minutes < 1 or args.stale_minutes > 10080):
            print(
                f"ERROR: --stale-minutes must be between 1 and 10080 (got {args.stale_minutes}).",
                file=sys.stderr,
            )
            return 2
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
        try:
            pid = validate_problem_id(args.problem)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if args.worker:
            surface_unread_notices(cfg, args.worker)
        reason = (args.reason or "marked skip").strip() or "marked skip"
        allow_transient = bool(getattr(args, "allow_transient", False))
        if not allow_transient:
            matched_pat = match_transient_skip_reason(cfg, reason)
            if matched_pat is not None:
                msg = (
                    f"SKIP_REFUSED_TRANSIENT: {pid} reason matched transient error pattern "
                    f"{matched_pat!r} without a concrete mathematical blocker "
                    "(retry after recovery, pass --allow-transient, or supply a concrete mathematical reason)."
                )
                if args.json:
                    _print_json(
                        {
                            "problem": pid,
                            "added": False,
                            "status": "refused_transient",
                            "refused_transient": True,
                            "matched_pattern": matched_pat,
                            "exit_code": RC_SKIP_TRANSIENT,
                            "message": msg,
                        }
                    )
                else:
                    print(msg, file=sys.stderr)
                return RC_SKIP_TRANSIENT
        # Verify symlink and lock ownership BEFORE mutating skip_targets.jsonl or attempt_notes.jsonl.
        force = bool(getattr(args, "force", False))
        norm_w = ""
        if args.worker:
            try:
                norm_w = normalize_worker_id(args.worker, allow_empty=True)
            except ValueError as exc:
                return _emit_cli_error(args, str(exc), rc=2)
        try:
            lk_path = ensure_contained_path(
                cfg.paths.claims_dir / f"{pid}.lock",
                cfg.paths.claims_dir,
                allow_missing=True,
            )
        except ValueError as exc:
            return _emit_cli_error(args, str(exc), rc=2)
        if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(lk_path):
            return _emit_cli_error(
                args,
                f"Refusing to skip symlink/junction lock: {lk_path}",
                code="ownership_error",
                rc=RC_ALREADY_CLAIMED,
            )
        if not force and lk_path.is_file():
            try:
                lk_st = os.lstat(lk_path)
                lk_meta = read_lock_meta(lk_path)
            except FileNotFoundError:
                lk_st = None
                lk_meta = {}
            except (OSError, ValueError) as exc:
                return _emit_cli_error(
                    args,
                    f"LOCK_READ_ERROR: could not read claim lock for {pid}: {exc}",
                    code="lock_read_error",
                    rc=RC_ALREADY_CLAIMED,
                )
            lk_owner_raw = str(lk_meta.get("solver") or "").strip() if isinstance(lk_meta, dict) else ""
            try:
                lk_owner = normalize_worker_id(lk_owner_raw, allow_empty=True) if lk_owner_raw else ""
            except ValueError:
                lk_owner = lk_owner_raw
            if norm_w:
                if lk_owner and lk_owner != norm_w:
                    return _emit_cli_error(
                        args,
                        f"OWNERSHIP_ERROR: refusing to skip {pid} owned by worker '{lk_owner}' (caller='{norm_w}').",
                        code="ownership_error",
                        rc=RC_ALREADY_CLAIMED,
                    )
                if not lk_owner and lk_st is not None and norm_w != "overseer" and (time.time() - lk_st.st_mtime) <= 15.0:
                    return _emit_cli_error(
                        args,
                        f"OWNERSHIP_ERROR: refusing to skip fresh ownerless lock {pid} (caller='{norm_w}').",
                        code="ownership_error",
                        rc=RC_ALREADY_CLAIMED,
                    )
            else:
                if lk_owner:
                    ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
                    raw_stale_min = ov_cfg.get("claim_stale_minutes", 60.0)
                    if (
                        isinstance(raw_stale_min, bool)
                        or not isinstance(raw_stale_min, (int, float))
                        or not math.isfinite(float(raw_stale_min))
                        or float(raw_stale_min) <= 0.0
                    ):
                        stale_sec = 3600.0
                    else:
                        stale_sec = float(raw_stale_min) * 60.0
                    lock_active = is_claim_lock_active(cfg, pid, stale_sec=stale_sec) or (
                        isinstance(lk_meta, dict) and bool(lk_meta.get("pid")) and lock_owner_is_alive(lk_meta)
                    )
                    if not lock_active and lk_st is not None and (time.time() - lk_st.st_mtime) < stale_sec:
                        lock_active = True
                    if lock_active:
                        return _emit_cli_error(
                            args,
                            f"OWNERSHIP_ERROR: refusing to skip {pid} actively claimed by worker '{lk_owner}' "
                            "(pass --worker matching the owner or --force to override).",
                            code="ownership_error",
                            rc=RC_ALREADY_CLAIMED,
                        )
                elif lk_st is not None and (time.time() - lk_st.st_mtime) <= 15.0:
                    return _emit_cli_error(
                        args,
                        f"OWNERSHIP_ERROR: refusing to skip fresh ownerless lock {pid} "
                        "(pass --force to override).",
                        code="ownership_error",
                        rc=RC_ALREADY_CLAIMED,
                    )

        skip_status = add_fleet_skip_status(
            cfg,
            pid,
            args.worker or "fleet",
            reason,
            allow_transient=allow_transient,
        )
        if skip_status == "refused_transient":
            msg = (
                f"SKIP_REFUSED_TRANSIENT: {pid} reason matched a transient error pattern "
                "without a concrete mathematical blocker "
                "(retry after recovery, pass --allow-transient, or supply a concrete mathematical reason)."
            )
            if args.json:
                _print_json(
                    {
                        "problem": pid,
                        "added": False,
                        "status": "refused_transient",
                        "refused_transient": True,
                        "released_lock": False,
                        "exit_code": RC_SKIP_TRANSIENT,
                        "message": msg,
                    }
                )
            else:
                print(msg, file=sys.stderr)
            return RC_SKIP_TRANSIENT
        if skip_status not in ("skipped", "unchanged", "routed_attempt_note"):
            msg = (
                f"SKIP_FAILED: could not persist skip for {pid} "
                "(lock contention, symlink, or I/O error); claim lock preserved."
            )
            if args.json:
                _print_json(
                    {
                        "ok": False,
                        "problem": pid,
                        "added": False,
                        "status": "failed",
                        "released_lock": False,
                        "exit_code": 1,
                        "message": msg,
                    }
                )
            else:
                print(f"ERROR: {msg}", file=sys.stderr)
            return 1

        released_lock = False
        if norm_w:
            try:
                if lk_path.is_file() and not is_link_or_junction(lk_path):
                    rel_res = release_problem(cfg, norm_w, pid, reason="", force=force)
                    released_lock = bool(rel_res.ok)
            except (OSError, ValueError):
                pass
            try:
                _release_worker_desk_lease(cfg, norm_w, pid, reason=reason)
            except Exception:
                pass
        added = skip_status == "skipped"
        if args.json:
            payload: dict[str, Any] = {
                "problem": pid,
                "added": added,
                "status": skip_status,
                "released_lock": released_lock,
            }
            if skip_status == "routed_attempt_note":
                payload["routed_to_attempt_note"] = True
            _print_json(payload)
            return 0
        rel_note = " (released lock & desk lease)" if released_lock else ""
        if skip_status == "skipped":
            print(f"SKIPPED: {pid}{rel_note}")
        elif skip_status == "routed_attempt_note":
            print(f"ROUTED_TO_ATTEMPT_NOTE: {pid} (recorded in attempt_notes.jsonl){rel_note}")
        else:
            print(f"SKIP_UNCHANGED: {pid}{rel_note}")
        return 0

    if not args.worker:
        print("ERROR: --worker is required for claim/renew/release.", file=sys.stderr)
        return 2

    if args.action == "release":
        return _execute_release(cfg, args)

    try:
        pid, _lock_path = _validate_cli_problem_and_lock(cfg, args.problem)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.action == "claim":
        res = claim_problem(
            cfg,
            args.worker,
            pid,
            allow_overlap=args.allow_overlap,
            allow_tier3=args.allow_tier3,
            allow_deep=args.allow_deep,
            force_skip=args.force_skip,
            skip_remote_check=args.skip_remote_check,
        )
    elif args.action == "renew":
        res = renew_problem(cfg, args.worker, pid, force=args.force)
    else:
        return 2

    if args.json:
        _print_json({"ok": res.ok, "exit_code": res.exit_code, "message": res.message})
    else:
        print(res.message)
    return res.exit_code


def _mark_refresher_started(cfg: FleetConfig, *, backend_name: str) -> None:
    try:
        cfg.paths.heartbeats_dir.mkdir(parents=True, exist_ok=True)
        hb_path = cfg.paths.heartbeats_dir / "refresher.json"
        payload: dict[str, Any] = {}
        if hb_path.is_file():
            try:
                raw = json.loads(hb_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(raw, dict):
                    payload = raw
            except (OSError, ValueError, TypeError):
                payload = {}
        payload["pid"] = os.getpid()
        payload["backend"] = backend_name
        payload["refresh_started_epoch"] = round(time.time(), 3)
        atomic_write_text(hb_path, json.dumps(payload) + "\n")
    except OSError:
        pass


def _clear_refresher_started(cfg: FleetConfig) -> None:
    try:
        hb_path = cfg.paths.heartbeats_dir / "refresher.json"
        if not hb_path.is_file() or is_link_or_junction(hb_path):
            return
        raw = json.loads(hb_path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(raw, dict):
            return
        if "refresh_started_epoch" in raw:
            raw.pop("refresh_started_epoch", None)
            atomic_write_text(hb_path, json.dumps(raw) + "\n")
    except (OSError, ValueError, TypeError):
        pass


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
            "last_error": redact_text_secrets(last_error) if last_error else "",
        }
        atomic_write_text(hb_path, json.dumps(payload) + "\n")
    except OSError:
        pass


def _acquire_refresher_singleton_lock(cfg: FleetConfig) -> tuple[Path | None, str]:
    """Acquire atomic PID-verified singleton lock `claims/heartbeats/refresher.lock`."""
    lock_p = cfg.paths.heartbeats_dir / "refresher.lock"
    lock_p.parent.mkdir(parents=True, exist_ok=True)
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

    def _is_stale(lp: Path) -> bool:
        try:
            meta = json.loads(lp.read_text(encoding="utf-8", errors="replace"))
            if isinstance(meta, dict):
                return not lock_owner_is_alive(meta)
        except Exception:
            pass
        try:
            return (time.time() - lp.stat().st_mtime) > 15.0
        except OSError:
            return False

    fd = acquire_reapable_lock(
        lock_p,
        payload=payload,
        is_stale_fn=_is_stale,
        timeout_sec=0.0,
    )
    if fd is None:
        try:
            meta = json.loads(lock_p.read_text(encoding="utf-8", errors="replace"))
            if isinstance(meta, dict) and lock_owner_is_alive(meta):
                return None, f"Refresher is already running (pid={meta.get('pid')})."
        except Exception:
            pass
        return None, "Refresher lock held concurrently."
    try:
        os.close(fd)
    except OSError:
        pass
    return lock_p, token


def _release_refresher_singleton_lock(lock_p: Path | None, token: str) -> None:
    if lock_p is None or not token:
        return
    release_reapable_lock(lock_p, expected_token=token, owner_pid=os.getpid())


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
            if not args.once and should_stop_daemon(cfg, "refresher"):
                return 0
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
                _mark_refresher_started(cfg, backend_name=backend.name)
                res = backend.refresh_queues(QueueRefreshRequest(kinds=("tree", "root"), max_depth=max_depth))
                _write_refresher_heartbeat(
                    cfg,
                    backend_name=res.backend_name,
                    tree_counts=res.tree_counts,
                    root_counts=res.root_counts,
                )
                print(f"[refresh] {res.elapsed_sec:.1f}s | tree={res.tree_counts} | root={res.root_counts}", flush=True)
            except KeyboardInterrupt:
                _clear_refresher_started(cfg)
                return 130
            except _RefresherStop:
                _clear_refresher_started(cfg)
                return 0
            except Exception as exc:
                had_error = True
                safe_err = redact_text_secrets(str(exc))
                _write_refresher_heartbeat(cfg, backend_name=backend.name, last_error=safe_err)
                print(f"[refresh] ERROR: {safe_err}", file=sys.stderr, flush=True)
            finally:
                gc.collect()
            if args.once:
                return 1 if had_error else 0
            try:
                sleep_deadline = time.monotonic() + interval
                while True:
                    if should_stop_daemon(cfg, "refresher"):
                        _clear_refresher_started(cfg)
                        return 0
                    remaining = sleep_deadline - time.monotonic()
                    if remaining <= 0.0:
                        break
                    time.sleep(min(0.5, remaining))
            except KeyboardInterrupt:
                _clear_refresher_started(cfg)
                return 130
            except _RefresherStop:
                _clear_refresher_started(cfg)
                return 0
    except KeyboardInterrupt:
        _clear_refresher_started(cfg)
        return 130
    except _RefresherStop:
        _clear_refresher_started(cfg)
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
    role = (getattr(args, "role", "all") or "all").strip().lower()
    raw_argv_token = getattr(args, "token", "") or ""
    raw_token_file = getattr(args, "token_file", "") or ""

    if args.transport == "stdio":
        if raw_argv_token.strip() or raw_token_file.strip():
            print(
                "[note] --token / --token-file are ignored under --transport stdio (auth tokens apply only to HTTP transport).",
                file=sys.stderr,
            )
        if os.name == "nt" and sys.stdin is sys.__stdin__:
            is_tty = True
            try:
                is_tty = bool(sys.stdin.isatty())
            except Exception:
                is_tty = True
            if not is_tty:
                # Keep the RPC pipe private to the reader. On Windows Git can block
                # on inherited stdin while the server is reading the next request.
                dup_fd: int | None = None
                try:
                    dup_fd = os.dup(0)
                    messages = os.fdopen(dup_fd, "rb", buffering=0)
                    dup_fd = None
                except OSError as exc:
                    if dup_fd is not None:
                        try:
                            os.close(dup_fd)
                        except OSError:
                            pass
                    print(f"[warn] Could not isolate stdio handle ({exc}); falling back to direct stdin.", file=sys.stderr)
                else:
                    redirected = False
                    with messages:
                        try:
                            with open(os.devnull, "rb") as null:
                                os.dup2(null.fileno(), 0)
                            redirected = True
                            return run_mcp_stdio(cfg, stdin=messages, role=role)
                        except OSError as exc:
                            print(f"[warn] Could not isolate stdio handle ({exc}); falling back to direct stdin.", file=sys.stderr)
                        finally:
                            if redirected:
                                try:
                                    os.dup2(messages.fileno(), 0)
                                except OSError:
                                    pass
        return run_mcp_stdio(cfg, role=role)

    if args.port < 0 or args.port > 65535:
        print(f"ERROR: --port must be between 0 and 65535 (got {args.port}).", file=sys.stderr)
        return 2

    if not _is_loopback_host(args.host):
        print(
            f"ERROR: HTTP MCP transport is strictly loopback-only (127.0.0.1, localhost, ::1); "
            f"refusing host {args.host!r}.",
            file=sys.stderr,
        )
        return 2

    shared_roles = bool(getattr(args, "shared_roles", False))
    resolved_token = ""
    if not shared_roles:
        try:
            resolved_token, _token_src = _resolve_cli_secret_token(
                token_file=raw_token_file,
                env_var="LTS_MCP_TOKEN",
                argv_token=raw_argv_token if raw_argv_token else None,
            )
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    try:
        return run_mcp_http(
            cfg,
            host=args.host,
            port=args.port,
            token=resolved_token or "",
            role=role,
            shared_roles=shared_roles,
            endpoint_file=str(getattr(args, "endpoint_file", "") or ""),
            resume_endpoint_file=str(getattr(args, "resume_endpoint_file", "") or ""),
            daemon_name=str(getattr(args, "daemon_name", "") or ""),
        )
    except (OSError, ValueError) as exc:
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


def _read_json_dict_optional(path: Path) -> dict[str, Any] | None:
    if not path.is_file() or is_link_or_junction(path):
        return None
    try:
        parsed = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _load_cli_statement_metadata(
    cfg: FleetConfig,
    problem_id: str,
    metadata_path: str = "",
) -> dict[str, Any] | None:
    """Load explicit `--metadata` JSON or merge catalog/proposal/physics metadata for `problem_id`."""
    explicit = (metadata_path or "").strip()
    if explicit:
        mp = Path(explicit).expanduser()
        if is_link_or_junction(mp):
            raise ValueError(f"Refusing symlink/junction metadata file: {explicit}")
        if not mp.is_file():
            raise ValueError(f"Metadata file not found: {explicit}")
        try:
            parsed = json.loads(mp.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"Could not read metadata JSON {explicit}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError(f"Metadata JSON {explicit} must be an object.")
        return parsed

    oma_root = cfg.paths.oma_root
    shared_loader = getattr(_auditor_mod, "load_statement_metadata", None)
    if callable(shared_loader):
        loaded = shared_loader(problem_id, oma_root=oma_root)
        if isinstance(loaded, dict):
            return loaded or None
        return None

    pid = str(problem_id or "").strip()
    root_id = re.split(r"\.R\d+", pid, maxsplit=1)[0]
    merged: dict[str, Any] = {}

    cat_path = oma_root / "data" / "catalog.json"
    if cat_path.is_file() and not is_link_or_junction(cat_path):
        try:
            raw_cat = json.loads(cat_path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
            raw_cat = None
        if isinstance(raw_cat, list):
            for it in raw_cat:
                if isinstance(it, dict) and str(it.get("id") or "") in (root_id, pid):
                    merged.update(it)
                    if str(it.get("id") or "") == pid:
                        break
        elif isinstance(raw_cat, dict):
            probs = raw_cat.get("problems")
            if isinstance(probs, list):
                for it in probs:
                    if isinstance(it, dict) and str(it.get("id") or "") in (root_id, pid):
                        merged.update(it)
                        if str(it.get("id") or "") == pid:
                            break
            else:
                for key in (root_id, pid):
                    entry = raw_cat.get(key)
                    if isinstance(entry, dict):
                        merged.update(entry)

    try:
        safe_root = validate_problem_id(root_id)
    except ValueError:
        safe_root = ""
    if safe_root:
        for rel in (
            Path("content") / "proposals" / f"{safe_root}.json",
            Path("content") / "physics" / "problems" / f"{safe_root}.json",
        ):
            meta_part = _read_json_dict_optional(oma_root / rel)
            if meta_part is not None:
                merged.update(meta_part)

    return merged or None


def _cmd_audit_statement(cfg: FleetConfig, args: argparse.Namespace) -> int:
    try:
        meta = _load_cli_statement_metadata(
            cfg,
            args.problem_id,
            str(getattr(args, "metadata", "") or ""),
        )
    except ValueError as exc:
        if args.json:
            _print_json({"ok": False, "problem_id": args.problem_id, "error": str(exc)})
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    res = audit_statement_file(args.problem_id, Path(args.file_path), metadata=meta)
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
    if action in ("list", "prune") and str(getattr(args, "target", "") or "").strip():
        return _emit_cli_error(
            args,
            f"unexpected positional argument {args.target!r} for `rescue {action}`.",
            code="unexpected_argument",
            rc=2,
        )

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
        prob_opt = str(getattr(args, "problem", "") or "").strip()
        pos_target = str(getattr(args, "target", "") or "").strip()
        if prob_opt and pos_target:
            return _emit_cli_error(
                args,
                f"cannot specify both --problem ({prob_opt!r}) and positional target ({pos_target!r}) for `rescue show`.",
                code="conflicting_target",
                rc=2,
            )
        raw_pid = prob_opt or pos_target
        if not raw_pid:
            return _emit_cli_error(
                args,
                "--problem is required for `rescue show`.",
                code="missing_problem",
                rc=2,
            )
        try:
            pid = validate_problem_id(raw_pid)
        except ValueError as exc:
            return _emit_cli_error(args, str(exc), code="invalid_problem_id", rc=2)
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
        prob_opt = str(getattr(args, "problem", "") or "").strip()
        pos_target = str(getattr(args, "target", "") or "").strip()
        if prob_opt and pos_target:
            return _emit_cli_error(
                args,
                f"cannot specify both --problem ({prob_opt!r}) and positional target ({pos_target!r}) for `rescue resolve`.",
                code="conflicting_target",
                rc=2,
            )
        raw_pid = prob_opt or pos_target
        if not raw_pid:
            return _emit_cli_error(
                args,
                "--problem is required for `rescue resolve`.",
                code="missing_problem",
                rc=2,
            )
        try:
            pid = validate_problem_id(raw_pid)
        except ValueError as exc:
            return _emit_cli_error(args, str(exc), code="invalid_problem_id", rc=2)
        force = bool(getattr(args, "force", False))
        try:
            ok = resolve_rescue_bundle(
                cfg,
                pid,
                status=args.status,
                worker=args.worker,
                force=force,
            )
        except ValueError as exc:
            return _emit_cli_error(args, str(exc), code="invalid_argument", rc=2)
        if ok:
            if args.json:
                _print_json({"ok": True, "problem_id": pid, "status": args.status, "forced": force})
            else:
                print(f"RESCUE_RESOLVED: {pid} -> {args.status}")
            return 0
        existing = get_rescue_bundle(cfg, pid)
        rescue_json_exists = existing is not None
        if not rescue_json_exists:
            try:
                rj = ensure_contained_path(
                    cfg.paths.rescue_dir / f"{pid}.json",
                    cfg.paths.rescue_dir,
                    allow_missing=True,
                )
                rescue_json_exists = rj.is_file() and not is_link_or_junction(rj)
            except (OSError, ValueError):
                rescue_json_exists = False
        if rescue_json_exists:
            claimed_by = str((existing or {}).get("claimed_by") or "").strip()
            bundle_status = str((existing or {}).get("status") or "").strip().lower()
            lock_owner = ""
            ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
            raw_stale_min = ov_cfg.get("claim_stale_minutes", 60.0)
            if isinstance(raw_stale_min, bool) or not isinstance(raw_stale_min, (int, float)) or not math.isfinite(float(raw_stale_min)) or float(raw_stale_min) <= 0.0:
                stale_sec = 3600.0
            else:
                stale_sec = float(raw_stale_min) * 60.0
            if is_claim_lock_active(cfg, pid, stale_sec=stale_sec):
                try:
                    lock_file = ensure_contained_path(
                        cfg.paths.claims_dir / f"{pid}.lock",
                        cfg.paths.claims_dir,
                        allow_missing=True,
                    )
                    if lock_file.is_file() and not is_link_or_junction(lock_file):
                        lmeta = read_lock_meta(lock_file)
                        lock_owner = str(lmeta.get("solver") or lmeta.get("worker") or "").strip()
                except (OSError, ValueError):
                    lock_owner = ""
            if bundle_status == "claimed" and claimed_by:
                detail = f"bundle is currently claimed by worker {claimed_by!r}"
            elif lock_owner:
                detail = f"active claim lock is held by worker {lock_owner!r}"
            else:
                detail = "bundle is protected by an active claim or lock"
            msg = f"RESCUE_RESOLVE_REFUSED: refused to resolve {pid} ({detail}); pass --force to override."
            if args.json:
                _print_json(
                    {
                        "ok": False,
                        "problem_id": pid,
                        "status": args.status,
                        "error": "resolve_refused",
                        "message": msg,
                        "claimed_by": claimed_by,
                        "lock_owner": lock_owner,
                    }
                )
            else:
                print(f"ERROR: {msg}", file=sys.stderr)
            return 1
        if args.json:
            _print_json({"ok": False, "problem_id": pid, "status": args.status, "error": "not_found"})
        else:
            print(f"NOT_FOUND: no rescue bundle for {pid}", file=sys.stderr)
        return 1

    if action == "prune":
        if not math.isfinite(args.hours) or args.hours <= 0.0:
            return _emit_cli_error(
                args,
                "--hours must be a finite number strictly greater than 0.",
                code="invalid_hours",
                rc=2,
            )
        force = bool(getattr(args, "force", False))
        dry_run = bool(getattr(args, "dry_run", False))
        defect_only = bool(getattr(args, "defect_only", False))
        if args.hours < 1.0 and not force:
            return _emit_cli_error(
                args,
                f"--hours={args.hours:g} is below the 1.0h safety floor and could wipe recent rescue bundles; "
                "pass --force to override (and pair with --dry-run to preview first).",
                code="hours_below_floor",
                rc=2,
            )
        pruned = prune_stale_rescues(
            cfg,
            max_age_hours=args.hours,
            defect_only=defect_only,
            dry_run=dry_run,
        )
        if args.json:
            _print_json(
                {
                    "ok": True,
                    "pruned": 0 if dry_run else pruned,
                    "would_prune": pruned if dry_run else 0,
                    "max_age_hours": args.hours,
                    "dry_run": dry_run,
                    "defect_only": defect_only,
                }
            )
            return 0
        scope = " defect-flagged" if defect_only else ""
        if dry_run:
            print(f"DRY_RUN: would prune {pruned}{scope} stale rescue bundle(s) older than {args.hours}h.")
        else:
            print(f"Pruned {pruned}{scope} stale rescue bundle(s) older than {args.hours}h.")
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
        if not (args.until or "").strip() and (args.seconds <= 0 or args.seconds > 604800):
            return _emit_cli_error(
                args,
                f"--seconds must be between 1 and 604800 when --until is not set (got {args.seconds}).",
                rc=2,
            )
        reason_err = validate_cooldown_reason(args.reason)
        if reason_err is not None:
            return _emit_cli_error(args, reason_err, code="non_llm_cooldown", rc=2)
        try:
            rec = set_worker_cooldown(
                cfg,
                worker=args.worker or "",
                pool=args.pool or "",
                seconds=args.seconds,
                until_utc=args.until or "",
                reason=args.reason,
                release_locks=not args.keep_claim,
            )
        except ValueError as exc:
            return _emit_cli_error(args, str(exc), rc=2)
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
        raw_harness = getattr(args, "harness", None)
        if raw_harness is not None and not str(raw_harness).strip():
            print("ERROR: HARNESS name cannot be empty.", file=sys.stderr)
            return 2
        target_harness = str(raw_harness or "").strip()
        role = (getattr(args, "role", "") or "").strip().lower()
        if not target_harness and not args.all:
            print("ERROR: specify either a HARNESS name or --all.", file=sys.stderr)
            return 2
        if target_harness and args.all:
            print("ERROR: specify either a HARNESS name or --all, not both.", file=sys.stderr)
            return 2
        if args.all:
            if role:
                try:
                    all_params = inspect.signature(register_all_configured_harnesses).parameters
                    supports_role = "role" in all_params or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in all_params.values()
                    )
                except (TypeError, ValueError):
                    supports_role = False
                if supports_role:
                    results = register_all_configured_harnesses(
                        cfg, scope=args.scope, dry_run=args.dry_run, role=role
                    )
                else:
                    results = [
                        register_harness_mcp(cfg, h, scope=args.scope, dry_run=args.dry_run, role=role)
                        for h in cfg.active_harnesses()
                    ]
            else:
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
                if r.get("manual_paste") or not r.get("config_path"):
                    preview = str(r.get("preview") or "").rstrip()
                    if preview:
                        for ln in preview.splitlines():
                            print(f"    {ln}")
            return 0 if all(r.get("ok") for r in results) else 1

        res = register_harness_mcp(cfg, target_harness, scope=args.scope, dry_run=args.dry_run, role=role)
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
        if res.get("dry_run") or res.get("manual_paste") or not res.get("config_path"):
            preview = str(res.get("preview") or "").rstrip()
            if preview:
                print(preview)
        return 0 if res.get("ok") else 1

    return 2


def _cmd_pool(cfg: FleetConfig, args: argparse.Namespace) -> int:
    action = args.pool_action
    if action == "status":
        rep = pool_runtime_status(cfg, pool_name=args.pool)
        cli_running = 0
        cli_total = 0
        mcp_total = 0
        for p in rep.get("pools", []):
            p_mode = p.get("mode")
            for w in p.get("workers", []):
                w_mode = w.get("mode") or p_mode
                if w_mode == "mcp_attached":
                    mcp_total += 1
                else:
                    cli_total += 1
                    if w.get("running"):
                        cli_running += 1
        if isinstance(rep.get("cli_workers"), int) and not isinstance(rep.get("cli_workers"), bool):
            cli_total = rep["cli_workers"]
        if isinstance(rep.get("cli_running_workers"), int) and not isinstance(rep.get("cli_running_workers"), bool):
            cli_running = rep["cli_running_workers"]
        if isinstance(rep.get("mcp_attached_workers"), int) and not isinstance(rep.get("mcp_attached_workers"), bool):
            mcp_total = rep["mcp_attached_workers"]
        if args.json:
            payload = dict(rep)
            payload.setdefault("cli_workers", cli_total)
            payload.setdefault("cli_running_workers", cli_running)
            payload.setdefault("mcp_attached_workers", mcp_total)
            _print_json(payload)
            return 0
        mcp_part = f" (MCP-attached: {mcp_total})" if mcp_total else ""
        print(
            f"Pools: {rep['total_pools']} | Running CLI workers: {cli_running}/{cli_total}{mcp_part}"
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
        if not args.dry_run:
            from .harnesses import CLI_DISPATCH_HARNESSES

            if any(h in CLI_DISPATCH_HARNESSES for h in cfg.active_harnesses()):
                try:
                    ensure_shared_mcp_daemon(cfg)
                except Exception:
                    pass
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

    if action == "models":
        from .harnesses.models import discover_harness_models

        catalog = discover_harness_models(cfg, refresh=bool(getattr(args, "refresh", False)))
        h_filter = str(getattr(args, "harness", "") or "").strip().lower()
        if h_filter:
            if h_filter not in catalog:
                print(f"ERROR: Unknown harness {h_filter!r}.", file=sys.stderr)
                return 2
            catalog = {h_filter: catalog[h_filter]}
        if args.json:
            _print_json({"ok": True, "harnesses": catalog})
            return 0
        for hid, info in catalog.items():
            models = info.get("models") or []
            def_m = info.get("default_model") or "app default"
            def_e = info.get("default_effort") or "app default"
            print(f"{hid} (source={info.get('source') or 'none'}, default_model={def_m}, default_effort={def_e})")
            if not models:
                if info.get("effort_supported"):
                    print(f"  (no local model catalog found; efforts={', '.join(info.get('supported_efforts') or [])})")
                else:
                    print("  (no local model catalog; manual entry / app default)")
                continue
            for m in models:
                effs = ", ".join(m.get("efforts") or []) or "none"
                def_mark = " *" if m.get("is_default") else ""
                sec_mark = " [more]" if m.get("section") == "overflow" else ""
                print(f"  - {m['id']}{def_mark}{sec_mark} ({m.get('label') or m['id']}) | efforts: {effs}")
        return 0

    if action == "set":
        from .service import FleetService

        if args.model is None and args.effort is None:
            print("ERROR: Pass at least one of --model or --effort.", file=sys.stderr)
            return 2
        svc = FleetService(cfg.config_path)
        try:
            rep = svc.configure_pool(
                args.pool,
                model=args.model,
                effort=args.effort,
                apply=not bool(args.no_restart),
            )
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if args.json:
            _print_json(rep)
            return 0 if rep.get("ok") else 1
        if not rep.get("ok"):
            err_msg = rep.get("error") or "; ".join(str(v) for v in (rep.get("errors") or {}).values()) or "failed"
            print(f"ERROR: {err_msg}", file=sys.stderr)
            return 1
        msg = f"Pool '{rep['pool']}' set to model={rep['model']}, effort={rep['effort']}."
        if rep.get("restarted"):
            msg += " Restarted running solvers automatically."
        elif rep.get("restart_skipped_reason") == "paused":
            msg += " Fleet is paused; changes will apply on resume."
        elif rep.get("restart_skipped_reason") == "pool_stopped":
            msg += " Pool is stopped; changes will apply on start."
        elif rep.get("restart_skipped_reason") == "apply_disabled":
            msg += " Saved without restarting (--no-restart)."
        if rep.get("overseers_restarted"):
            msg += f" Restarted overseer(s): {', '.join(rep['overseers_restarted'])}."
        print(msg)
        for w in rep.get("warnings") or []:
            print(f"WARN: {w}", file=sys.stderr)
        return 0

    return 2


def _validate_compile_worker_opts(
    args: argparse.Namespace,
    *,
    label: str = "compile-worker",
) -> dict[str, Any] | None:
    if args.port < 0 or args.port > 65535:
        print(f"ERROR: --port must be between 0 and 65535 (got {args.port}).", file=sys.stderr)
        return None
    try:
        resolved_token, _token_src = _resolve_cli_secret_token(
            token_file=getattr(args, "token_file", "") or "",
            token_stdin=bool(getattr(args, "token_stdin", False)),
            env_var="LTS_WORKER_TOKEN",
            argv_token=args.token,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return None

    if not resolved_token and not _is_loopback_host(args.host):
        print(
            f"ERROR: refusing to bind {label} on non-loopback host {args.host!r} without an auth token. "
            "Supply a token (>= 16 chars) via --token-file, --token-stdin, or LTS_WORKER_TOKEN "
            "(or bind to 127.0.0.1 over an SSH tunnel).",
            file=sys.stderr,
        )
        return None
    if resolved_token and len(resolved_token) < 16:
        if not _is_loopback_host(args.host):
            print(
                f"ERROR: auth token for non-loopback {label} bind {args.host!r} must be at least 16 characters.",
                file=sys.stderr,
            )
            return None
        print(
            f"WARNING: auth token for loopback {label} is shorter than 16 characters; use a stronger token.",
            file=sys.stderr,
        )
    tf_raw = (getattr(args, "token_file", "") or "").strip()
    if tf_raw and os.name != "nt":
        try:
            tf_mode = os.stat(Path(tf_raw).expanduser()).st_mode
            if tf_mode & 0o044:
                print(
                    f"WARNING: --token-file {tf_raw!r} is readable by group/others; run chmod 600.",
                    file=sys.stderr,
                )
        except OSError:
            pass

    if args.max_slots is not None and (args.max_slots < 1 or args.max_slots > MAX_WORKERS):
        print(f"ERROR: --max-slots must be between 1 and {MAX_WORKERS} (got {args.max_slots}).", file=sys.stderr)
        return None
    res_bounds = CONFIG_FIELD_BOUNDS["resources"]
    threads_min = int(res_bounds["lean_threads"]["min"])
    threads_max = int(res_bounds["lean_threads"]["max"])
    mem_min_mb = int(res_bounds["lean_memory_mb"]["min"])
    mem_max_mb = int(res_bounds["lean_memory_mb"]["max"])
    if args.lean_threads is not None and (args.lean_threads < threads_min or args.lean_threads > threads_max):
        print(
            f"ERROR: --lean-threads must be between {threads_min} and {threads_max} (got {args.lean_threads}).",
            file=sys.stderr,
        )
        return None
    if args.lean_memory_mb is not None and (args.lean_memory_mb < mem_min_mb or args.lean_memory_mb > mem_max_mb):
        print(
            f"ERROR: --lean-memory-mb must be between {mem_min_mb} and {mem_max_mb} (got {args.lean_memory_mb}).",
            file=sys.stderr,
        )
        return None
    try:
        fc_dir = (
            Path(_validate_explicit_path_flag("--fc-dir", args.fc_dir)).expanduser().resolve()
            if args.fc_dir is not None
            else None
        )
        oma_dir = (
            Path(_validate_explicit_path_flag("--oma-dir", args.oma_dir)).expanduser().resolve()
            if args.oma_dir is not None
            else None
        )
        if fc_dir is not None and not fc_dir.is_dir():
            raise ValueError(f"--fc-dir does not exist or is not a directory: {fc_dir}")
        if oma_dir is not None and not oma_dir.is_dir():
            raise ValueError(f"--oma-dir does not exist or is not a directory: {oma_dir}")
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return None

    return {
        "host": args.host,
        "port": args.port,
        "token": resolved_token,
        "node_id": args.node_id,
        "fc_dir": fc_dir,
        "oma_dir": oma_dir,
        "max_slots": args.max_slots,
        "lean_threads": args.lean_threads,
        "lean_memory_mb": args.lean_memory_mb,
        "verbose": args.verbose,
    }


def _cmd_compile_worker(
    cfg: FleetConfig,
    args: argparse.Namespace,
    *,
    extra_kwargs: dict[str, Any] | None = None,
    label: str = "compile-worker",
) -> int:
    opts = _validate_compile_worker_opts(args, label=label)
    if opts is None:
        return 2
    if extra_kwargs:
        opts.update(extra_kwargs)
    try:
        return run_compile_worker_server(cfg, **opts)
    except (OSError, ValueError) as exc:
        print(f"ERROR: Could not start {label} on {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 2


def _cmd_node(cfg: FleetConfig, args: argparse.Namespace) -> int:
    from .exec_guard import ExecGuard
    from .lsp_pool import LeanLspPool
    from .node_agent import NodeAgentRuntime
    from .tmpfs_slots import TmpfsSlotAllocator

    opts = _validate_compile_worker_opts(args, label="node")
    if opts is None:
        return 2

    na_cfg = cfg.node_agent_config
    armada_cfg = cfg.armada_config
    node_id = str(opts["node_id"] or armada_cfg.get("node_id") or "local").strip() or "local"
    opts["node_id"] = node_id

    na_bounds = CONFIG_FIELD_BOUNDS["node_agent"]

    def _validate_na_num(flag: str, bound_key: str, raw_val: Any) -> float | None:
        spec = na_bounds[bound_key]
        lo = float(spec["min"])
        hi = float(spec["max"])
        if isinstance(raw_val, bool):
            print(f"ERROR: {flag} must be a finite number between {lo} and {hi} (got {raw_val!r}).", file=sys.stderr)
            return None
        try:
            val = float(raw_val)
        except (TypeError, ValueError):
            print(f"ERROR: {flag} must be a finite number between {lo} and {hi} (got {raw_val!r}).", file=sys.stderr)
            return None
        if not math.isfinite(val) or val < lo or val > hi:
            print(f"ERROR: {flag} must be a finite number between {lo} and {hi} (got {raw_val!r}).", file=sys.stderr)
            return None
        return val

    def _validate_na_int(flag: str, bound_key: str, raw_val: Any) -> int | None:
        spec = na_bounds[bound_key]
        lo = int(spec["min"])
        hi = int(spec["max"])
        if isinstance(raw_val, bool) or not isinstance(raw_val, int):
            print(f"ERROR: {flag} must be an integer between {lo} and {hi} (got {raw_val!r}).", file=sys.stderr)
            return None
        if raw_val < lo or raw_val > hi:
            print(f"ERROR: {flag} must be an integer between {lo} and {hi} (got {raw_val!r}).", file=sys.stderr)
            return None
        return raw_val

    tmpfs_enabled = bool(na_cfg.get("tmpfs_enabled", True)) if args.tmpfs is None else bool(args.tmpfs)
    raw_tmpfs_min_free = (
        na_cfg.get("tmpfs_min_free_gb", 8.0)
        if args.tmpfs_min_free_gb is None
        else args.tmpfs_min_free_gb
    )
    tmpfs_min_free_gb = _validate_na_num(
        "--tmpfs-min-free-gb",
        "tmpfs_min_free_gb",
        8.0 if raw_tmpfs_min_free is None else raw_tmpfs_min_free,
    )
    if tmpfs_min_free_gb is None:
        return 2
    raw_exec_max_ram = (
        na_cfg.get("exec_search_max_ram_mb", 16384)
        if args.exec_max_ram_mb is None
        else args.exec_max_ram_mb
    )
    exec_max_ram_mb = _validate_na_int(
        "--exec-max-ram-mb",
        "exec_search_max_ram_mb",
        16384 if raw_exec_max_ram is None else raw_exec_max_ram,
    )
    if exec_max_ram_mb is None:
        return 2
    raw_exec_max_sec = (
        na_cfg.get("exec_search_max_sec", 300)
        if args.exec_max_sec is None
        else args.exec_max_sec
    )
    exec_max_sec = _validate_na_int(
        "--exec-max-sec",
        "exec_search_max_sec",
        300 if raw_exec_max_sec is None else raw_exec_max_sec,
    )
    if exec_max_sec is None:
        return 2
    raw_lsp_pool = (
        na_cfg.get("lsp_pool_size", 0)
        if args.lsp_pool is None
        else args.lsp_pool
    )
    lsp_pool_size = _validate_na_int(
        "--lsp-pool",
        "lsp_pool_size",
        0 if raw_lsp_pool is None else raw_lsp_pool,
    )
    if lsp_pool_size is None:
        return 2
    raw_lsp_min_free = (
        na_cfg.get("lsp_min_free_gb", 16.0)
        if args.lsp_min_free_gb is None
        else args.lsp_min_free_gb
    )
    lsp_min_free_gb = _validate_na_num(
        "--lsp-min-free-gb",
        "lsp_min_free_gb",
        16.0 if raw_lsp_min_free is None else raw_lsp_min_free,
    )
    if lsp_min_free_gb is None:
        return 2

    try:
        tmpfs = TmpfsSlotAllocator(
            node_id=node_id,
            enabled=tmpfs_enabled,
            min_free_gb=tmpfs_min_free_gb,
            fallback_root=cfg.paths.claims_dir / "node_tmp",
        )
        exec_guard = ExecGuard(
            config_enabled=bool(na_cfg.get("enable_exec_search", False)),
            cli_enabled=bool(args.enable_exec_search),
            max_ram_mb=exec_max_ram_mb,
            max_sec=exec_max_sec,
            allow_unsandboxed=bool(args.allow_unsandboxed_search),
        )
        lsp_pool = (
            LeanLspPool(
                pool_size=lsp_pool_size,
                min_free_gb=lsp_min_free_gb,
                fc_dir=(opts["fc_dir"] or cfg.paths.fc_root),
            )
            if lsp_pool_size > 0
            else None
        )
        runtime = NodeAgentRuntime(
            node_id=node_id,
            tmpfs=tmpfs,
            exec_guard=exec_guard,
            lsp_pool=lsp_pool,
            lean_threads=opts["lean_threads"] if opts["lean_threads"] is not None else 1,
            lean_memory_mb=opts["lean_memory_mb"] if opts["lean_memory_mb"] is not None else 4096,
        )
    except (ValueError, OSError) as exc:
        print(f"ERROR: Invalid node runtime configuration: {exc}", file=sys.stderr)
        return 2

    from .backends.http_worker import CompileWorkerServer

    try:
        server = CompileWorkerServer(
            (opts["host"], int(opts["port"])),
            cfg,
            token=opts["token"],
            node_id=opts["node_id"],
            fc_dir=opts["fc_dir"],
            oma_dir=opts["oma_dir"],
            max_slots=opts["max_slots"],
            lean_threads=opts["lean_threads"],
            lean_memory_mb=opts["lean_memory_mb"],
            verbose=opts["verbose"],
            node_agent=runtime,
        )
    except (OSError, ValueError) as exc:
        if lsp_pool is not None:
            try:
                lsp_pool.shutdown()
            except Exception:
                pass
        print(f"ERROR: Could not start node on {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 2

    prev_signals: list[tuple[int, Any]] = []

    def _handle_sig(_signum: int, _frame: Any) -> None:
        server.stop_event.set()

    serve_thread: threading.Thread | None = None
    try:
        for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            sig_num = getattr(signal, sig_name, None)
            if sig_num is None:
                continue
            try:
                prev = signal.getsignal(sig_num)
                signal.signal(sig_num, _handle_sig)
                prev_signals.append((sig_num, prev))
            except (ValueError, OSError):
                pass

        serve_thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.25},
            name="lts-node-agent",
            daemon=True,
        )
        serve_thread.start()
        meta = runtime.health_metadata()
        print(f"=== LeftToSolve Node Agent ({server.node_id}) ===", flush=True)
        print(f"Listening:    {server.base_url}", flush=True)
        print(f"Capabilities: {', '.join(meta['capabilities'])}", flush=True)
        print(f"Capacity:     max_slots={server.max_slots}, lean -j {server.lean_threads} -M {server.lean_memory_mb}", flush=True)
        print(f"tmpfs:        active={meta['tmpfs_active']} free_gb={meta['tmpfs_free_gb']}", flush=True)
        if getattr(server, "_ephemeral_token", False) and _is_loopback_host(server.bound_host):
            print(
                f"Auth:         ephemeral X-LTS-Worker-Token={server.auth_token} "
                "(loopback only; set LTS_WORKER_TOKEN or --token-file to pin)",
                flush=True,
            )
        else:
            print("Auth:         X-LTS-Worker-Token configured", flush=True)
        while not server.stop_event.wait(timeout=0.25):
            if not serve_thread.is_alive():
                break
        return 0
    except KeyboardInterrupt:
        server.stop_event.set()
        return 0
    finally:
        for sig_num, prev in reversed(prev_signals):
            try:
                signal.signal(sig_num, prev)
            except (ValueError, OSError):
                pass
        if serve_thread is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            serve_thread.join(timeout=5.0)
        try:
            server.drain_active_work(grace_sec=server._shutdown_grace_sec)
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass
        if lsp_pool is not None:
            try:
                lsp_pool.shutdown()
            except Exception:
                pass


def _cmd_armada(cfg: FleetConfig, args: argparse.Namespace) -> int:
    from .armada.auth import ArmadaAuthManager
    from .armada.contracts import SERVER_DESK_LEASE_CAP, VALID_NODE_SCOPES, ArmadaError, validate_node_id
    from .armada.findings import FindingsLedger
    from .armada.provider_pool import ProviderPoolManager
    from .armada.store import ArmadaStore
    from .armada.waves import WaveMergeWatcher
    from .resources import pid_is_alive, process_start_id, terminate_process_tree

    action = args.armada_action
    db_path = cfg.paths.armada_db_file
    pid_file = cfg.paths.claims_dir / "armada_coordinator.pid"
    armada_cfg = cfg.armada_config

    def _armada_db_has_symlink() -> bool:
        for cand in (
            db_path.parent,
            db_path,
            db_path.with_name(db_path.name + "-wal"),
            db_path.with_name(db_path.name + "-shm"),
        ):
            if is_link_or_junction(cand):
                return True
        return False

    def _emit_err(msg: str, *, code: str = "error", rc: int = 1) -> int:
        if getattr(args, "json", False):
            _print_json({"ok": False, "error": code, "message": msg})
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return rc

    if action == "up":
        from .armada.server import ArmadaCoordinatorServer

        host = str(args.host or armada_cfg.get("listen_host") or "127.0.0.1").strip()
        port = int(armada_cfg.get("listen_port", DEFAULT_ARMADA_PORT) if args.port is None else args.port)
        if port < 0 or port > 65535:
            return _emit_err(f"--port must be between 0 and 65535 (got {port}).", code="invalid_port", rc=2)
        try:
            admin_token, _tok_src = _resolve_cli_secret_token(
                token_file=getattr(args, "token_file", "") or "",
                token_stdin=bool(getattr(args, "token_stdin", False)),
                env_var="LTS_ARMADA_ADMIN_TOKEN",
                argv_token=None,
            )
        except ValueError as exc:
            return _emit_err(str(exc), code="invalid_token", rc=2)
        if not admin_token and not _is_loopback_host(host):
            return _emit_err(
                f"Refusing to bind Armada coordinator on non-loopback host {host!r} without an admin token.",
                code="token_required",
                rc=2,
            )
        if _armada_db_has_symlink():
            return _emit_err(f"Refusing symlink/junction Armada database path: {db_path}", code="invalid_path", rc=2)
        stop_event = threading.Event()
        prev_signals: list[tuple[int, Any]] = []
        own_token = uuid.uuid4().hex

        def _handle_sig(_signum: int, _frame: Any) -> None:
            stop_event.set()

        try:
            with ArmadaStore(db_path) as store:
                srv = ArmadaCoordinatorServer(
                    store,
                    host=host,
                    port=port,
                    admin_token=admin_token or "",
                    rescue_dir=cfg.paths.armada_rescue_dir,
                )
                try:
                    for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
                        sig_num = getattr(signal, sig_name, None)
                        if sig_num is None:
                            continue
                        try:
                            prev = signal.getsignal(sig_num)
                            signal.signal(sig_num, _handle_sig)
                            prev_signals.append((sig_num, prev))
                        except (ValueError, OSError):
                            pass
                    srv.start()
                    ephemeral_tok = str(getattr(srv, "_admin_token", "") or "") if not admin_token else ""
                    pid_meta = {
                        "pid": os.getpid(),
                        "boot_id": host_boot_id(),
                        "proc_start": process_start_id(os.getpid()),
                        "start_id": process_start_id(os.getpid()),
                        "token": own_token,
                        "host": srv.bound_host,
                        "port": srv.bound_port,
                        "url": srv.base_url,
                    }
                    atomic_write_text(pid_file, json.dumps(pid_meta, indent=2) + "\n", mode=0o600)
                    if args.json:
                        out_up: dict[str, Any] = {
                            "ok": True,
                            "url": srv.base_url,
                            "host": srv.bound_host,
                            "port": srv.bound_port,
                            "pid": os.getpid(),
                        }
                        if ephemeral_tok and _is_loopback_host(srv.bound_host):
                            out_up["admin_token"] = ephemeral_tok
                        _print_json(out_up)
                    else:
                        print("=== Armada Coordinator (experimental multi-host enrollment) ===", flush=True)
                        print(f"Listening: {srv.base_url}", flush=True)
                        if ephemeral_tok and _is_loopback_host(srv.bound_host):
                            print(
                                f"Auth:      ephemeral loopback admin token (X-LTS-Token): {ephemeral_tok}",
                                flush=True,
                            )
                        else:
                            print("Auth:      X-LTS-Token configured", flush=True)
                    while not stop_event.wait(timeout=0.25):
                        pass
                    return 0
                except KeyboardInterrupt:
                    return 0
                finally:
                    for sig_num, prev in reversed(prev_signals):
                        try:
                            signal.signal(sig_num, prev)
                        except (ValueError, OSError):
                            pass
                    try:
                        srv.shutdown()
                    except Exception:
                        pass
                    try:
                        if pid_file.is_file() and not is_link_or_junction(pid_file):
                            cur_meta = json.loads(pid_file.read_text(encoding="utf-8"))
                            if isinstance(cur_meta, dict) and cur_meta.get("token") == own_token:
                                pid_file.unlink(missing_ok=True)
                    except (OSError, ValueError):
                        pass
        except (ArmadaError, OSError, ValueError) as exc:
            return _emit_err(str(exc), code=getattr(exc, "error_code", "coordinator_error"), rc=1)

    if action == "down":
        if not pid_file.is_file() or is_link_or_junction(pid_file):
            res = {"ok": True, "status": "not_running", "stopped": False}
            if args.json:
                _print_json(res)
            else:
                print("Armada coordinator is not running.")
            return 0
        try:
            meta = json.loads(pid_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            meta = {}
        pid = meta.get("pid") if isinstance(meta, dict) else None
        rec_boot = str(meta.get("boot_id") or "") if isinstance(meta, dict) else ""
        rec_start = str(meta.get("proc_start") or meta.get("start_id") or "") if isinstance(meta, dict) else ""
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
            pid_file.unlink(missing_ok=True)
            res = {"ok": True, "status": "stale_pid_removed", "stopped": False}
            if args.json:
                _print_json(res)
            else:
                print("Removed stale Armada coordinator PID file.")
            return 0
        if not pid_is_alive(pid):
            pid_file.unlink(missing_ok=True)
            res = {"ok": True, "status": "stale_pid_removed", "stopped": False, "pid": pid}
            if args.json:
                _print_json(res)
            else:
                print(f"Removed stale Armada coordinator PID file (pid={pid}).")
            return 0
        # Fail closed when boot_id or proc_start cannot be verified against the live process.
        cur_boot = host_boot_id()
        cur_start = process_start_id(pid)
        if (
            not rec_boot
            or not rec_start
            or not cur_start
            or (cur_boot and not boot_id_or_win_start_matches(rec_boot, cur_boot, pid, rec_start))
            or cur_start != rec_start
        ):
            return _emit_err(
                f"Refusing to terminate pid={pid}: missing or mismatched boot_id/proc_start identity in {pid_file}.",
                code="identity_unverified",
                rc=1,
            )
        stopped = terminate_process_tree(pid, expected_start_id=rec_start, grace_sec=3.0)
        if stopped:
            pid_file.unlink(missing_ok=True)
        res = {"ok": bool(stopped), "status": "stopped" if stopped else "stop_failed", "stopped": bool(stopped), "pid": pid}
        if args.json:
            _print_json(res)
        else:
            print(f"Armada coordinator pid={pid}: {res['status']}")
        return 0 if stopped else 1

    if action == "status":
        role = str(armada_cfg.get("role") or "standalone").strip().lower() or "standalone"
        node_id = str(armada_cfg.get("node_id") or "local").strip() or "local"
        if _armada_db_has_symlink():
            return _emit_err(f"Refusing symlink/junction Armada database path: {db_path}", code="invalid_path", rc=2)
        nodes: list[dict[str, Any]] = []
        quota_groups: list[dict[str, Any]] = []
        active_claims_count = 0
        desk_leases_active = 0
        waves_summary: dict[str, Any] = {"total": 0, "by_stage": {}}
        sync_seq = 0
        now_iso = utc_now_iso()
        if db_path.is_file():
            with ArmadaStore(db_path, read_only=True) as store:
                for node in store.list_nodes(include_revoked=False):
                    n = dict(node)
                    n.pop("token_hash", None)
                    nodes.append(n)
                quota_groups = ProviderPoolManager(store).list_quota_groups(expire_elapsed=False)
                with store.transaction(immediate=False) as conn:
                    r_cl = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM claims WHERE status = 'active' AND lease_expires_at > ?",
                        (now_iso,),
                    ).fetchone()
                    active_claims_count = int(r_cl["cnt"]) if r_cl is not None else 0
                    r_dl = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM desk_leases WHERE state = 'active' AND expires_at > ?",
                        (now_iso,),
                    ).fetchone()
                    desk_leases_active = int(r_dl["cnt"]) if r_dl is not None else 0
                    r_sq = conn.execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM bus_events").fetchone()
                    sync_seq = int(r_sq["max_seq"]) if r_sq is not None else 0
                waves = WaveMergeWatcher(store).list_waves()
                by_stage: dict[str, int] = {}
                for w in waves:
                    st = str(w.get("stage") or "unknown")
                    by_stage[st] = by_stage.get(st, 0) + 1
                waves_summary = {"total": len(waves), "by_stage": by_stage}
        waves_count = waves_summary["total"]
        active = bool(armada_cfg.get("enabled", False) or role != "standalone" or len(nodes) >= 2)
        rep = {
            "ok": True,
            "active": active,
            "role": role,
            "node_id": node_id,
            "nodes_count": len(nodes),
            "nodes": nodes,
            "active_claims_count": active_claims_count,
            "desk_leases_active": desk_leases_active,
            "desk_leases_cap": SERVER_DESK_LEASE_CAP,
            "desk_leases": {"active": desk_leases_active, "cap": SERVER_DESK_LEASE_CAP},
            "quota_groups": quota_groups,
            "waves_count": waves_count,
            "waves_summary": waves_summary,
            "sync_seq": sync_seq,
        }
        if args.json:
            _print_json(rep)
        else:
            print(
                f"Armada: active={active} role={role} node_id={node_id} "
                f"nodes={len(nodes)} claims={active_claims_count} "
                f"desk_leases={desk_leases_active}/{SERVER_DESK_LEASE_CAP} "
                f"waves={waves_count} sync_seq={sync_seq}"
            )
        return 0

    if action == "add-node":
        norm_role = str(args.role or "solver_host").strip().lower()
        raw_scopes: list[str] = []
        for s_item in (args.scopes or []):
            raw_scopes.extend(part.strip() for part in str(s_item).split(",") if part.strip())
        if not raw_scopes:
            if norm_role == "virtual_plugin":
                raw_scopes = ["compute_node"]
            elif norm_role in VALID_NODE_SCOPES:
                raw_scopes = [norm_role]
            else:
                raw_scopes = ["solver_host"]
        if args.ttl_sec < 60 or args.ttl_sec > 86400:
            return _emit_err("--ttl-sec must be between 60 and 86400.", code="invalid_ttl", rc=2)
        if _armada_db_has_symlink():
            return _emit_err(f"Refusing symlink/junction Armada database path: {db_path}", code="invalid_path", rc=2)
        try:
            with ArmadaStore(db_path) as store:
                issued = ArmadaAuthManager(store).create_join_code(
                    node_id=args.node_id,
                    role=norm_role,
                    scopes=raw_scopes,
                    ttl_sec=int(args.ttl_sec),
                    created_by="cli",
                )
        except (ArmadaError, ValueError) as exc:
            return _emit_err(str(exc), code=getattr(exc, "error_code", "invalid_request"), rc=2)
        # Do not emit an argv join-code command; multi-host node enrollment is experimental.
        enroll_note = (
            "Experimental: multi-host Armada node enrollment is not yet wired into "
            "`lts-fleet node`; store the one-time join code securely (never pass secrets on argv)."
        )
        out = {
            "ok": True,
            "experimental": True,
            **issued,
            "enroll_note": enroll_note,
        }
        if args.json:
            _print_json(out)
        else:
            print(
                f"[EXPERIMENTAL] Join code issued for {out['node_id']} "
                f"(role={out['role']}, scopes={','.join(out['scopes'])}, expires={out['expires_at']}):"
            )
            print(f"  code: {out['code']}")
            print(f"  note: {enroll_note}")
        return 0

    if action == "revoke-node":
        try:
            nid = validate_node_id(args.node_id)
        except ValueError as exc:
            return _emit_err(str(exc), code="invalid_node_id", rc=2)
        if not db_path.is_file() or is_link_or_junction(db_path):
            return _emit_err(f"Unknown node {nid!r}.", code="not_found", rc=1)
        try:
            with ArmadaStore(db_path) as store:
                res = ArmadaAuthManager(store).revoke_node(nid, reason=str(args.reason or ""))
        except (ArmadaError, ValueError) as exc:
            return _emit_err(str(exc), code=getattr(exc, "error_code", "error"), rc=1)
        if args.json:
            _print_json(res)
        else:
            print(f"Revoked {res['node_id']} at {res['revoked_at']} (released_claims={res['released_claims']})")
        return 0

    if action == "drain-node":
        try:
            nid = validate_node_id(args.node_id)
        except ValueError as exc:
            return _emit_err(str(exc), code="invalid_node_id", rc=2)
        if not db_path.is_file() or is_link_or_junction(db_path):
            return _emit_err(f"Unknown node {nid!r}.", code="not_found", rc=1)
        draining = not bool(args.resume)
        try:
            with ArmadaStore(db_path) as store:
                res = ArmadaAuthManager(store).set_node_draining(nid, draining=draining)
        except (ArmadaError, ValueError) as exc:
            return _emit_err(str(exc), code=getattr(exc, "error_code", "error"), rc=1)
        out = {"ok": True, "node_id": res["node_id"], "state": res["state"]}
        if args.json:
            _print_json(out)
        else:
            print(f"Node {out['node_id']} state -> {out['state']}")
        return 0

    if action == "nodes":
        nodes_out: list[dict[str, Any]] = []
        if db_path.is_file() and not is_link_or_junction(db_path):
            with ArmadaStore(db_path, read_only=True) as store:
                for node in store.list_nodes(include_revoked=bool(args.include_revoked)):
                    clean = dict(node)
                    clean.pop("token_hash", None)
                    nodes_out.append(clean)
        if args.json:
            _print_json({"ok": True, "nodes": nodes_out})
        else:
            if not nodes_out:
                print("No Armada nodes registered.")
            for n in nodes_out:
                print(
                    f"  {n['node_id']:18s} role={n['role']:14s} state={n['state']:8s} "
                    f"slots={n.get('slots_active', 0)}/{n.get('slots_total', 0)} "
                    f"hb={n.get('last_heartbeat_at', '')}"
                )
        return 0

    if action == "findings":
        findings_out: list[dict[str, Any]] = []
        try:
            if db_path.is_file() and not is_link_or_junction(db_path):
                with ArmadaStore(db_path, read_only=True) as store:
                    findings_out = FindingsLedger(store).list_findings(
                        root_id=str(args.root_id or ""),
                        state=str(args.state or ""),
                        limit=int(args.limit),
                    )
        except (ArmadaError, ValueError) as exc:
            return _emit_err(str(exc), code=getattr(exc, "error_code", "invalid_request"), rc=2)
        if args.json:
            _print_json({"ok": True, "findings": findings_out})
        else:
            if not findings_out:
                print("No Armada findings recorded.")
            for f in findings_out:
                print(
                    f"  [{f['state']:11s}] {f['finding_id']} root={f['root_id']} "
                    f"kind={f['kind']} summary={f['summary']}"
                )
        return 0

    if action == "waves":
        waves_out: list[dict[str, Any]] = []
        try:
            if db_path.is_file() and not is_link_or_junction(db_path):
                with ArmadaStore(db_path, read_only=True) as store:
                    waves_out = WaveMergeWatcher(store).list_waves(
                        root_id=str(args.root_id or ""),
                        stage=str(args.stage or ""),
                    )
        except (ArmadaError, ValueError) as exc:
            return _emit_err(str(exc), code=getattr(exc, "error_code", "invalid_request"), rc=2)
        if args.json:
            _print_json({"ok": True, "waves": waves_out})
        else:
            if not waves_out:
                print("No Armada waves recorded.")
            for w in waves_out:
                print(
                    f"  [{w['stage']:9s}] {w['wave_id']} root={w['root_id']} "
                    f"members={len(w.get('members') or [])} ref={w.get('pr_or_batch_ref', '')}"
                )
        return 0

    return 2


def _cmd_wedge(cfg: FleetConfig, args: argparse.Namespace) -> int:
    from . import wedge

    def _fail(msg: str, *, code: str = "wedge_error", rc: int = 1) -> int:
        if getattr(args, "json", False):
            _print_json({"ok": False, "error": code, "message": msg})
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return rc

    try:
        action = args.wedge_action
        if action == "status":
            problem = str(args.problem or "").strip()
            if problem:
                dossier = wedge.load_wedge_dossier(cfg, problem)
                if args.json:
                    _print_json({"ok": True, "dossier": dossier})
                elif not dossier["exists"]:
                    print(f"No wedge dossier for {dossier['problem_id']}.")
                else:
                    print(
                        f"Wedge {dossier['problem_id']}: cycle={dossier['latest_cycle_id'] or '(none)'} "
                        f"phase={dossier['current_phase'] or '(none)'} "
                        f"closed={dossier['cycle_closed']} "
                        f"recon={len(dossier['recon_entries'])}"
                    )
                return 0
            active = wedge.list_active_wedges(cfg)
            if args.json:
                _print_json({"ok": True, "active": active})
            elif not active:
                print("No active wedge dossiers.")
            else:
                for item in active:
                    print(
                        f"  {item['problem_id']} | cycle={item['latest_cycle_id']} "
                        f"| phase={item['current_phase']} | closed={item['cycle_closed']} "
                        f"| recon={item['recon_count']}"
                    )
            return 0

        if action == "detect":
            res = wedge.detect_wedge_triggers(cfg)
            if args.json:
                _print_json({"ok": True, **res})
            else:
                print(
                    f"Gridlock triggered: {res['gridlock_triggered']} "
                    f"(pools={len(res['gridlock_pools'])}, nominated={len(res['nominated_targets'])})"
                )
                for p in res["gridlock_pools"]:
                    print(
                        f"  pool={p['pool']} idle={p['idle_count']} "
                        f"workers={','.join(p['idle_workers'])} reasons={','.join(p['reasons'])}"
                    )
                for n in res["nominated_targets"][:10]:
                    print(
                        f"  nom={n['problem_id']} score={n['priority_score']} "
                        f"reasons={','.join(n['reasons'])}"
                    )
            return 0

        if action == "open":
            workers: list[str] = []
            for raw_item in args.workers or []:
                for part in str(raw_item).split(","):
                    cleaned = part.strip()
                    if cleaned:
                        workers.append(cleaned)
            res = wedge.open_wedge_dossier(
                cfg,
                str(args.problem),
                trigger_kind=str(args.trigger_kind),
                triggered_by=str(args.triggered_by),
                workers=workers,
                reason=str(args.reason or ""),
            )
            if args.json:
                _print_json(res)
            else:
                assigns = ", ".join(f"{a['worker']}:{a['lens']}" for a in res["assignments"])
                print(f"Opened wedge {res['problem_id']} cycle={res['cycle_id']} ({assigns})")
            return 0

        if action == "recon":
            res = wedge.record_wedge_recon(
                cfg,
                str(args.problem),
                worker=str(args.worker),
                lens=str(args.lens),
                entry_point=str(args.entry_point),
                why_prior_attempts_broke=str(args.why_broke),
                proposed_wedge=str(args.proposed_wedge),
                evidence=str(args.evidence),
                cycle_id=str(args.cycle_id or ""),
            )
            if args.json:
                _print_json(res)
            else:
                print(
                    f"Recorded recon for {res['problem_id']} cycle={res['cycle_id']} "
                    f"worker={res['worker']} lens={res['lens']} (count={res['entry_count']})"
                )
            return 0

        if action == "synthesize":
            try:
                seams = json.loads(str(args.seams_json), parse_constant=reject_json_constant)
            except (json.JSONDecodeError, ValueError) as exc:
                return _fail(f"Invalid --seams-json: {exc}", code="invalid_argument", rc=2)
            if not isinstance(seams, list):
                return _fail("--seams-json must decode to a JSON list of seam objects.", code="invalid_argument", rc=2)
            res = wedge.record_wedge_synthesis(
                cfg,
                str(args.problem),
                overseer=str(args.overseer),
                seams=seams,
                rationale=str(args.rationale or ""),
                cycle_id=str(args.cycle_id or ""),
            )
            if args.json:
                _print_json(res)
            else:
                print(
                    f"Recorded synthesis for {res['problem_id']} cycle={res['cycle_id']} "
                    f"(seams={len(res['seams'])})"
                )
            return 0

        if action == "outcome":
            res = wedge.record_wedge_outcome(
                cfg,
                str(args.problem),
                worker=str(args.worker),
                status=str(args.status),
                summary=str(args.summary),
                artifact=str(args.artifact or ""),
                breaks_at=str(args.breaks_at or ""),
                salvage=str(args.salvage or ""),
                cycle_id=str(args.cycle_id or ""),
            )
            if args.json:
                _print_json(res)
            else:
                print(
                    f"Closed wedge {res['problem_id']} cycle={res['cycle_id']} "
                    f"status={res['status']} attempt_note_written={res['attempt_note_written']}"
                )
            return 0
    except ValueError as exc:
        msg = str(exc)
        is_state = any(
            tok in msg.lower()
            for tok in ("cooldown", "already open", "cycle_id", "stale", "active cycle", "not open", "closed")
        )
        return _fail(msg, code="wedge_conflict" if is_state else "invalid_argument", rc=1 if is_state else 2)
    except (RuntimeError, OSError) as exc:
        return _fail(str(exc), code="wedge_runtime_error", rc=1)

    return 2


def _cmd_profile(cfg: FleetConfig, args: argparse.Namespace) -> int:
    import re as _re
    from .config import atomic_write_text, is_link_or_junction

    action = getattr(args, "profile_action", "")
    if action != "import-held":
        return 2
    src_path = Path(args.file)
    if is_link_or_junction(src_path) or not src_path.is_file():
        print(f"ERROR: Input file not found or is a symlink/junction: {src_path}", file=sys.stderr)
        return 2
    if src_path.stat().st_size > 16 * 1024 * 1024:
        print(f"ERROR: Input file exceeds 16 MiB safety limit: {src_path}", file=sys.stderr)
        return 2
    raw_text = src_path.read_text(encoding="utf-8", errors="replace")
    id_re = _re.compile(r"\b[A-Za-z0-9_.'-]+\.R\d+(?:\.H\d+)?(?:\.R\d+(?:\.H\d+)?)*\b")
    extracted: list[str] = []
    seen: set[str] = set()
    candidates: list[str] = []
    try:
        parsed = json.loads(raw_text)
    except ValueError:
        parsed = None
    if isinstance(parsed, list):
        candidates = [str(x) for x in parsed if isinstance(x, str)]
    elif isinstance(parsed, dict):
        raw_ids = parsed.get("ids") or parsed.get("held_ids") or parsed.get("submissions")
        if isinstance(raw_ids, list):
            for x in raw_ids:
                if isinstance(x, str):
                    candidates.append(x)
                elif isinstance(x, dict) and isinstance(x.get("id"), str):
                    candidates.append(x["id"])
    else:
        candidates = id_re.findall(raw_text)
    for cand in candidates:
        c = cand.strip().removesuffix(".lean")
        if c and id_re.fullmatch(c) and c not in seen:
            seen.add(c)
            extracted.append(c)

    dst = cfg.paths.claims_dir / "held_priority.json"
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(dst):
        print(f"ERROR: Refusing symlink/junction destination: {dst}", file=sys.stderr)
        return 2
    existing: list[str] = []
    if dst.is_file():
        try:
            old_obj = json.loads(dst.read_text(encoding="utf-8", errors="replace"))
            old_ids = old_obj.get("ids") if isinstance(old_obj, dict) else (old_obj if isinstance(old_obj, list) else [])
            if isinstance(old_ids, list):
                existing = [str(x) for x in old_ids if isinstance(x, str) and x.strip()]
        except (OSError, ValueError):
            existing = []
    merged: list[str] = []
    m_seen: set[str] = set()
    for pid in (*extracted, *existing):
        if pid not in m_seen:
            m_seen.add(pid)
            merged.append(pid)
    added = len(merged) - len(set(existing))
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(dst, json.dumps({"ids": merged, "count": len(merged)}, indent=2) + "\n")
    if args.json:
        _print_json({"ok": True, "path": str(dst), "imported": len(extracted), "added": added, "total": len(merged)})
    else:
        print(f"Imported {len(extracted)} held ID(s) ({added} new, {len(merged)} total) into {dst}.")
    return 0


def _cmd_safety_triggers(cfg: FleetConfig, args: argparse.Namespace) -> int:
    from . import safety_triggers

    def _fail(msg: str, *, code: str = "safety_triggers_error", rc: int = 1) -> int:
        if getattr(args, "json", False):
            _print_json({"ok": False, "error": code, "message": msg})
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return rc

    try:
        action = args.st_action
        if action == "list":
            rules = safety_triggers.load_effective_safety_triggers(cfg)
            if args.json:
                _print_json({"ok": True, "triggers": rules, "count": len(rules)})
            elif not rules:
                print("No active safety triggers.")
            else:
                for r in rules:
                    print(
                        f"  [{r['scope']}] {r['target_id']} | {r['harness']}/{r['model']} "
                        f"| type={r['trigger_type']} | hits={r['incident_count']} "
                        f"| ttl={r['ttl_days']} | source={r.get('source', '')} | {r['updated_utc']}"
                    )
            return 0

        if action == "export-metadata":
            metadata = safety_triggers.export_safety_trigger_metadata(cfg)
            if args.json:
                _print_json({"ok": True, "metadata": metadata, "count": len(metadata)})
            elif not metadata:
                print("No local safety-trigger metadata to export.")
            else:
                print(json.dumps(metadata, indent=2))
            return 0
    except ValueError as exc:
        return _fail(str(exc), code="invalid_argument", rc=2)
    except (RuntimeError, OSError) as exc:
        return _fail(str(exc), code="safety_triggers_runtime_error", rc=1)

    return 2


def _cmd_pack(args: argparse.Namespace) -> int:
    from .cargo_pack import PACK_REPO
    from .pack_maintainer import aggregate_approved_issues, fetch_and_review_issue

    if args.pack_action == "review":
        res = fetch_and_review_issue(
            int(args.issue),
            repo=str(args.repo or PACK_REPO),
            gh_bin=str(args.gh_bin or "gh"),
        )
        if args.json:
            _print_json(res)
        else:
            print(f"Issue #{res.get('issue_number')} ({res.get('repo')}): verdict={res.get('verdict')}")
            for r in res.get("reasons") or []:
                print(f"  - {r}")
        return 0 if res.get("verdict") == "approve" else 1

    if args.pack_action == "aggregate":
        max_issues_json_bytes = 16 * 1024 * 1024
        issues_path = Path(args.issues_json)
        if is_link_or_junction(issues_path) or not issues_path.is_file():
            msg = f"Issues JSON file not found or is a symlink: {issues_path}"
            if args.json:
                _print_json({"ok": False, "error": msg})
            else:
                print(f"ERROR: {msg}", file=sys.stderr)
            return 2
        try:
            with issues_path.open("rb") as fh:
                raw_bytes = fh.read(max_issues_json_bytes + 1)
            if len(raw_bytes) > max_issues_json_bytes:
                raise ValueError(
                    f"Issues JSON file exceeds {max_issues_json_bytes // (1024 * 1024)} MiB limit."
                )
            issues_data = json.loads(
                raw_bytes.decode("utf-8"),
                parse_constant=reject_json_constant,
            )
        except (OSError, ValueError) as exc:
            msg = f"Failed reading issues JSON: {exc}"
            if args.json:
                _print_json({"ok": False, "error": msg})
            else:
                print(f"ERROR: {msg}", file=sys.stderr)
            return 2
        if not isinstance(issues_data, list):
            msg = "Issues JSON file must contain a top-level list of issue objects."
            if args.json:
                _print_json({"ok": False, "error": msg})
            else:
                print(f"ERROR: {msg}", file=sys.stderr)
            return 2
        try:
            res = aggregate_approved_issues(
                Path(args.pack_dir),
                issues_data,
                dry_run=bool(args.dry_run),
            )
        except (OSError, ValueError) as exc:
            msg = str(exc)
            if args.json:
                _print_json({"ok": False, "error": msg})
            else:
                print(f"ERROR: {msg}", file=sys.stderr)
            return 1
        out = {"ok": True, **res}
        if args.json:
            _print_json(out)
        else:
            print(
                f"Aggregated: folded={res['folded_count']} "
                f"skipped_duplicates={res['skipped_duplicates']} "
                f"rejected={len(res['rejected_items'])} "
                f"manifest_updated={res['manifest_updated']}"
            )
            for f in res.get("touched_files") or []:
                print(f"  touched: {f}")
        return 0

    return 2


def _cmd_overseer(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.action in ("up", "start"):
        raw_harness = getattr(args, "harness", "") or ""
        if raw_harness and not raw_harness.strip():
            print("ERROR: --harness cannot be blank.", file=sys.stderr)
            return 2
        if args.interval is not None:
            interval_sec = int(args.interval)
            if interval_sec < 60 or interval_sec > 7200:
                print(
                    f"ERROR: --interval must be between 60 and 7200 seconds (got {interval_sec}).",
                    file=sys.stderr,
                )
                return 2
        else:
            ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
            try:
                rev_min = float(ov_cfg.get("review_interval_minutes", 15))
            except (TypeError, ValueError):
                rev_min = 15.0
            if not math.isfinite(rev_min) or rev_min <= 0.0:
                rev_min = 15.0
            interval_sec = max(60, min(7200, int(round(rev_min * 60.0))))
        if not args.dry_run:
            from .harnesses import CLI_DISPATCH_HARNESSES

            if any(h in CLI_DISPATCH_HARNESSES for h in cfg.active_harnesses()):
                try:
                    ensure_shared_mcp_daemon(cfg)
                except Exception:
                    pass
        rep = start_harness_overseer(
            cfg,
            harness=raw_harness.strip(),
            interval_sec=interval_sec,
            dry_run=bool(args.dry_run),
        )
        if args.json:
            _print_json(rep)
            return 0 if rep.get("ok") else 1
        if not rep.get("ok") and rep.get("error"):
            print(f"ERROR: {rep['error']}", file=sys.stderr)
        overseers = rep.get("overseers") or []
        if not overseers and rep.get("message"):
            print(rep["message"])
        for o in overseers:
            st = str(o.get("status") or "").upper()
            pid_note = f" pid={o['pid']}" if o.get("pid") else ""
            detail = o.get("error") or o.get("message") or ""
            detail_note = f" {detail}" if detail else ""
            stream = sys.stdout if o.get("ok", True) else sys.stderr
            print(f"  [{st:15s}] {o.get('harness', '?')}{pid_note}{detail_note}", file=stream)
        return 0 if rep.get("ok") else 1

    if args.action in ("down", "stop"):
        if not math.isfinite(args.timeout) or args.timeout <= 0.0:
            print("ERROR: --timeout must be a finite number strictly greater than 0.", file=sys.stderr)
            return 2
        raw_harness = getattr(args, "harness", "") or ""
        if raw_harness and not raw_harness.strip():
            print("ERROR: --harness cannot be blank.", file=sys.stderr)
            return 2
        rep = stop_harness_overseer(
            cfg,
            harness=raw_harness.strip(),
            timeout_sec=args.timeout,
        )
        if args.json:
            _print_json(rep)
            return 0 if rep.get("ok") else 1
        if not rep.get("ok") and rep.get("error"):
            print(f"ERROR: {rep['error']}", file=sys.stderr)
        overseers = rep.get("overseers") or []
        if not overseers:
            print("No running CLI overseers found.")
            return 0 if rep.get("ok") else 1
        for o in overseers:
            st = str(o.get("status") or "").upper()
            pid_note = f" pid={o['pid']}" if o.get("pid") else ""
            stale_note = " (reaped stale record)" if o.get("reaped_stale") else ""
            err_note = f" {o['error']}" if o.get("error") else ""
            stream = sys.stdout if o.get("ok", True) else sys.stderr
            print(f"  [{st:15s}] {o.get('harness', '?')}{pid_note}{stale_note}{err_note}", file=stream)
        return 0 if rep.get("ok") else 1

    if args.action == "status":
        raw_harness = getattr(args, "harness", "") or ""
        if raw_harness and not raw_harness.strip():
            print("ERROR: --harness cannot be blank.", file=sys.stderr)
            return 2
        rep = overseer_runtime_status(cfg, harness=raw_harness.strip())
        if args.json:
            _print_json(rep)
            return 0
        print(f"Overseers: {rep.get('running_overseers', 0)}/{rep.get('configured_overseers', 0)} running")
        for o in rep.get("overseers", []):
            if o.get("running"):
                st = f"UP (pid={o.get('pid')})"
            elif o.get("stale"):
                st = "STALE"
            elif o.get("mode") == "mcp_attached":
                st = "MCP_ATTACHED"
            else:
                st = "DOWN"
            print(
                f"  {o.get('harness', '?'):12s} | {st:18s} | mode={o.get('mode', '?')} "
                f"model={o.get('model', 'default')} effort={o.get('effort', 'default')} | "
                f"log={o.get('log_path', '')}"
            )
        return 0

    if args.action == "audit":
        if args.window_minutes < 1 or args.window_minutes > 10080:
            print(
                f"ERROR: --window-minutes must be between 1 and 10080 (got {args.window_minutes}).",
                file=sys.stderr,
            )
            return 2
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

    if args.action == "step-back-critic":
        from .step_back_critic import run_step_back_critic

        res = run_step_back_critic(cfg, force=bool(args.force), dry_run=bool(args.dry_run))
        if args.json:
            _print_json(res)
            return 0 if res.get("ok") else 1
        if not res.get("ok"):
            print(f"STEP_BACK_CRITIC_SKIPPED: {res.get('reason')}")
            return 0 if res.get("reason") in ("cooldown", "no_new_activity", "below_threshold", "already_running") else 1
        if res.get("dry_run"):
            print(
                f"STEP_BACK_CRITIC_DRY_RUN: runner={res['runner']} "
                f"mix={res['window_mix']} prompt_bytes={res['prompt_bytes']}"
            )
            return 0
        v = res["verdict"]
        print(
            f"STEP_BACK_CRITIC [{v['health']}]: pathology={v['pathology']} "
            f"rescue_bloat={v['rescue_bloat']} "
            f"bad_rate={v['metrics']['weighted_bad_submit_rate'] * 100:.0f}% "
            f"runner={v['runner']['harness']}/{v['runner']['model']}"
        )
        print(v["summary"])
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

    if args.action == "strategy":
        from .discover import load_fleet_strategy, reset_fleet_strategy, save_fleet_strategy

        sa = args.strategy_action
        if sa == "show":
            strat = load_fleet_strategy(cfg)
            if args.json:
                _print_json(strat)
                return 0
            print(
                f"Strategy: mode={strat['primary_mode']} max_depth={strat['max_depth']} "
                f"deep_closers={strat.get('allow_deep_closers', True)}(open<={strat.get('deep_closer_max_open', 2)},d<={strat.get('deep_closer_max_depth', 6)}) "
                f"fast_wins={strat['prefer_fast_wins']} untouched_gems={strat['prefer_untouched_gems']} "
                f"avoid_h4={strat['avoid_h4_leftovers']} include_rescues={strat['include_rescues']}"
            )
            print(
                f"  boost={strat['boost_families']} suppress={strat['suppress_families']} "
                f"worker_overrides={strat['worker_overrides']}"
            )
            if strat.get("rationale"):
                print(f"  rationale={strat['rationale']} (by {strat.get('updated_by', '?')} @ {strat.get('updated_utc', '')})")
            return 0
        if sa == "reset":
            strat = reset_fleet_strategy(cfg, updated_by="overseer")
            if args.json:
                _print_json(strat)
                return 0
            print("STRATEGY_RESET: restored empirical defaults.")
            return 0
        if sa == "set":
            patch: dict[str, Any] = {}
            if args.primary_mode is not None:
                patch["primary_mode"] = args.primary_mode
            if args.max_depth is not None:
                patch["max_depth"] = args.max_depth
            if args.allow_deep_closers is not None:
                patch["allow_deep_closers"] = args.allow_deep_closers.lower() == "true"
            if args.deep_closer_max_open is not None:
                patch["deep_closer_max_open"] = args.deep_closer_max_open
            if args.deep_closer_max_depth is not None:
                patch["deep_closer_max_depth"] = args.deep_closer_max_depth
            if args.prefer_fast_wins is not None:
                patch["prefer_fast_wins"] = args.prefer_fast_wins.lower() == "true"
            if args.prefer_untouched_gems is not None:
                patch["prefer_untouched_gems"] = args.prefer_untouched_gems.lower() == "true"
            if args.avoid_h4_leftovers is not None:
                patch["avoid_h4_leftovers"] = args.avoid_h4_leftovers.lower() == "true"
            if args.include_rescues is not None:
                patch["include_rescues"] = args.include_rescues.lower() == "true"
            if args.boost_families is not None:
                patch["boost_families"] = [s.strip() for s in args.boost_families.split(",") if s.strip()]
            if args.suppress_families is not None:
                patch["suppress_families"] = [s.strip() for s in args.suppress_families.split(",") if s.strip()]
            if args.clear_worker_overrides:
                patch["clear_worker_overrides"] = True
            if args.worker_override:
                wov: dict[str, Any] = {}
                for spec in args.worker_override:
                    parts = spec.split(":", 2)
                    if len(parts) < 2 or not parts[0].strip():
                        print(f"ERROR: invalid --worker-override {spec!r}; expected worker:mode[:boost1,boost2]", file=sys.stderr)
                        return 2
                    wk = parts[0].strip().lower()
                    wm = parts[1].strip().lower()
                    entry: dict[str, Any] = {"mode": wm}
                    if len(parts) == 3 and parts[2].strip():
                        entry["boost_families"] = [x.strip() for x in parts[2].split(",") if x.strip()]
                    wov[wk] = entry
                patch["worker_overrides"] = wov
            if args.rationale is not None:
                patch["rationale"] = args.rationale
            try:
                strat = save_fleet_strategy(cfg, patch, updated_by="overseer")
            except (ValueError, TimeoutError) as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 2
            if args.json:
                _print_json(strat)
                return 0
            print(
                f"STRATEGY_UPDATED: mode={strat['primary_mode']} max_depth={strat['max_depth']} "
                f"deep_closers={strat.get('allow_deep_closers', True)}(open<={strat.get('deep_closer_max_open', 2)},d<={strat.get('deep_closer_max_depth', 6)}) "
                f"boost={strat['boost_families']} suppress={strat['suppress_families']} "
                f"include_rescues={strat['include_rescues']}"
            )
            return 0
        return 2

    if args.action == "bus":
        ba = args.bus_action
        if ba == "read":
            if not math.isfinite(args.since_epoch) or args.since_epoch < 0.0:
                print("ERROR: --since-epoch must be a finite number >= 0.", file=sys.stderr)
                return 2
            if args.limit < 1 or args.limit > 500:
                print(f"ERROR: --limit must be between 1 and 500 (got {args.limit}).", file=sys.stderr)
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
            source_harness = (args.source_harness or "").strip()
            event_type = (args.event_type or "").strip()
            if not source_harness:
                print("ERROR: --source-harness cannot be empty or blank.", file=sys.stderr)
                return 2
            if not event_type:
                print("ERROR: --type cannot be empty or blank.", file=sys.stderr)
                return 2
            payload_dict: dict[str, Any] | None = None
            if args.payload:
                try:
                    parsed = json.loads(args.payload, parse_constant=reject_json_constant)
                except (json.JSONDecodeError, ValueError) as exc:
                    return _emit_cli_error(args, f"--payload must be valid finite JSON ({exc}).", rc=2)
                if not isinstance(parsed, dict):
                    return _emit_cli_error(args, "--payload must be a JSON object.", rc=2)
                payload_dict = parsed
            rec = publish_bus_event(
                cfg,
                source_harness,
                event_type,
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
        if args.recent_minutes < 1 or args.recent_minutes > 10080:
            print(
                f"ERROR: --recent-minutes must be between 1 and 10080 (got {args.recent_minutes}).",
                file=sys.stderr,
            )
            return 2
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
        message = (args.message or "").strip()
        if not args.worker or not message:
            print("ERROR: --worker and non-blank --message are required for `overseer nudge`.", file=sys.stderr)
            return 2
        validated = _validate_known_worker(cfg, args.worker)
        if validated is None:
            return 2
        rec = post_inbox_message(cfg, validated, message, severity=args.severity)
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
    w = _validate_known_worker(cfg, args.worker)
    if w is None:
        return _emit_cli_error(args, f"Unknown worker {args.worker!r} (configured: {', '.join(cfg.worker_names)}).", rc=2) if getattr(args, "json", False) else 2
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
        refresh_errors: list[str] = []
        if getattr(args, "refresh_assets", False):
            _materialize_workspace_assets(cfg, force_refresh=True, errors_out=refresh_errors)
            if refresh_errors:
                for err in refresh_errors:
                    print(f"ERROR: {err}", file=sys.stderr)
                return 1
        res = generate_ready_prompts(cfg, out_dir=args.out_dir or None)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.json:
        _print_json(res)
        return 0
    ov_files = list(res.get("overseer_files") or [])
    ov_summary = (
        f"overseer.md + {len(ov_files)} overseer-<harness>.md file(s)"
        if ov_files
        else "overseer.md"
    )
    print(
        f"Generated {len(res['solver_files'])} ready solver prompt(s) + {ov_summary} in {res['out_dir']} "
        f"(workers: {', '.join(res['workers'])})."
    )
    if res["pruned_stale"]:
        print(f"  Pruned stale prompt file(s): {', '.join(res['pruned_stale'])}")
    print("  Solver prompts:   solver-<id>.md  (paste one per solver chat)")
    print("  Overseer prompts: overseer.md / overseer-<harness>.md  (required core pillar — run on a 15-20m schedule)")
    return 0


def _cmd_up(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.status:
        rep = extended_daemon_status(cfg, only=args.only)
        hyg_cfg = cfg.data.get("hygiene")
        hygiene_disabled = (
            args.only == "hygiene"
            and rep.get("expected_count", 0) == 0
            and isinstance(hyg_cfg, dict)
            and not bool(hyg_cfg.get("enabled", True))
        )
        if args.json:
            if hygiene_disabled:
                rep = {**rep, "hygiene_disabled": True}
            _print_json(rep)
            return 0 if (rep["all_running"] or hygiene_disabled) else 1
        if hygiene_disabled:
            print("Managed daemons (0/0 running): hygiene daemon is disabled (hygiene.enabled=false).")
        else:
            print(f"Managed daemons ({rep['running_count']}/{rep['expected_count']} running):")
        for d in rep["daemons"]:
            st = f"UP (pid={d['pid']})" if d["running"] else ("STALE" if d["stale"] else "DOWN")
            tags: list[str] = []
            if d.get("external"):
                tags.append("external")
            if not d.get("configured", True):
                tags.append("unconfigured")
            tag_suffix = f" ({', '.join(tags)})" if tags else ""
            log_part = f" | log={d['log_path']}" if d.get("log_path") else ""
            print(f"  {d['name']:14s} | {st:18s}{tag_suffix}{log_part}")
        aux_pools = int(rep.get("pool_running_count") or 0)
        aux_ov = int(rep.get("overseer_running_count") or 0)
        if aux_pools or aux_ov:
            print(f"  Auxiliary running: {aux_pools} pool worker(s), {aux_ov} CLI overseer(s) (manage with `lts-fleet pool`).")
        return 0 if (rep["all_running"] or hygiene_disabled) else 1

    rep = up_fleet(cfg, only=args.only)
    if args.only == "all" and rep.get("ok"):
        from .harnesses import CLI_DISPATCH_HARNESSES

        if any(h in CLI_DISPATCH_HARNESSES for h in cfg.active_harnesses()):
            try:
                ensure_shared_mcp_daemon(cfg)
            except Exception:
                pass
    if args.json:
        _print_json(rep)
        return 0 if rep["ok"] else 1
    for d in rep["daemons"]:
        if d["ok"]:
            tag = "ALREADY_RUNNING" if d["status"] == "already_running" else "STARTED"
            ext_note = " (external)" if d.get("external") else ""
            log_part = f" log={d['log_path']}" if d.get("log_path") and not d.get("external") else ""
            print(f"  [{tag:15s}] {d['name']:12s} pid={d['pid']}{ext_note}{log_part}")
        else:
            print(f"  [FAILED         ] {d['name']:12s} {d.get('error', '')} (log={d['log_path']})", file=sys.stderr)
            for ln in d.get("log_tail", [])[-5:]:
                print(f"    | {ln}", file=sys.stderr)
    for warn in rep.get("warnings") or []:
        print(f"  [WARN] {warn}", file=sys.stderr)
    return 0 if rep["ok"] else 1


def _cmd_down(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        return _emit_cli_error(args, "--timeout must be a finite number strictly greater than 0.", rc=2)
    stop_all_aux = bool(getattr(args, "all", False)) and args.only == "all"
    rep = down_fleet(cfg, only=args.only, timeout_sec=args.timeout)
    ov_rep: dict[str, Any] | None = None
    pool_rep: dict[str, Any] | None = None
    overall_ok = bool(rep["ok"])
    if stop_all_aux:
        from .harnesses.dispatch import stop_all_pool_workers

        ov_rep = stop_harness_overseer(cfg, timeout_sec=args.timeout)
        pool_rep = stop_all_pool_workers(cfg, timeout_sec=args.timeout)
        overall_ok = overall_ok and bool(ov_rep.get("ok", True)) and bool(pool_rep.get("ok", True))
    if args.json:
        out = dict(rep)
        out["ok"] = overall_ok
        if stop_all_aux:
            out["overseers"] = ov_rep
            out["pool_workers"] = pool_rep
        _print_json(out)
        return 0 if overall_ok else 1
    for d in rep["daemons"]:
        if d["ok"]:
            tag = "STOPPED" if d["status"] == "stopped" else "ALREADY_STOPPED"
            stale_note = " (reaped stale record)" if d.get("reaped_stale") else ""
            pid_note = f" pid={d['pid']}" if d.get("pid") else ""
            print(f"  [{tag:15s}] {d['name']:12s}{pid_note}{stale_note}")
        else:
            print(f"  [STOP_FAILED    ] {d['name']:12s} {d.get('error', '')}", file=sys.stderr)
    if stop_all_aux and ov_rep is not None:
        for o in ov_rep.get("overseers") or []:
            st = str(o.get("status") or "").upper()
            pid_note = f" pid={o['pid']}" if o.get("pid") else ""
            err_note = f" {o['error']}" if o.get("error") else ""
            stream = sys.stdout if o.get("ok", True) else sys.stderr
            print(f"  [{st:15s}] overseer:{o.get('harness', '?')}{pid_note}{err_note}", file=stream)
    if stop_all_aux and pool_rep is not None:
        for w in pool_rep.get("workers") or []:
            st = str(w.get("status") or "").upper()
            pid_note = f" pid={w['pid']}" if w.get("pid") else ""
            err_note = f" {w['error']}" if w.get("error") else ""
            stream = sys.stdout if w.get("ok", True) else sys.stderr
            print(f"  [{st:15s}] pool:{w.get('pool')}/worker-{w.get('worker')}{pid_note}{err_note}", file=stream)
    return 0 if overall_ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lts-fleet",
        description="Self-improving, self-tuning Lean 4 solver-fleet orchestration engine for lefttosolve.com",
    )
    p.add_argument(
        "--config",
        action=_SingleConfigAction,
        default=None,
        help="Path to fleet.config.json (auto-discovered by default)",
    )
    p.add_argument("--version", action="version", version=f"lefttosolve-fleet {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # init
    p_init = sub.add_parser("init", help="Interactive setup wizard & workspace provisioner")
    p_init.add_argument("--handle", default="", help="GitHub handle")
    p_init.add_argument("--aggressiveness", choices=("quiet", "balanced", "max"), default="")
    p_init.add_argument("--workers", type=int, default=0)
    p_init.add_argument(
        "--submitters",
        type=_parse_submitters_arg,
        default=None,
        help=f"Background submitter count (1..{MAX_SUBMITTERS} or 'auto'; default: auto)",
    )
    p_init.add_argument("--harness", choices=VALID_HARNESSES, default="", help="Primary agent harness for default pool")
    p_init.add_argument("--model", default="", help="Model name for default worker pool")
    p_init.add_argument("--tier", choices=VALID_POOL_TIERS, default="", help="Target queue tier for default worker pool")
    p_init.add_argument("--mode", choices=("site", "pr"), default="", help="Submission mode (site or pr)")
    p_init.add_argument("--non-interactive", action="store_true")
    p_init.add_argument("--skip-clone", action="store_true")
    p_init.add_argument("--skip-cache", action="store_true")
    p_init.add_argument("--generate-ssh-key", action="store_true")

    # doctor
    p_doc = sub.add_parser("doctor", help="Preflight health check for OS, toolchain, repos, and config (offline by default)")
    p_doc.add_argument("--fix", action="store_true", help="Apply safe automatic workspace repairs while checking")
    p_doc.add_argument("--online", action="store_true", help="Opt in to live network checks (GitHub auth / backend reachability)")

    # repair
    p_rep = sub.add_parser("repair", help="Safely fix or clean up partial, interrupted, or broken workspace state")
    p_rep.add_argument("--dry-run", action="store_true", help="Report what would be fixed or cleaned without modifying files")
    p_rep.add_argument("--json", action="store_true")

    # prompts
    p_pr = sub.add_parser(
        "prompts",
        help="Generate ready-to-paste per-worker solver prompts, overseer.md, and overseer-<harness>.md",
    )
    p_pr.add_argument("--out-dir", default="", help="Override output directory (default: prompts/ready/)")
    p_pr.add_argument(
        "--refresh-assets",
        action="store_true",
        help="Refresh bundled prompts/, docs/, and extras/ in the workspace before generating prompts",
    )
    p_pr.add_argument("--json", action="store_true")

    # up / down (detached daemon lifecycle)
    p_up = sub.add_parser("up", help="Start background refresher, hygiene & submitter daemon(s) in detached mode")
    p_up.add_argument("--detach", action="store_true", help="Run detached in background (default behavior)")
    p_up.add_argument("--only", choices=("all", "refresher", "submitter", "hygiene", "mcp"), default="all")
    p_up.add_argument("--status", action="store_true", help="Inspect managed daemon status without starting")
    p_up.add_argument("--json", action="store_true")

    p_dn = sub.add_parser(
        "down",
        help="Stop managed core background daemon(s) (pass --all to also stop CLI overseers and pool workers)",
    )
    p_dn.add_argument("--only", choices=("all", "refresher", "submitter", "hygiene", "mcp"), default="all")
    p_dn.add_argument(
        "--all",
        action="store_true",
        help="Also stop running CLI overseers and CLI solver pool workers (pool_*.json)",
    )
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
    p_disc.add_argument("--mode", choices=("auto", "tree", "root", "both", "all", "rescue"), default="tree")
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
    p_cl.add_argument("--breaks-at", default="", help="Optional exact lemma/step where the attempt stalled")
    p_cl.add_argument("--salvage", default="", help="Optional verified partial facts or helper names worth reusing")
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
    p_rel.add_argument("--breaks-at", default="", help="Optional exact lemma/step where the attempt stalled")
    p_rel.add_argument("--salvage", default="", help="Optional verified partial facts or helper names worth reusing")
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
    p_inl.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_INLINED_BYTES, help=f"Max assembled byte size (default: {DEFAULT_MAX_INLINED_BYTES})")
    p_inl.add_argument("--required-import", default="", help="Optional required import pinned to line 1")
    p_inl.add_argument("--json", action="store_true")

    # audit-statement
    p_aud = sub.add_parser("audit-statement", help="Zero-cost pre-flight static formalization audit on a Lean statement file")
    p_aud.add_argument("problem_id", help="Problem ID (selects family-calibrated risk threshold)")
    p_aud.add_argument("file_path", help="Path to the .lean statement file")
    p_aud.add_argument("--metadata", default="", help="Optional path to a JSON metadata file for statement checks")
    p_aud.add_argument("--json", action="store_true")

    # rescue
    p_rsc = sub.add_parser("rescue", help="Inspect, resolve, or prune partial-work rescue bundles in claims/rescue/")
    rsc_sub = p_rsc.add_subparsers(dest="action", required=True)

    p_rsc_ls = rsc_sub.add_parser("list", help="List rescue bundles in claims/rescue/")
    p_rsc_ls.add_argument("target", nargs="?", default="", help=argparse.SUPPRESS)
    p_rsc_ls.add_argument("--include-claimed", action="store_true", help="Include claimed bundles in list")
    p_rsc_ls.add_argument("--include-closed", action="store_true", help="Include solved/abandoned bundles in list")
    p_rsc_ls.add_argument("--all", action="store_true", help="Include claimed and closed bundles in list")
    p_rsc_ls.add_argument("--json", action="store_true")

    p_rsc_sh = rsc_sub.add_parser("show", help="Inspect a single rescue bundle")
    p_rsc_sh.add_argument("target", nargs="?", default="", help="Optional positional problem ID (shorthand for --problem)")
    p_rsc_sh.add_argument("--problem", default="", help="Problem ID (required for show)")
    p_rsc_sh.add_argument("--json", action="store_true")

    p_rsc_rs = rsc_sub.add_parser("resolve", help="Resolve a rescue bundle as solved or abandoned")
    p_rsc_rs.add_argument("target", nargs="?", default="", help="Optional positional problem ID (shorthand for --problem)")
    p_rsc_rs.add_argument("--problem", default="", help="Problem ID (required for resolve)")
    p_rsc_rs.add_argument("--status", choices=("solved", "abandoned"), default="solved", help="Resolution status (default: solved)")
    p_rsc_rs.add_argument("--worker", default="", help="Optional worker ID attributing resolution")
    p_rsc_rs.add_argument("--force", action="store_true", help="Force resolve across active claims/locks")
    p_rsc_rs.add_argument("--json", action="store_true")

    p_rsc_pr = rsc_sub.add_parser("prune", help="Prune stale rescue bundles older than --hours")
    p_rsc_pr.add_argument("target", nargs="?", default="", help=argparse.SUPPRESS)
    p_rsc_pr.add_argument(
        "--hours",
        type=float,
        default=_DEFAULT_RESCUE_PRUNE_HOURS,
        help=f"Max age in hours for prune (default: {_DEFAULT_RESCUE_PRUNE_HOURS})",
    )
    p_rsc_pr.add_argument("--dry-run", action="store_true", help="Preview stale rescues that would be pruned without deleting files")
    p_rsc_pr.add_argument("--defect-only", action="store_true", help="Only prune rescue bundles with a verified objective defect")
    p_rsc_pr.add_argument("--force", action="store_true", help="Allow prune with --hours < 1.0")
    p_rsc_pr.add_argument("--json", action="store_true")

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
    p_sub.add_argument(
        "--flush-only",
        action="store_true",
        help="Flush existing batch queue/sending rows without claiming new handoffs, then exit",
    )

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
    p_mcp = sub.add_parser("mcp", help="Run the shared lefttosolve-fleet JSON-RPC 2.0 MCP server (stdio or loopback HTTP)")
    p_mcp.add_argument("--transport", choices=("stdio", "http"), default="stdio", help="MCP transport mode (default: stdio)")
    p_mcp.add_argument("--host", default="127.0.0.1", help="Loopback host for HTTP transport (default: 127.0.0.1)")
    p_mcp.add_argument("--port", type=int, default=8766, help="Loopback port for HTTP transport (default: 8766)")
    p_mcp.add_argument(
        "--token",
        default="",
        help="Optional X-LTS-Token secret for HTTP transport (prefer LTS_MCP_TOKEN or --token-file to avoid argv exposure)",
    )
    p_mcp.add_argument(
        "--token-file",
        default="",
        help="Read MCP HTTP auth token from a file (takes priority over LTS_MCP_TOKEN and --token)",
    )
    p_mcp.add_argument(
        "--role",
        choices=("all", "solver", "overseer"),
        default="all",
        help="MCP tool scope: 'solver' (allowlisted solver + read-only tools with sub-action guards), 'overseer'/'all' (full toolset; default: all)",
    )
    p_mcp.add_argument(
        "--shared-roles",
        action="store_true",
        help="Serve dual role-isolated HTTP endpoints (/mcp/solver and /mcp/overseer) with distinct tokens",
    )
    p_mcp.add_argument(
        "--endpoint-file",
        default="",
        help="Write bound loopback HTTP URLs and per-role tokens atomically to this private JSON file",
    )
    p_mcp.add_argument(
        "--resume-endpoint-file",
        default="",
        help="Attempt to reuse port and per-role tokens from a dead server's endpoint JSON file",
    )
    p_mcp.add_argument(
        "--daemon-name",
        default="",
        help="Managed daemon name for polling claims/daemons/<name>.stop on shutdown",
    )

    # compile-worker server
    p_cw = sub.add_parser("compile-worker", help="Run persistent HTTP+JSON remote Lean compile worker daemon")
    p_cw.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_cw.add_argument(
        "--port",
        type=int,
        default=DEFAULT_COMPILE_WORKER_PORT,
        help=f"Bind port (default: {DEFAULT_COMPILE_WORKER_PORT})",
    )
    p_cw.add_argument(
        "--token",
        default=None,
        help="Shared X-LTS-Worker-Token secret (prefer --token-file, --token-stdin, or LTS_WORKER_TOKEN to avoid argv exposure)",
    )
    p_cw.add_argument(
        "--token-file",
        default="",
        help="Read X-LTS-Worker-Token secret from a file (highest priority)",
    )
    p_cw.add_argument(
        "--token-stdin",
        action="store_true",
        help="Read X-LTS-Worker-Token secret as a single line from stdin",
    )
    p_cw.add_argument("--node-id", default=None, help="Optional worker node identifier")
    p_cw.add_argument("--fc-dir", default=None, help="Override formal-conjectures checkout directory")
    p_cw.add_argument("--oma-dir", default=None, help="Override open-math-agents checkout directory")
    p_cw.add_argument("--max-slots", type=int, default=None, help="Override concurrent compile slot cap")
    p_cw.add_argument("--lean-threads", type=int, default=None, help="Override per-compile Lean thread count (-j)")
    p_cw.add_argument("--lean-memory-mb", type=int, default=None, help="Override per-compile Lean memory limit in MB (-M)")
    p_cw.add_argument("--verbose", action="store_true", help="Log HTTP worker requests to stderr")

    # node agent server (compile-worker + tmpfs + exec-search + LSP pool)
    p_nd = sub.add_parser("node", help="Run Armada compute node agent daemon (compile-worker + tmpfs/exec-search/LSP)")
    p_nd.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_nd.add_argument(
        "--port",
        type=int,
        default=DEFAULT_COMPILE_WORKER_PORT,
        help=f"Bind port (default: {DEFAULT_COMPILE_WORKER_PORT})",
    )
    p_nd.add_argument(
        "--token",
        default=None,
        help="Shared X-LTS-Worker-Token secret (prefer --token-file, --token-stdin, or LTS_WORKER_TOKEN)",
    )
    p_nd.add_argument("--token-file", default="", help="Read X-LTS-Worker-Token secret from a file")
    p_nd.add_argument("--token-stdin", action="store_true", help="Read X-LTS-Worker-Token secret from stdin")
    p_nd.add_argument("--node-id", default=None, help="Optional worker node identifier")
    p_nd.add_argument("--fc-dir", default=None, help="Override formal-conjectures checkout directory")
    p_nd.add_argument("--oma-dir", default=None, help="Override open-math-agents checkout directory")
    p_nd.add_argument("--max-slots", type=int, default=None, help="Override concurrent compile slot cap")
    p_nd.add_argument("--lean-threads", type=int, default=None, help="Override per-compile Lean thread count (-j)")
    p_nd.add_argument("--lean-memory-mb", type=int, default=None, help="Override per-compile Lean memory limit in MB (-M)")
    p_nd.add_argument("--verbose", action="store_true", help="Log HTTP node requests to stderr")
    p_nd_tmpfs = p_nd.add_mutually_exclusive_group()
    p_nd_tmpfs.add_argument("--tmpfs", dest="tmpfs", action="store_true", default=None, help="Enable tmpfs scratch slots")
    p_nd_tmpfs.add_argument("--no-tmpfs", dest="tmpfs", action="store_false", default=None, help="Disable tmpfs scratch slots")
    p_nd.add_argument("--tmpfs-min-free-gb", type=float, default=None, help="Minimum free GiB on /dev/shm for tmpfs slots")
    p_nd.add_argument("--enable-exec-search", action="store_true", help="CLI opt-in for sandboxed exec-search (double opt-in with config)")
    p_nd.add_argument("--allow-unsandboxed-search", action="store_true", help="Allow exec-search without OS sandbox (explicit opt-in)")
    p_nd.add_argument("--exec-max-ram-mb", type=int, default=None, help="Override exec-search RAM cap in MiB")
    p_nd.add_argument("--exec-max-sec", type=int, default=None, help="Override exec-search timeout cap in seconds")
    p_nd.add_argument("--lsp-pool", type=int, default=None, help="Number of Lean 4 LSP server slots (0 disables)")
    p_nd.add_argument("--lsp-min-free-gb", type=float, default=None, help="Minimum free GiB RAM required for LSP queries")

    # armada coordinator management
    p_arm = sub.add_parser("armada", help="Manage Armada coordinator, nodes, findings, and waves (multi-host enrollment is experimental)")
    arm_sub = p_arm.add_subparsers(dest="armada_action", required=True)
    p_arm_up = arm_sub.add_parser("up", help="Start the Armada coordinator HTTP server in the foreground")
    p_arm_up.add_argument("--host", default=None, help="Bind host (defaults to armada.listen_host)")
    p_arm_up.add_argument("--port", type=int, default=None, help=f"Bind port (defaults to armada.listen_port / {DEFAULT_ARMADA_PORT})")
    p_arm_up.add_argument("--token-file", default="", help="Read LTS_ARMADA_ADMIN_TOKEN from a file")
    p_arm_up.add_argument("--token-stdin", action="store_true", help="Read LTS_ARMADA_ADMIN_TOKEN from stdin")
    p_arm_up.add_argument("--foreground", action="store_true", help="Run coordinator in foreground (default and only mode)")
    p_arm_up.add_argument("--json", action="store_true")
    p_arm_dn = arm_sub.add_parser("down", help="Stop the running Armada coordinator process")
    p_arm_dn.add_argument("--json", action="store_true")
    p_arm_st = arm_sub.add_parser("status", help="Show Armada coordinator topology and lease status")
    p_arm_st.add_argument("--json", action="store_true")
    p_arm_add = arm_sub.add_parser("add-node", help="[EXPERIMENTAL] Issue a one-time join code for a new Armada node")
    p_arm_add.add_argument("--node-id", required=True, help="Node identifier")
    p_arm_add.add_argument("--role", default="solver_host", help="Node role (default: solver_host)")
    p_arm_add.add_argument("--scopes", action="append", default=None, help="Token scope(s), comma-separated or repeatable")
    p_arm_add.add_argument("--ttl-sec", type=int, default=900, help="Join code TTL in seconds (default: 900)")
    p_arm_add.add_argument("--json", action="store_true")
    p_arm_rev = arm_sub.add_parser("revoke-node", help="Revoke an Armada node and release its active claims/leases")
    p_arm_rev.add_argument("--node-id", required=True, help="Node identifier to revoke")
    p_arm_rev.add_argument("--reason", default="", help="Optional revocation reason")
    p_arm_rev.add_argument("--json", action="store_true")
    p_arm_dr = arm_sub.add_parser("drain-node", help="Drain or resume an Armada node")
    p_arm_dr.add_argument("--node-id", required=True, help="Node identifier")
    p_arm_dr_grp = p_arm_dr.add_mutually_exclusive_group()
    p_arm_dr_grp.add_argument("--drain", action="store_true", help="Set node state to draining (default)")
    p_arm_dr_grp.add_argument("--resume", action="store_true", help="Return node state to online")
    p_arm_dr.add_argument("--json", action="store_true")
    p_arm_ls = arm_sub.add_parser("nodes", help="List registered Armada nodes")
    p_arm_ls.add_argument("--include-revoked", action="store_true", help="Include revoked nodes")
    p_arm_ls.add_argument("--json", action="store_true")
    p_arm_fd = arm_sub.add_parser("findings", help="List Armada findings")
    p_arm_fd.add_argument("--root-id", default="", help="Optional root_id filter")
    p_arm_fd.add_argument("--state", default="", help="Optional state filter (active|invalidated|reopened)")
    p_arm_fd.add_argument("--limit", type=int, default=200, help="Max findings to return (default: 200)")
    p_arm_fd.add_argument("--json", action="store_true")
    p_arm_wv = arm_sub.add_parser("waves", help="List Armada wave batches")
    p_arm_wv.add_argument("--root-id", default="", help="Optional root_id filter")
    p_arm_wv.add_argument("--stage", default="", help="Optional stage filter")
    p_arm_wv.add_argument("--json", action="store_true")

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
    p_har = sub.add_parser("harness", help="Detect installed agent harnesses and register the lefttosolve-fleet MCP server")
    har_sub = p_har.add_subparsers(dest="harness_action", required=True)

    p_hd = har_sub.add_parser("detect", help="Detect installed Tier-1 agent harnesses and MCP status")
    p_hd.add_argument("--json", action="store_true")

    p_hr = har_sub.add_parser("register", help="Register lefttosolve-fleet MCP server (via lts-fleet mcp) for a harness or --all configured harnesses")
    p_hr.add_argument("harness", nargs="?", default=None, help=f"Harness ID ({', '.join(VALID_HARNESSES)})")
    p_hr.add_argument("--all", action="store_true", help="Register every harness configured in fleet.config.json pools")
    p_hr.add_argument("--scope", choices=("workspace", "user"), default="workspace", help="Config scope (default: workspace)")
    p_hr.add_argument(
        "--role",
        choices=("", "all", "solver", "overseer"),
        default="",
        help="Optional MCP role scoping (default: unscoped/all)",
    )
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

    p_pm = pool_sub.add_parser("models", help="List locally discovered harness models and reasoning efforts")
    p_pm.add_argument("--harness", default="", help="Optional harness ID filter")
    p_pm.add_argument("--refresh", action="store_true", help="Bypass the 30s catalog cache")
    p_pm.add_argument("--json", action="store_true")

    p_pset = pool_sub.add_parser("set", help="Set a pool's model/effort and automatically restart affected running workers")
    p_pset.add_argument("--pool", required=True, help="Configured pool name")
    p_pset.add_argument("--model", default=None, help="Model ID (or 'default' for app default)")
    p_pset.add_argument("--effort", default=None, help="Reasoning effort (or 'default' for app default)")
    p_pset.add_argument("--no-restart", action="store_true", help="Save without restarting running workers/overseers")
    p_pset.add_argument("--json", action="store_true")

    # overseer
    p_ov = sub.add_parser(
        "overseer",
        help="Built-in active fleet overseer (up|down|status, audit, spot-check, race-check, nudge, check-config, ack-step-back, sys, bus)",
    )
    ov_sub = p_ov.add_subparsers(dest="action", required=True)

    p_ov_up = ov_sub.add_parser(
        "up",
        aliases=("start",),
        help="Start detached recurring CLI Overseer supervisor(s)",
    )
    p_ov_up.add_argument("--harness", default="", help="Optional harness ID filter")
    p_ov_up.add_argument("--interval", type=int, default=None, help="Audit interval in seconds (60..7200)")
    p_ov_up.add_argument("--dry-run", action="store_true", help="Preview launch plan without spawning processes")
    p_ov_up.add_argument("--json", action="store_true")

    p_ov_dn = ov_sub.add_parser(
        "down",
        aliases=("stop",),
        help="Stop verified running CLI Overseer supervisor(s)",
    )
    p_ov_dn.add_argument("--harness", default="", help="Optional harness ID filter")
    p_ov_dn.add_argument("--timeout", type=float, default=10.0, help="Graceful shutdown timeout in seconds (default: 10.0)")
    p_ov_dn.add_argument("--json", action="store_true")

    p_ov_st = ov_sub.add_parser("status", help="Inspect runtime status of configured harness Overseers")
    p_ov_st.add_argument("--harness", default="", help="Optional harness ID filter")
    p_ov_st.add_argument("--json", action="store_true")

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

    p_ov_cr = ov_sub.add_parser("step-back-critic", help="Run the stateless zero-tool Blind Step-Back Critic")
    p_ov_cr.add_argument("--force", action="store_true")
    p_ov_cr.add_argument("--dry-run", action="store_true")
    p_ov_cr.add_argument("--json", action="store_true")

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

    p_ov_strat = ov_sub.add_parser("strategy", help="Inspect or dynamically steer Overseer targeting strategy (claims/strategy.json)")
    strat_sub = p_ov_strat.add_subparsers(dest="strategy_action", required=True)

    p_st_sh = strat_sub.add_parser("show", help="Show active fleet targeting strategy")
    p_st_sh.add_argument("--json", action="store_true")

    p_st_rs = strat_sub.add_parser("reset", help="Reset targeting strategy to empirical defaults")
    p_st_rs.add_argument("--json", action="store_true")

    p_st_set = strat_sub.add_parser("set", help="Update fleet targeting strategy dynamically")
    p_st_set.add_argument("--primary-mode", choices=("tree", "root", "both"), default=None)
    p_st_set.add_argument("--max-depth", type=int, default=None)
    p_st_set.add_argument("--allow-deep-closers", choices=("true", "false"), default=None)
    p_st_set.add_argument("--deep-closer-max-open", type=int, default=None)
    p_st_set.add_argument("--deep-closer-max-depth", type=int, default=None)
    p_st_set.add_argument("--prefer-fast-wins", choices=("true", "false"), default=None)
    p_st_set.add_argument("--prefer-untouched-gems", choices=("true", "false"), default=None)
    p_st_set.add_argument("--avoid-h4-leftovers", choices=("true", "false"), default=None)
    p_st_set.add_argument("--include-rescues", choices=("true", "false"), default=None)
    p_st_set.add_argument("--boost-families", default=None, help="Comma-separated families to prioritize (empty clears)")
    p_st_set.add_argument("--suppress-families", default=None, help="Comma-separated families to demote (empty clears)")
    p_st_set.add_argument("--worker-override", action="append", default=None, help="Repeatable w:mode[:boost1,boost2]")
    p_st_set.add_argument("--clear-worker-overrides", action="store_true")
    p_st_set.add_argument("--rationale", default=None)
    p_st_set.add_argument("--json", action="store_true")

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

    p_reap = sub.add_parser("reap", help="Mine events, skips, races, results, and scratch patterns for optimizations")
    p_reap.add_argument("--json", action="store_true")
    p_reap.add_argument("--no-write", action="store_true", help="Do not update claims/telemetry_weights.json")
    p_reap.add_argument("--max-lines", type=int, default=20000, help="Max tail lines to read per log file")

    p_pack = sub.add_parser("cargo-pack", help="Inspect, check, or load the companion Cargo Pack")
    pack_sub = p_pack.add_subparsers(dest="action", required=True)
    p_pack_st = pack_sub.add_parser("status", help="Show installed/loaded Cargo Pack status")
    p_pack_st.add_argument("--json", action="store_true")
    p_pack_ck = pack_sub.add_parser("check", help="Check ordinarybob/lefttosolve-fleet-pack for updates")
    p_pack_ck.add_argument("--ref", default="", help="Optional specific pack tag/ref (default: latest release)")
    p_pack_ck.add_argument("--json", action="store_true")
    p_pack_sy = pack_sub.add_parser("load", help="Load, verify SHA-256, security-scan, and apply the Cargo Pack")
    p_pack_sy.add_argument("--ref", default="", help="Optional specific pack tag/ref (default: latest release)")
    p_pack_sy.add_argument("--force-docs", action="store_true", help="Overwrite locally customized LEAN4_PATTERNS.md / FLEET_SOP.md / ANTI_PATTERNS.md")
    p_pack_sy.add_argument("--json", action="store_true")

    # wedge
    p_wdg = sub.add_parser("wedge", help="Bounded 3-step Wedge Mode dossiers for gridlocked pools and stuck problems")
    wdg_sub = p_wdg.add_subparsers(dest="wedge_action", required=True)
    p_wdg_st = wdg_sub.add_parser("status", help="Show active wedge dossiers or a single problem dossier")
    p_wdg_st.add_argument("--problem", default="", help="Optional problem ID to inspect")
    p_wdg_st.add_argument("--json", action="store_true")
    p_wdg_det = wdg_sub.add_parser("detect", help="Detect automatic pool gridlock and nominated wedge targets")
    p_wdg_det.add_argument("--json", action="store_true")
    p_wdg_op = wdg_sub.add_parser("open", help="Open a wedge cycle and dispatch read-only recon lenses")
    p_wdg_op.add_argument("--problem", required=True, help="Target problem ID")
    p_wdg_op.add_argument("--trigger-kind", required=True, choices=("gridlock", "overseer_nomination"))
    p_wdg_op.add_argument("--triggered-by", required=True, help="Worker or overseer opening the dossier")
    p_wdg_op.add_argument("--workers", required=True, action="append", help="Worker IDs (comma-separated or repeatable)")
    p_wdg_op.add_argument("--reason", default="", help="Optional reason text")
    p_wdg_op.add_argument("--json", action="store_true")
    p_wdg_rc = wdg_sub.add_parser("recon", help="Submit a read-only Step B recon entry")
    p_wdg_rc.add_argument("--problem", required=True, help="Target problem ID")
    p_wdg_rc.add_argument("--worker", required=True, help="Submitting worker ID")
    p_wdg_rc.add_argument("--lens", required=True, choices=("empirical", "structural", "reformulation"))
    p_wdg_rc.add_argument("--entry-point", required=True, help="Entry point found during recon")
    p_wdg_rc.add_argument("--why-broke", "--why-prior-attempts-broke", dest="why_broke", required=True, help="Why prior attempts broke")
    p_wdg_rc.add_argument("--proposed-wedge", required=True, help="Single proposed wedge seam")
    p_wdg_rc.add_argument("--evidence", required=True, help="Supporting evidence")
    p_wdg_rc.add_argument("--cycle-id", default="", help="Optional explicit cycle ID")
    p_wdg_rc.add_argument("--json", action="store_true")
    p_wdg_sy = wdg_sub.add_parser("synthesize", help="Record Step C synthesis seams and exit-ramp briefs")
    p_wdg_sy.add_argument("--problem", required=True, help="Target problem ID")
    p_wdg_sy.add_argument("--overseer", required=True, help="Overseer ID")
    p_wdg_sy.add_argument("--seams-json", required=True, help="JSON list of 1-2 seam objects")
    p_wdg_sy.add_argument("--rationale", default="", help="Optional synthesis rationale")
    p_wdg_sy.add_argument("--cycle-id", default="", help="Optional explicit cycle ID")
    p_wdg_sy.add_argument("--json", action="store_true")
    p_wdg_out = wdg_sub.add_parser("outcome", help="Close an active wedge cycle with its terminal outcome")
    p_wdg_out.add_argument("--problem", required=True, help="Target problem ID")
    p_wdg_out.add_argument("--worker", required=True, help="Closing worker ID")
    p_wdg_out.add_argument("--status", required=True, choices=("compiled_helper", "accepted_reduction", "new_barrier"))
    p_wdg_out.add_argument("--summary", required=True, help="Outcome summary")
    p_wdg_out.add_argument("--artifact", default="", help="Optional artifact path/identifier")
    p_wdg_out.add_argument("--breaks-at", default="", help="Optional barrier location")
    p_wdg_out.add_argument("--salvage", default="", help="Optional salvage note")
    p_wdg_out.add_argument("--cycle-id", default="", help="Optional explicit cycle ID")
    p_wdg_out.add_argument("--json", action="store_true")

    # profile
    p_prof = sub.add_parser("profile", help="Manage local profile priority helpers")
    prof_sub = p_prof.add_subparsers(dest="profile_action", required=True)
    p_imp = prof_sub.add_parser("import-held", help="Import held problem/reduction IDs (JSON, text, or HTML) into claims/held_priority.json")
    p_imp.add_argument("file", help="Path to exported JSON, text, or saved HTML file")
    p_imp.add_argument("--json", action="store_true")

    # safety-triggers
    p_st = sub.add_parser("safety-triggers", help="Inspect exact-scoped API safety triggers or export safe metadata")
    st_sub = p_st.add_subparsers(dest="st_action", required=True)
    p_st_ls = st_sub.add_parser("list", help="List active merged safety-trigger rules")
    p_st_ls.add_argument("--json", action="store_true")
    p_st_ex = st_sub.add_parser("export-metadata", help="Export safe 8-key local safety-trigger metadata")
    p_st_ex.add_argument("--json", action="store_true")

    # maintainer pack review/aggregate
    p_maint = sub.add_parser("pack", help="Maintainer tools to review and aggregate Cargo Pack issue submissions")
    maint_sub = p_maint.add_subparsers(dest="pack_action", required=True)
    p_maint_rev = maint_sub.add_parser("review", help="Fetch and run deterministic security/soundness review on a GitHub issue")
    p_maint_rev.add_argument("--issue", type=int, required=True, help="GitHub issue number")
    p_maint_rev.add_argument("--repo", default="", help="GitHub repository slug (defaults to PACK_REPO)")
    p_maint_rev.add_argument("--gh-bin", default="gh", help="Path to GitHub CLI executable")
    p_maint_rev.add_argument("--json", action="store_true")
    p_maint_agg = maint_sub.add_parser("aggregate", help="Fold approved issue bundles JSON into a local pack directory")
    p_maint_agg.add_argument("--pack-dir", required=True, help="Path to local pack repository checkout")
    p_maint_agg.add_argument("--issues-json", required=True, help="Path to JSON file containing a list of issue dicts")
    p_maint_agg.add_argument("--dry-run", action="store_true", help="Validate and report changes without writing files")
    p_maint_agg.add_argument("--json", action="store_true")

    p_dev = sub.add_parser("dev-health", help="Inspect automated runtime anomalies, stuck refreshes, errors, and timings")
    p_dev.add_argument("--json", action="store_true")
    p_dev.add_argument("--hours", type=float, default=6.0, help="Lookback window in hours (default: 6)")
    p_dev.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as errors")

    # ui (local web GUI & graphical setup wizard)
    p_ui = sub.add_parser("ui", help="Launch the local desktop GUI, setup wizard, and fleet monitor (127.0.0.1)")
    p_ui.add_argument(
        "--config",
        dest="ui_config",
        action=_SingleConfigAction,
        default=None,
        help="Path to fleet.config.json (auto-discovered by default)",
    )
    p_ui.add_argument("--version", action="version", version=f"lefttosolve-fleet {__version__}")
    p_ui.add_argument("--workspace", default=None, help="Workspace directory containing (or to receive) fleet.config.json")
    p_ui.add_argument(
        "--default-workspace",
        default=None,
        help="Fallback workspace directory used only when --config, --workspace, LTS_FLEET_CONFIG, and ancestor discovery are absent",
    )
    p_ui.add_argument("--host", default="127.0.0.1", help="Loopback host to bind (default: 127.0.0.1)")
    p_ui.add_argument("--port", type=int, default=0, help="Loopback port (default: 0 = auto-select free port)")
    p_ui.add_argument("--no-browser", action="store_true", help="Do not auto-open browser/app window")
    p_ui.add_argument("--browser", action="store_true", help="Open in a normal browser tab instead of app window mode")
    p_ui.add_argument("--no-tray", action="store_true", help="Disable the Windows system tray icon")
    p_ui.add_argument(
        "--allow-multiple",
        action="store_true",
        help="Allow starting another GUI server for an already-managed workspace",
    )
    p_ui.add_argument("--verbose", action="store_true", help="Log HTTP requests to stderr")

    return p


def _validate_explicit_path_flag(flag_name: str, raw: str | None) -> str:
    if raw is None:
        return ""
    if "\x00" in raw:
        raise ValueError(f"Invalid {flag_name} path containing NUL byte.")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError(f"{flag_name} path cannot be empty.")
    return cleaned


def _resolve_ui_config_path(args: argparse.Namespace) -> Path:
    """Resolve `fleet.config.json` for `ui` with explicit flags > env > ancestor discovery > --default-workspace > CWD."""
    top_cfg_raw = getattr(args, "config", None)
    ui_cfg_raw = getattr(args, "ui_config", None)
    if top_cfg_raw is not None and ui_cfg_raw is not None:
        raise ValueError("Duplicate --config option is not allowed.")

    explicit_cfg = _validate_explicit_path_flag(
        "--config",
        top_cfg_raw if top_cfg_raw is not None else ui_cfg_raw,
    )
    workspace_arg = _validate_explicit_path_flag("--workspace", getattr(args, "workspace", None))
    default_ws = _validate_explicit_path_flag(
        "--default-workspace", getattr(args, "default_workspace", None)
    )

    if explicit_cfg and workspace_arg:
        raise ValueError("Cannot specify both --config and --workspace.")

    if workspace_arg:
        ws_p = Path(workspace_arg).expanduser().resolve()
        if ws_p.is_file():
            if ws_p.name != "fleet.config.json":
                raise ValueError(
                    f"--workspace must be a directory or a fleet.config.json file, got file: {ws_p}"
                )
            return ws_p
        if ws_p.exists() and not ws_p.is_dir():
            raise ValueError(f"--workspace must be a directory or a fleet.config.json file: {ws_p}")
        if not ws_p.exists() and ws_p.name == "fleet.config.json":
            return ws_p
        return ws_p / "fleet.config.json"

    if explicit_cfg:
        cfg_p = Path(explicit_cfg).expanduser().resolve()
        if cfg_p.exists() and cfg_p.is_dir():
            raise ValueError(f"--config must be a file path, not a directory: {cfg_p}")
        return cfg_p

    if os.environ.get("LTS_FLEET_CONFIG", "").strip():
        resolved_env = find_config_path()
        if resolved_env.exists() and resolved_env.is_dir():
            raise ValueError(f"LTS_FLEET_CONFIG must be a file path, not a directory: {resolved_env}")
        return resolved_env

    cwd = Path.cwd().resolve()
    for candidate in (cwd, *cwd.parents):
        cand_file = candidate / "fleet.config.json"
        if cand_file.is_file():
            return cand_file

    if default_ws:
        return Path(default_ws).expanduser().resolve() / "fleet.config.json"

    return cwd / "fleet.config.json"


def _validate_explicit_config_path(raw_cfg: str | None, *, require_exists: bool) -> Path | None:
    if raw_cfg is None:
        return None
    cleaned = _validate_explicit_path_flag("--config", raw_cfg)
    cfg_p = Path(cleaned).expanduser().resolve()
    if cfg_p.exists() and cfg_p.is_dir():
        raise ValueError(f"--config must be a file path, not a directory: {cfg_p}")
    if require_exists and not cfg_p.is_file():
        raise ValueError(f"Config file not found: {cfg_p}")
    return cfg_p


def _is_gui_argv(raw_argv: list[str]) -> bool:
    skip_next = False
    for tok in raw_argv:
        if skip_next:
            skip_next = False
            continue
        if tok == "--config":
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        return tok == "ui"
    return False


def _is_truthy_env(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() not in ("", "0", "false", "no", "off")


def _append_gui_error_log(text: str) -> Path | None:
    """Append fatal GUI startup diagnostics to gui.log under %LOCALAPPDATA% (or tempdir fallback)."""
    candidates: list[Path] = []
    local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
    if local_appdata:
        candidates.append(Path(local_appdata) / "LeftToSolve-Fleet" / "gui.log")
    tmp_dir = Path(tempfile.gettempdir())
    candidates.append(tmp_dir / "LeftToSolve-Fleet" / "gui.log")
    candidates.append(tmp_dir / "gui.log")
    entry = f"\n[{utc_now_iso()}] {text.rstrip()}\n"
    raw_entry = entry.encode("utf-8", errors="replace")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    for cand in candidates:
        try:
            if is_link_or_junction(cand.parent) or is_link_or_junction(cand):
                continue
            cand.parent.mkdir(parents=True, exist_ok=True)
            if is_link_or_junction(cand.parent) or is_link_or_junction(cand):
                continue
            try:
                if cand.is_file() and cand.stat().st_size > 2 * 1024 * 1024:
                    backup = cand.with_name(cand.name + ".1")
                    if not is_link_or_junction(backup):
                        os.replace(cand, backup)
            except OSError:
                pass
            fd = os.open(str(cand), flags, 0o600)
            try:
                os.write(fd, raw_entry)
            finally:
                os.close(fd)
            return cand
        except OSError:
            continue
    return None


def _show_gui_error_dialog(message: str, *, log_path: Path | None = None) -> None:
    """Show a Win32 MessageBoxW error dialog when running on Windows unless disabled."""
    if sys.platform != "win32" or _is_truthy_env("LTS_NO_GUI_DIALOG"):
        return
    body = message.strip()
    if log_path is not None:
        body = f"{body}\n\nDetails were logged to:\n{log_path}"
    if len(body) > 2000:
        body = body[:1997] + "..."
    try:
        import ctypes

        mb_ok = 0x0
        mb_icon_error = 0x10
        ctypes.windll.user32.MessageBoxW(None, body, "LeftToSolve Fleet", mb_ok | mb_icon_error)
    except Exception:
        pass


def _report_fatal_gui_error(message: str, *, exc_tb: str = "", show_dialog: bool = True) -> None:
    """Report fatal GUI startup errors to stderr, or to gui.log + Win32 dialog under pythonw.exe."""
    if sys.stderr is None:
        full = f"{message}\n{exc_tb.rstrip()}" if exc_tb else message
        log_path = _append_gui_error_log(full)
        if show_dialog:
            _show_gui_error_dialog(message, log_path=log_path)
    else:
        print(f"ERROR: {message}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    for _stream in (sys.stdout, sys.stderr):
        if _stream is not None:
            _reconf = getattr(_stream, "reconfigure", None)
            if callable(_reconf):
                try:
                    _reconf(encoding="utf-8", errors="replace")
                except (AttributeError, ValueError, OSError):
                    pass
    ensure_portable_path_in_env(include_runtime=True)
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    is_gui_launch = _is_gui_argv(raw_argv)
    stdout_missing = sys.stdout is None
    stderr_missing = sys.stderr is None
    exit_logged = False
    args: argparse.Namespace | None = None
    try:
        parser = build_parser()
        out_buf: io.StringIO | None = io.StringIO() if stdout_missing else None
        err_buf: io.StringIO | None = io.StringIO() if stderr_missing else None
        parse_out_ctx: contextlib.AbstractContextManager[Any] = (
            contextlib.redirect_stdout(out_buf) if out_buf is not None else contextlib.nullcontext()
        )
        parse_ctx: contextlib.AbstractContextManager[Any] = (
            contextlib.redirect_stderr(err_buf) if err_buf is not None else contextlib.nullcontext()
        )
        try:
            with parse_out_ctx, parse_ctx:
                args = parser.parse_args(argv)
        except SystemExit as exc:
            if stderr_missing or stdout_missing:
                code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
                detail = (err_buf.getvalue() if err_buf is not None else "").strip()
                out_detail = (out_buf.getvalue() if out_buf is not None else "").strip()
                if stderr_missing and (code != 0 or detail):
                    msg = detail or out_detail or (
                        str(exc.code) if isinstance(exc.code, str) else f"Exited with status {exc.code!r}."
                    )
                    log_path = _append_gui_error_log(f"FATAL (exit {code}): {msg}")
                    if is_gui_launch and code != 0:
                        _show_gui_error_dialog(msg, log_path=log_path)
                exit_logged = True
            raise
        if args.command == "ui":
            is_gui_launch = True
        allow_corrupt = (
            args.command in (
                "init",
                "doctor",
                "repair",
                "ui",
                "down",
                "pause",
                "unblock",
                "inline",
                "audit-statement",
                "pack",
            )
            or (args.command == "armada" and getattr(args, "armada_action", "") == "down")
            or (args.command == "pool" and getattr(args, "pool_action", "") == "down")
            or (args.command == "overseer" and getattr(args, "action", "") in ("down", "stop"))
            or (args.command == "overseer" and getattr(args, "action", "") == "check-config")
        )
        cfg_arg: str | Path | None = args.config
        if args.command == "ui":
            try:
                cfg_arg = _resolve_ui_config_path(args)
            except (ValueError, OSError) as exc:
                _report_fatal_gui_error(str(exc), exc_tb=traceback.format_exc(), show_dialog=True)
                return 2
        elif args.config is not None:
            try:
                cfg_arg = _validate_explicit_config_path(
                    args.config,
                    require_exists=(args.command != "init"),
                )
            except (ValueError, OSError) as exc:
                _report_fatal_gui_error(str(exc), exc_tb=traceback.format_exc(), show_dialog=is_gui_launch)
                return 2
        cfg: FleetConfig | None = None
        if args.command == "init":
            resolved_cfg_path = find_config_path(cfg_arg)
            if resolved_cfg_path.is_file() and not is_link_or_junction(resolved_cfg_path):
                try:
                    raw_bytes = resolved_cfg_path.read_bytes()
                    parsed_raw = json.loads(
                        raw_bytes.decode("utf-8-sig"),
                        parse_constant=reject_json_constant,
                    )
                except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
                    parsed_raw = None
                if isinstance(parsed_raw, dict) and is_v1_config_dict(parsed_raw):
                    bak_v1 = resolved_cfg_path.with_name(f"{resolved_cfg_path.name}.v1.bak")
                    if is_link_or_junction(bak_v1):
                        print(
                            f"ERROR: Refusing symlink/junction legacy v1 backup path: {bak_v1}",
                            file=sys.stderr,
                        )
                        return 2
                    try:
                        migrated = migrate_v1_config_dict(parsed_raw)
                    except (ValueError, TypeError, OverflowError) as exc:
                        print(
                            f"ERROR: Could not migrate legacy v1 config {resolved_cfg_path}: {exc}.",
                            file=sys.stderr,
                        )
                        return 2
                    cfg = FleetConfig(migrated, resolved_cfg_path)
                    print(
                        f"[info] Detected legacy v1 {resolved_cfg_path.name}; "
                        f"migration to schema_version 2 pending save (raw backup: {bak_v1.name}).",
                        file=sys.stderr,
                    )

        if cfg is None:
            try:
                cfg = FleetConfig.load(explicit_path=cfg_arg, allow_corrupt=allow_corrupt)
            except ValueError as exc:
                _report_fatal_gui_error(str(exc), exc_tb=traceback.format_exc(), show_dialog=is_gui_launch)
                return 2
        if cfg.load_error:
            if stderr_missing:
                _append_gui_error_log(f"WARN: {cfg.load_error}")
            else:
                print(f"[warn] {cfg.load_error}", file=sys.stderr)

        if args.command == "init":
            return _cmd_init(cfg, args)
        if args.command == "doctor":
            fix_mode = bool(getattr(args, "fix", False))
            online_mode = bool(getattr(args, "online", False))
            rep = collect_doctor_report(
                cfg,
                auto_heal=fix_mode,
                allow_network=online_mode,
            )
            h = rep["host"]
            b = rep["budget"]
            net_mode = "online" if online_mode else "offline"
            print(f"=== LeftToSolve Fleet Doctor ({net_mode}) ===")
            print(
                f"Host: {h['platform']} | {h['logical_cpus']} logical CPUs | "
                f"RAM {h['avail_ram_gb']:.1f} / {h['total_ram_gb']:.1f} GiB free ({h['ram_used_pct']}% used)"
            )
            print(
                f"Aggressiveness: '{b['aggressiveness']}' -> max_concurrent_compiles={b['max_concurrent_compiles']}, "
                f"lean -j {b['lean_threads']} -M {b['lean_memory_mb']}, ram_reserve={b['ram_reserve_gb']} GiB, "
                f"recommended_workers={b['recommended_workers']}, submitters={rep['submitter_count']}"
            )
            tag_map = {"ok": "OK", "warn": "WARN", "err": "ERR"}
            for chk in rep["checks"]:
                tag = tag_map.get(chk["status"], "INFO")
                bracket = f"[{tag}]"
                msg = chk["message"]
                print(f"  {bracket:<6s} {msg}")
                hint = (chk.get("hint") or "").strip()
                if hint and hint not in msg:
                    print(f"    hint: {hint}")
            print(f"\nDoctor summary: {rep['errors']} error(s), {rep['warnings']} warning(s).")
            return 1 if rep["errors"] > 0 else 0
        if args.command == "repair":
            rep = recover_interrupted_workspace(
                cfg,
                repair_corrupt_config=True,
                include_broken_repos=True,
                dry_run=bool(args.dry_run),
            )
            if args.json:
                _print_json(rep)
                return 0 if rep.get("ok") else 1
            if rep.get("skipped"):
                print(f"Skipped repair ({rep.get('reason')}).")
                return 0
            label = "Would fix" if args.dry_run else "Fixed"
            cl_label = "Would clean" if args.dry_run else "Cleaned"
            for item in rep.get("fixed") or []:
                print(f"  [{label}] {item}")
            for item in rep.get("cleaned") or []:
                print(f"  [{cl_label}] {item}")
            for item in rep.get("manual_review") or []:
                print(f"  [Manual review] {item}")
            for item in rep.get("errors") or []:
                print(f"  [ERROR] {item}", file=sys.stderr)
            if not (rep.get("fixed") or rep.get("cleaned") or rep.get("manual_review") or rep.get("errors")):
                print("Workspace is clean — no interrupted or broken artifacts found.")
            return 0 if rep.get("ok") else 1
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
            with _foreground_sigterm_guard():
                return stage_target(
                    cfg,
                    args.worker,
                    args.target,
                    compile_oleans=not args.no_compile,
                    fetch_brief=not args.no_brief,
                    acquire_lease=args.lease,
                )
        if args.command == "compile":
            if args.max_heartbeats < 0:
                print(f"ERROR: --max-heartbeats must be >= 0 (got {args.max_heartbeats}).", file=sys.stderr)
                return 2
            with _foreground_sigterm_guard():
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
            with _foreground_sigterm_guard():
                return run_atomic_submit(cfg, args.worker, args.items, verify_only=args.verify_only)
        if args.command == "submitter":
            if args.poll_sec < 1 or args.poll_sec > 3600:
                print(f"ERROR: --poll-sec must be between 1 and 3600 (got {args.poll_sec}).", file=sys.stderr)
                return 2
            if args.flush_min is not None and (args.flush_min < 1 or args.flush_min > 100):
                print(f"ERROR: --flush-min must be between 1 and 100 (got {args.flush_min}).", file=sys.stderr)
                return 2
            if args.flush_idle is not None and (args.flush_idle < 1 or args.flush_idle > 3600):
                print(f"ERROR: --flush-idle must be between 1 and 3600 (got {args.flush_idle}).", file=sys.stderr)
                return 2
            return run_submitter_daemon(
                cfg,
                sub_name=args.name,
                poll_sec=args.poll_sec,
                flush_min=args.flush_min,
                flush_idle=args.flush_idle,
                once=args.once,
                flush_only=bool(getattr(args, "flush_only", False)),
            )
        if args.command == "refresher":
            return _cmd_refresher(cfg, args)
        if args.command == "hygiene":
            return _cmd_hygiene(cfg, args)
        if args.command == "mcp":
            return _cmd_mcp(cfg, args)
        if args.command == "compile-worker":
            return _cmd_compile_worker(cfg, args)
        if args.command == "node":
            return _cmd_node(cfg, args)
        if args.command == "armada":
            return _cmd_armada(cfg, args)
        if args.command == "pack":
            return _cmd_pack(args)
        if args.command == "wedge":
            return _cmd_wedge(cfg, args)
        if args.command == "profile":
            return _cmd_profile(cfg, args)
        if args.command == "safety-triggers":
            return _cmd_safety_triggers(cfg, args)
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
            still_active: list[str] = []
            proj_still_active = not args.project and cfg.paths.project_paused_flag.is_file()
            if proj_still_active:
                still_active.append(
                    "PROJECT_PAUSED.flag is still active (use `lts-fleet resume --project` to clear)"
                )
            if cfg.paths.blocked_external_flag.is_file():
                still_active.append(
                    "BLOCKED_EXTERNAL.flag is still active (use `lts-fleet unblock` to clear)"
                )
            if still_active:
                label = "RESUMED_LOCAL" if proj_still_active else "RESUMED"
                print(
                    f"{label}: removed {rem or ['(none)']}, WARNING: {'; '.join(still_active)}."
                )
            else:
                print(f"RESUMED: removed {rem or ['(none)']}")
            return 0
        if args.command == "status":
            args.action = "audit"
            return _cmd_overseer(cfg, args)
        if args.command == "reap":
            from .reaper import reap_fleet_telemetry

            rep = reap_fleet_telemetry(
                cfg,
                write_weights=not bool(args.no_write),
                max_lines=max(100, int(args.max_lines)),
            )
            if args.json:
                _print_json(rep)
                return 0
            tot = rep["totals"]
            print(
                f"Reaped telemetry: {tot['submit_ok']} ok, {tot['skips']} skips, "
                f"{tot['raced']} raced, {tot['submit_fail']} submit fails "
                f"(scanned {tot['events_scanned']} events, {tot['results_scanned']} results)."
            )
            fstats = rep["family_stats"]
            if fstats:
                top_fams = sorted(
                    fstats.items(),
                    key=lambda kv: (-(kv[1]["ok"] + kv[1]["skip"]), kv[0]),
                )[:12]
                print("Family performance (ok/skip, smoothed rate, discovery score adj):")
                for fname, st in top_fams:
                    print(
                        f"  {fname:16s} | ok={st['ok']:4d} skip={st['skip']:4d} raced={st['raced']:4d} "
                        f"| rate={st['smoothed_solve_rate']*100:4.1f}% | adj={st['adjustment']:+.2f}"
                    )
            clusters = rep["failure_clusters"]
            if clusters:
                print("Top failure clusters:")
                for cl in clusters[:10]:
                    print(f"  {cl['category']:24s} | {cl['count']:4d}")
            sysc = rep["systematization_candidates"]
            if sysc:
                print("Systematization candidates (count >= 3, not yet fixed at Rung 3/4):")
                for sc in sysc[:8]:
                    print(f"  - {sc['category']} ({sc['count']})")
            sch = rep["scratch_harvest_candidates"]
            if sch:
                print("Reusable scratch harvest candidates:")
                for item in sch[:8]:
                    print(
                        f"  - {item['pattern']} ({item['lang']}): "
                        f"{item['files']} files across {item['worker_count']} worker(s)"
                    )
            if not args.no_write:
                print(f"Updated {cfg.paths.claims_dir / 'telemetry_weights.json'}")
            return 0
        if args.command == "cargo-pack":
            from .cargo_pack import check_cargo_pack_update, get_cargo_pack_status, load_cargo_pack

            ws_root = cfg.paths.root
            if args.action == "status":
                st = get_cargo_pack_status(ws_root)
                if args.json:
                    _print_json(st)
                    return 0
                ver_lbl = f"v{st['pack_version']}" if st.get("pack_version") else "none"
                src_lbl = st.get("source") or "builtin"
                ref_lbl = f" ({st['ref']})" if st.get("ref") else ""
                print(f"Cargo Pack: {ver_lbl}{ref_lbl} [{src_lbl}] from {st['repo']}")
                if st.get("synced_utc"):
                    print(f"  Last loaded: {st['synced_utc']} ({st.get('files_verified', 0)} verified files)")
                if st.get("rules_loaded"):
                    print(f"  Rules loaded: {', '.join(st['rules_loaded'])}")
                if st.get("migrated_docs"):
                    print(f"  Migrated local docs: {', '.join(st['migrated_docs'])} (saved under docs/LOCAL_*.md)")
                if st.get("has_customized_docs"):
                    print("  Note: Non-regular doc paths were left unchanged during the last load.")
                return 0
            if args.action == "check":
                try:
                    res = check_cargo_pack_update(ws_root, ref=str(args.ref or ""))
                except Exception as exc:
                    if args.json:
                        _print_json({"ok": False, "error": str(exc)})
                    else:
                        print(f"Cargo Pack check failed: {exc}", file=sys.stderr)
                    return 1
                if args.json:
                    _print_json(res)
                    return 0
                inst = f"v{res['installed_version']}" if res.get("installed_version") else "none"
                latest = f"v{res['latest_version']}"
                if not res.get("compatible"):
                    print(
                        f"Update {latest} requires LeftToSolve Fleet >= v{res['min_fleet_version']} "
                        f"(installed: v{res['fleet_version']})."
                    )
                elif res.get("update_available"):
                    print(f"Update available: {inst} -> {latest} ({res['latest_ref']}). Run `lts-fleet cargo-pack load` to apply.")
                else:
                    print(f"Cargo Pack is up to date ({latest}, source: {res['installed_source']}).")
                return 0
            if args.action == "load":
                try:
                    res = load_cargo_pack(
                        ws_root,
                        ref=str(args.ref or ""),
                        force_docs=bool(args.force_docs),
                    )
                except Exception as exc:
                    if args.json:
                        _print_json({"ok": False, "error": str(exc)})
                    else:
                        print(f"Cargo Pack load failed: {exc}", file=sys.stderr)
                    return 1
                if args.json:
                    _print_json(res)
                    return 0 if res.get("ok") else 1
                if not res.get("ok"):
                    print(f"Cargo Pack load blocked: {res.get('error')}", file=sys.stderr)
                    return 1
                print(
                    f"Loaded Cargo Pack v{res['pack_version']} ({res['ref']}) — "
                    f"{res['files_verified']} files verified."
                )
                for doc_rel, info in (res.get("applied_docs") or {}).items():
                    print(f"  {doc_rel}: {info.get('status')}")
                if res.get("migrated_docs"):
                    print(
                        f"  Migrated custom sections to docs/LOCAL_*.md for: {', '.join(res['migrated_docs'])}"
                    )
                if res.get("has_customized_docs"):
                    print("  Note: Non-regular doc paths were left unchanged.")
                return 0
            return 2
        if args.command == "dev-health":
            from .dev_telemetry import collect_dev_health

            rep = collect_dev_health(cfg, live_check=True, lookback_hours=float(args.hours))
            if args.json:
                _print_json(rep)
            else:
                print(
                    f"Dev health: {rep['status'].upper()} "
                    f"(findings={rep['finding_count']}, lookback={rep['lookback_hours']}h)"
                )
                for f in rep["findings"]:
                    print(f"  [{str(f.get('severity', '')).upper()}] {f.get('kind')} ({f.get('source')}): {f.get('summary')}")
                tsum = rep.get("timing_summary") or {}
                if tsum:
                    last_t = tsum.get("last") or {}
                    print(
                        f"Refresh timings ({tsum.get('refreshes', 0)} runs): "
                        f"last={last_t.get('total_s')}s "
                        f"(sync={last_t.get('sync_s')}s closure={last_t.get('closure_s')}s "
                        f"tree={last_t.get('tree_s')}s root={last_t.get('root_s')}s), "
                        f"avg={tsum.get('avg_total_s')}s, max={tsum.get('max_total_s')}s"
                    )
                recent_an = rep.get("recent_anomalies") or []
                if recent_an:
                    print(f"Recent anomalies ({len(recent_an)} shown):")
                    for a in recent_an[-8:]:
                        print(
                            f"  - {a.get('ts', '')} [{str(a.get('severity', '')).upper()}] "
                            f"{a.get('kind')} ({a.get('source')}): {a.get('summary')}"
                        )
            status = str(rep.get("status") or "healthy")
            if status == "error":
                return 1
            if args.strict and status == "warn":
                return 1
            return 0
        if args.command == "ui":
            if args.port < 0 or args.port > 65535:
                _report_fatal_gui_error(
                    f"--port must be between 0 and 65535 (got {args.port}).",
                    show_dialog=True,
                )
                return 2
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
                has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
                if "reuse_existing" in sig.parameters or has_var_kw:
                    gui_kwargs["reuse_existing"] = bool(
                        not args.allow_multiple and not args.no_browser and int(args.port) == 0
                    )
                if "allow_multiple" in sig.parameters or has_var_kw:
                    gui_kwargs["allow_multiple"] = bool(args.allow_multiple)
                if "enable_tray" in sig.parameters or has_var_kw:
                    gui_kwargs["enable_tray"] = False if args.no_tray else None
            except (TypeError, ValueError):
                pass
            try:
                return run_gui_server(**gui_kwargs)
            except OSError as exc:
                _report_fatal_gui_error(
                    f"Could not start GUI server on {args.host}:{args.port}: {exc}",
                    exc_tb=traceback.format_exc(),
                    show_dialog=True,
                )
                return 2
        return 2
    except _ForegroundStop:
        return 143
    except KeyboardInterrupt:
        if not stderr_missing:
            print("Interrupted.", file=sys.stderr)
        return 130
    except ValueError as exc:
        if args is not None and getattr(args, "json", False) and not stderr_missing:
            _emit_cli_error(args, str(exc), code="invalid_argument", rc=2)
        else:
            _report_fatal_gui_error(str(exc), exc_tb=traceback.format_exc(), show_dialog=is_gui_launch)
        return 2
    except SystemExit as exc:
        if stderr_missing and not exit_logged:
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
            if code != 0:
                msg = str(exc.code) if isinstance(exc.code, str) else f"Exited with status {exc.code!r}."
                log_path = _append_gui_error_log(f"FATAL (exit {code}): {msg}")
                if is_gui_launch:
                    _show_gui_error_dialog(msg, log_path=log_path)
        raise
    except Exception as exc:
        if stderr_missing:
            msg = (
                f"Unexpected error starting LeftToSolve Fleet: {exc}"
                if is_gui_launch
                else f"Unexpected error: {exc}"
            )
            log_path = _append_gui_error_log(f"{msg}\n{traceback.format_exc().rstrip()}")
            if is_gui_launch:
                _show_gui_error_dialog(msg, log_path=log_path)
            return 1
        raise


def gui_main(argv: list[str] | None = None) -> int:
    """Direct entrypoint for `lts-fleet-gui` console script / desktop app launchers."""
    raw = list(sys.argv[1:] if argv is None else argv)
    return main(["ui", *raw])
