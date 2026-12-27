"""Unified cross-platform CLI entrypoint (`lts-fleet`) for LeftToSolve Fleet."""
from __future__ import annotations

import argparse
import inspect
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
from .backend import QueueRefreshRequest, load_backend
from .claims import (
    add_fleet_skip,
    claim_problem,
    list_active_locks,
    prune_stale,
    release_problem,
    renew_problem,
)
from .config import FleetConfig, atomic_write_text, find_config_path, normalize_worker_id
from .daemon_ctl import daemon_status, down_fleet, up_fleet
from .discover import next_targets
from .events import ack_inbox, post_inbox_message, read_inbox, surface_unread_notices, utc_now_iso
from .gui_server import run_gui_server
from .lean_ops import compile_lean_file, stage_target
from .overseer import (
    pause_fleet,
    prune_merged_artifacts,
    prune_scratch,
    resume_fleet,
    run_audit,
    run_race_check,
    run_spot_check,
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
        added = add_fleet_skip(cfg, args.problem, args.worker or "fleet", args.reason or "marked skip")
        if args.json:
            _print_json({"problem": args.problem, "added": added})
            return 0
        print(f"{'SKIPPED' if added else 'SKIP_UNCHANGED'}: {args.problem}")
        return 0

    if not args.worker:
        print("ERROR: --worker is required for claim/renew/release.", file=sys.stderr)
        return 2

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
    elif args.action == "release":
        res = release_problem(cfg, args.worker, args.problem, reason=args.reason, force=args.force)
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


def _cmd_overseer(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.action == "audit":
        rep = run_audit(cfg, window_minutes=args.window_minutes)
        if args.json:
            _print_json(rep)
            return 0
        h = rep["host"]
        s = rep["submitter"]
        ref = rep.get("refresher", {})
        load_str = "n/a" if h.get("load_1m") is None else f"{h['load_1m']}"
        print(
            f"=== OVERSEER AUDIT @ {rep['ts']} | paused={rep['paused'] or 'NO'} | "
            f"backend={rep.get('backend', 'local')} | fleet_flags={rep['fleet_flags']} ==="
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
        for w in rep["workers"]:
            claims_str = ", ".join(f"{c['problem']}({c['age_min']}m)" for c in w["active_claims"]) or "none"
            st = w["window_stats"]
            idle_str = "n/a" if w["idle_min"] is None else f"{w['idle_min']}m"
            unread_tag = f" unread={w['unread_inbox']}" if w.get("unread_inbox") else ""
            print(
                f"  worker-{w['worker']}: idle={idle_str}{unread_tag} | claims=[{claims_str}] | "
                f"disc={st['discover']} claim={st['claim']} comp={st['compile']}(fail={st['compile_fail']}) "
                f"handoff={st['handoff']} | FLAGS={w['flags']}"
            )
        return 0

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
    p_up = sub.add_parser("up", help="Start background refresher & submitter daemon(s) in detached mode")
    p_up.add_argument("--detach", action="store_true", help="Run detached in background (default behavior)")
    p_up.add_argument("--only", choices=("all", "refresher", "submitter"), default="all")
    p_up.add_argument("--status", action="store_true", help="Inspect managed daemon status without starting")
    p_up.add_argument("--json", action="store_true")

    p_dn = sub.add_parser("down", help="Stop managed background daemon(s) using strict PID-identity verification")
    p_dn.add_argument("--only", choices=("all", "refresher", "submitter"), default="all")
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
    p_cl.add_argument("--json", action="store_true")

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

    # overseer
    p_ov = sub.add_parser("overseer", help="Built-in active fleet overseer (audit, spot-check, race-check, nudge)")
    p_ov.add_argument(
        "action",
        choices=("audit", "spot-check", "race-check", "nudge", "prune-scratch", "prune-artifacts"),
    )
    p_ov.add_argument("--window-minutes", type=int, default=20)
    p_ov.add_argument("--recent-minutes", type=int, default=45)
    p_ov.add_argument("--worker", default="")
    p_ov.add_argument("--message", default="")
    p_ov.add_argument("--severity", choices=("info", "warn", "urgent"), default="warn")
    p_ov.add_argument("--auto-nudge", action="store_true")
    p_ov.add_argument("--touch-unraced", action="store_true")
    p_ov.add_argument("--strict", action="store_true")
    p_ov.add_argument("--hours", type=float, default=24.0)
    p_ov.add_argument("--dry-run", action="store_true")
    p_ov.add_argument("--json", action="store_true")

    # inbox
    p_in = sub.add_parser("inbox", help="Read or acknowledge Overseer inbox messages for a worker")
    p_in.add_argument("action", choices=("read", "ack"))
    p_in.add_argument("--worker", required=True)
    p_in.add_argument("--id", action="append", dest="ids", default=None, help="Acknowledge specific message ID(s)")
    p_in.add_argument("--all", action="store_true")
    p_in.add_argument("--json", action="store_true")

    # pause / resume / status
    p_pa = sub.add_parser("pause", help="Activate PAUSED.flag so workers drain cleanly and stop claiming new work")
    p_pa.add_argument("--reason", default="owner_pause")
    p_pa.add_argument("--project", action="store_true", help="Write PROJECT_PAUSED.flag")

    p_resm = sub.add_parser("resume", help="Remove pause flag so workers can claim new work")
    p_resm.add_argument("--project", action="store_true", help="Also remove PROJECT_PAUSED.flag")

    p_stat = sub.add_parser("status", help="Compact live fleet status (alias for `overseer audit`)")
    p_stat.add_argument("--window-minutes", type=int, default=20)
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
    allow_corrupt = args.command in ("init", "doctor", "ui")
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
            return run_init(
                cfg,
                handle=args.handle,
                aggressiveness=args.aggressiveness,
                workers=args.workers,
                submitters=args.submitters,
                non_interactive=args.non_interactive,
                skip_clone=args.skip_clone,
                skip_cache=args.skip_cache,
                generate_ssh_key=args.generate_ssh_key,
            )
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
        if args.command == "overseer":
            return _cmd_overseer(cfg, args)
        if args.command == "inbox":
            return _cmd_inbox(cfg, args)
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
