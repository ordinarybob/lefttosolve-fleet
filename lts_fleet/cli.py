"""Unified cross-platform CLI entrypoint (`lts-fleet`) for LeftToSolve Fleet."""
from __future__ import annotations

import argparse
import json
import sys
import time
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
from .config import FleetConfig, normalize_worker_id
from .discover import next_targets
from .events import ack_inbox, post_inbox_message, read_inbox
from .lean_ops import compile_lean_file, stage_target
from .overseer import pause_fleet, prune_scratch, resume_fleet, run_audit, run_race_check, run_spot_check
from .resources import AGGRESSIVENESS_PROFILES, CompileSlotGate, compute_budget, probe_host
from .setup_init import run_doctor, run_init
from .submitter import handoff_proof, run_atomic_submit, run_submitter_daemon


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2))


def _cmd_resources(cfg: FleetConfig, args: argparse.Namespace) -> int:
    snap = probe_host()
    mode = args.aggressiveness or cfg.aggressiveness
    budget = compute_budget(mode, host=snap, overrides=cfg.data.get("resources"))
    slots = CompileSlotGate(cfg, budget=budget).active_slots()
    if args.json:
        _print_json({"budget": budget.to_dict(), "active_compile_slots": slots})
        return 0
    print(f"Host: {snap.platform} | {snap.logical_cpus} CPUs | RAM {snap.avail_ram_gb:.1f}/{snap.total_ram_gb:.1f} GiB free ({snap.ram_used_pct}% used)")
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
        backend = load_backend(cfg)
        kinds = ("tree", "root") if args.mode == "all" else (args.mode,)
        res = backend.refresh_queues(
            QueueRefreshRequest(
                kinds=kinds,
                max_depth=int(args.max_depth or cfg.data.get("discovery", {}).get("max_depth", 2)),
            )
        )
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
            print(f"  {l['problem']} | worker={l['solver']} | age={l['age_min']}m | claimed={l['claimed_utc']}")
        return 0

    if args.action == "prune":
        pl, ple = prune_stale(cfg, stale_minutes=args.stale_minutes)
        print(f"Pruned {pl} stale claim lock(s) and {ple} expired desk lease file(s).")
        return 0

    if not args.problem:
        print("ERROR: --problem is required for this action.", file=sys.stderr)
        return 2

    if args.action == "skip":
        added = add_fleet_skip(cfg, args.problem, args.worker or "fleet", args.reason or "marked skip")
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
        print(res.message)
        return res.exit_code
    if args.action == "renew":
        res = renew_problem(cfg, args.worker, args.problem)
        print(res.message)
        return res.exit_code
    if args.action == "release":
        res = release_problem(cfg, args.worker, args.problem, reason=args.reason)
        print(res.message)
        return res.exit_code
    return 2


def _cmd_refresher(cfg: FleetConfig, args: argparse.Namespace) -> int:
    interval = int(args.interval or cfg.data.get("discovery", {}).get("refresh_interval_sec", 480))
    max_depth = int(args.max_depth or cfg.data.get("discovery", {}).get("max_depth", 2))
    backend = load_backend(cfg)
    print(f"Queue refresher started (interval={interval}s, max_depth={max_depth}, backend={backend.name})", flush=True)
    while True:
        try:
            res = backend.refresh_queues(QueueRefreshRequest(kinds=("tree", "root"), max_depth=max_depth))
            print(f"[refresh] {res.elapsed_sec:.1f}s | tree={res.tree_counts} | root={res.root_counts}", flush=True)
        except KeyboardInterrupt:
            return 0
        except Exception as exc:
            print(f"[refresh] ERROR: {exc}", file=sys.stderr, flush=True)
        if args.once:
            return 0
        time.sleep(interval)


def _cmd_overseer(cfg: FleetConfig, args: argparse.Namespace) -> int:
    if args.action == "audit":
        rep = run_audit(cfg, window_minutes=args.window_minutes)
        if args.json:
            _print_json(rep)
            return 0
        h = rep["host"]
        s = rep["submitter"]
        print(f"=== OVERSEER AUDIT @ {rep['ts']} | paused={rep['paused'] or 'NO'} | fleet_flags={rep['fleet_flags']} ===")
        print(
            f"Host: {h['platform']} {h['cpus']} CPUs | RAM {h['ram_used_gb']}/{h['ram_total_gb']} GiB "
            f"({h['ram_used_pct']}%) | mode={h['aggressiveness']} | slots={h['compile_slots_active']}/{h['compile_slots_max']}"
        )
        print(
            f"Submitter: done={s['handoff']['done']} pending={s['handoff']['pending']} "
            f"processing={s['handoff']['processing']} failed={s['handoff']['failed']} | "
            f"site_receipts={s['batch']['site_receipts']} queue={s['batch']['queue']} sending={s['batch']['sending']} | "
            f"hb_age={s['heartbeats_age_sec']}"
        )
        for w in rep["workers"]:
            claims_str = ", ".join(f"{c['problem']}({c['age_min']}m)" for c in w["active_claims"]) or "none"
            st = w["window_stats"]
            idle_str = "n/a" if w["idle_min"] is None else f"{w['idle_min']}m"
            print(
                f"  worker-{w['worker']}: idle={idle_str} | claims=[{claims_str}] | "
                f"disc={st['discover']} claim={st['claim']} comp={st['compile']}(fail={st['compile_fail']}) "
                f"handoff={st['handoff']} | FLAGS={w['flags']}"
            )
        return 0

    if args.action == "spot-check":
        rep = run_spot_check(cfg, recent_minutes=args.recent_minutes, worker=args.worker)
        if args.json:
            _print_json(rep)
            return 0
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
        print(f"=== RACE CHECK @ {rep['ts']} (active={rep['active_locks']}, raced={len(rep['raced'])}, clean={len(rep['clean'])}) ===")
        for r in rep["raced"]:
            print(f"  [RACED] worker-{r['solver']} {r['problem']}: {r['reason']}")
        for c in rep["clean"]:
            t_tag = " [touched]" if c["touched"] else ""
            print(f"  [CLEAN] worker-{c['solver']} {c['problem']} (age={c['age_min']}m){t_tag}")
        return 0

    if args.action == "nudge":
        if not args.worker or not args.message:
            print("ERROR: --worker and --message are required for `overseer nudge`.", file=sys.stderr)
            return 2
        rec = post_inbox_message(cfg, args.worker, args.message, severity=args.severity)
        print(f"NUDGE_QUEUED: id={rec['id']} -> worker-{rec['worker']} [{rec['severity']}]")
        return 0

    if args.action == "prune-scratch":
        res = prune_scratch(cfg, older_than_hours=args.hours, dry_run=args.dry_run)
        tag = "DRY-RUN would remove" if res["dry_run"] else "Removed"
        print(f"{tag} {res['files']} scratch file(s) older than {res['older_than_hours']}h ({res['reclaimed_mb']} MiB).")
        return 0

    return 2


def _cmd_inbox(cfg: FleetConfig, args: argparse.Namespace) -> int:
    w = normalize_worker_id(args.worker)
    if args.action == "ack":
        n = ack_inbox(cfg, w)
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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lts-fleet",
        description="Single-system multi-agent Lean 4 orchestration & oversight toolkit for lefttosolve.com",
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
    p_disc.add_argument("--max-depth", type=int, default=0)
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
    p_cl.add_argument("--json", action="store_true")

    # stage
    p_st = sub.add_parser("stage", help="Fast upstream prerequisite fetcher and incremental .olean builder")
    p_st.add_argument("--worker", required=True)
    p_st.add_argument("--target", required=True)
    p_st.add_argument("--no-compile", action="store_true")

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
    p_at = sub.add_parser("atomic-submit", help="SHA256-cached atomic multi-file reduction + leaves batch submit")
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
    p_ref.add_argument("--interval", type=int, default=0)
    p_ref.add_argument("--max-depth", type=int, default=0)
    p_ref.add_argument("--once", action="store_true")

    # overseer
    p_ov = sub.add_parser("overseer", help="Built-in active fleet overseer (audit, spot-check, race-check, nudge)")
    p_ov.add_argument("action", choices=("audit", "spot-check", "race-check", "nudge", "prune-scratch"))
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
    p_in.add_argument("--all", action="store_true")
    p_in.add_argument("--json", action="store_true")

    # pause / resume / status
    p_pa = sub.add_parser("pause", help="Activate PAUSED.flag so workers drain cleanly and stop claiming new work")
    p_pa.add_argument("--reason", default="owner_pause")
    p_pa.add_argument("--project", action="store_true", help="Write PROJECT_PAUSED.flag")

    sub.add_parser("resume", help="Remove pause flags so workers can claim new work")

    p_stat = sub.add_parser("status", help="Compact live fleet status (alias for `overseer audit`)")
    p_stat.add_argument("--window-minutes", type=int, default=20)
    p_stat.add_argument("--json", action="store_true")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = FleetConfig.load(explicit_path=args.config)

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
    if args.command == "resources":
        return _cmd_resources(cfg, args)
    if args.command == "discover":
        return _cmd_discover(cfg, args)
    if args.command == "claim":
        return _cmd_claim(cfg, args)
    if args.command == "stage":
        return stage_target(cfg, args.worker, args.target, compile_oleans=not args.no_compile)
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
        rem = resume_fleet(cfg)
        print(f"RESUMED: removed {rem or ['(none)']}")
        return 0
    if args.command == "status":
        args.action = "audit"
        return _cmd_overseer(cfg, args)
    return 2
