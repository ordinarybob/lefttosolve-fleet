"""Dedicated non-preimported module entrypoint for detached worker and overseer subprocesses.

`lts_fleet.harnesses.__init__` eagerly imports `.dispatch`, so invoking
`python -m lts_fleet.harnesses.dispatch` triggers Python's `runpy` RuntimeWarning on every
launch. Keep this module out of `lts_fleet/harnesses/__init__.py` and import `.dispatch`
lazily inside `main()`.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] == "--worker-exec":
        w_parser = argparse.ArgumentParser(description="lts-fleet pool worker exit-code wrapper")
        w_parser.add_argument("--worker-exec", action="store_true")
        w_parser.add_argument("--record", required=True)
        w_parser.add_argument("cmd", nargs=argparse.REMAINDER)
        w_args = w_parser.parse_args(args_list)
        cmd_tail = list(w_args.cmd)
        if cmd_tail and cmd_tail[0] == "--":
            cmd_tail = cmd_tail[1:]
        from .dispatch import _run_worker_exec_wrapper

        return int(_run_worker_exec_wrapper(Path(w_args.record), cmd_tail))

    parser = argparse.ArgumentParser(description="lts-fleet CLI harness dispatcher")
    parser.add_argument("--overseer-loop", action="store_true")
    parser.add_argument("--config", required=True)
    parser.add_argument("--harness", required=True)
    parser.add_argument("--runner-harness", default="")
    parser.add_argument("--interval", type=int, default=900)
    parser.add_argument("--standby-interval", type=int, default=1800)
    args = parser.parse_args(args_list)
    if args.overseer_loop:
        from ..config import FleetConfig
        from .dispatch import run_overseer_loop

        cfg = FleetConfig.load(explicit_path=Path(args.config), allow_corrupt=True)
        return int(
            run_overseer_loop(
                cfg,
                args.harness,
                interval_sec=args.interval,
                standby_interval_sec=args.standby_interval,
                runner_harness=args.runner_harness,
            )
        )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
