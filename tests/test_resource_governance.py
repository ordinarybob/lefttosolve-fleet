"""Unit tests for windowless daemons, Job Object CPU caps, sandbox log pruning, cache sizing, and elastic submitters."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from lts_fleet import discover
from lts_fleet.config import FleetConfig, resolve_windowless_python
from lts_fleet.harnesses.codex_home import _prune_old_sandbox_logs
from lts_fleet.harnesses.dispatch import _attach_win_kill_on_close_job, _close_win_job_handle, build_worker_launch_bundle
from lts_fleet.hygiene import _reap_runaway_solver_scratch_procs, _reconcile_elastic_submitters


def _make_cfg(root: Path, *, workers: int = 24, aggressiveness: str = "balanced") -> FleetConfig:
    cfg = FleetConfig(
        {
            "schema_version": 2,
            "workspace": str(root),
            "github_handle": "tester",
            "aggressiveness": aggressiveness,
            "submission": {"mode": "site", "submitters": "auto"},
            "backend": {"provider": "example_plugin:ExampleBackend", "fallback_local": False},
            "pools": [
                {
                    "name": "default",
                    "harness": "codex",
                    "workers": workers,
                    "model": "default",
                    "tier": "any",
                }
            ],
        },
        root / "fleet.config.json",
    )
    cfg.paths.ensure_runtime_dirs()
    cfg.save()
    return cfg


def _fake_sub_recs(count: int) -> list[dict]:
    return [
        {
            "name": "submitter" if i == 1 else f"submitter-{i}",
            "kind": "submitter",
            "running": True,
            "pid": 10000 + i,
        }
        for i in range(1, count + 1)
    ]


class TestResourceGovernance(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
        self.cfg = _make_cfg(self.ws)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_resolve_windowless_python(self) -> None:
        if sys.platform == "win32":
            py_dir = self.ws / "rt"
            py_dir.mkdir(parents=True, exist_ok=True)
            py_exe = py_dir / "python.exe"
            pyw_exe = py_dir / "pythonw.exe"
            py_exe.write_bytes(b"")
            self.assertEqual(resolve_windowless_python(str(py_exe)), str(py_exe))
            pyw_exe.write_bytes(b"")
            self.assertEqual(resolve_windowless_python(str(py_exe)), str(pyw_exe))
        else:
            self.assertEqual(resolve_windowless_python(sys.executable), sys.executable)

    def test_hidden_console_spawns_prevent_windows_terminal_popups(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Windows console hiding test")
        from lts_fleet import daemon_ctl
        from lts_fleet.harnesses import dispatch as dispatch_mod
        from lts_fleet.resources import hidden_subprocess_kwargs

        kw = hidden_subprocess_kwargs()
        create_no_win = int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
        self.assertTrue(int(kw.get("creationflags", 0)) & create_no_win)
        si = kw.get("startupinfo")
        self.assertIsNotNone(si)
        self.assertTrue(si.dwFlags & int(subprocess.STARTF_USESHOWWINDOW))
        self.assertEqual(si.wShowWindow, int(subprocess.SW_HIDE))

        py_dir = self.ws / "rt_con"
        py_dir.mkdir(parents=True, exist_ok=True)
        py_exe = py_dir / "python.exe"
        pyw_exe = py_dir / "pythonw.exe"
        py_exe.write_bytes(b"")
        pyw_exe.write_bytes(b"")
        log_p = self.ws / "daemon.log"

        with mock.patch.object(daemon_ctl.subprocess, "Popen") as m_popen:
            daemon_ctl._spawn_detached_with_meta([str(pyw_exe), "-c", "pass"], cwd=self.ws, log_path=log_p, below_normal=True)
            args, kwargs = m_popen.call_args
            self.assertEqual(Path(args[0][0]).name.lower(), "python.exe")
            self.assertTrue(int(kwargs.get("creationflags", 0)) & create_no_win)
            self.assertIsNotNone(kwargs.get("startupinfo"))
            self.assertEqual(kwargs["startupinfo"].wShowWindow, int(subprocess.SW_HIDE))
            self.assertTrue(int(kwargs.get("creationflags", 0)) & 0x00004000)

        with mock.patch.object(dispatch_mod.subprocess, "Popen") as m_dpopen:
            dispatch_mod._popen_detached([str(py_exe), "-c", "pass"], {"cwd": str(self.ws)})
            _dargs, dkwargs = m_dpopen.call_args
            self.assertTrue(int(dkwargs.get("creationflags", 0)) & create_no_win)
            self.assertIsNotNone(dkwargs.get("startupinfo"))
            self.assertEqual(dkwargs["startupinfo"].wShowWindow, int(subprocess.SW_HIDE))

        with mock.patch.object(dispatch_mod, "_popen_detached") as m_det:
            dispatch_mod._spawn_pool_worker(
                [str(pyw_exe), "-m", "lts_fleet.harnesses._exec_main", "--worker-exec"],
                cwd=self.ws,
                log_path=self.ws / "worker.log",
                bundle_env={},
            )
            wargs, _wkwargs = m_det.call_args
            self.assertEqual(Path(wargs[0][0]).name.lower(), "python.exe")

    def test_win_job_object_cpu_cap_and_below_normal(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Windows Job Object test")
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.15)"])
        job = _attach_win_kill_on_close_job(proc, cpu_rate_pct=8, below_normal=True)
        try:
            self.assertIsNotNone(job)
            rc = proc.wait(timeout=10)
            self.assertEqual(rc, 0)
        finally:
            _close_win_job_handle(job)

    def test_worker_bundle_cpu_cap_and_no_multiprocessing_rule(self) -> None:
        first_w = self.cfg.worker_names[0]
        for agg, exp_cap in (("quiet", "5"), ("balanced", "8"), ("max", "12")):
            self.cfg.data["aggressiveness"] = agg
            b = build_worker_launch_bundle(self.cfg, first_w)
            self.assertEqual(b["env"].get("LTS_WORKER_CPU_CAP_PCT"), exp_cap)
            self.assertIn("multiprocessing", b["bootstrap_instruction"])
            self.assertIn("venv", b["bootstrap_instruction"])

    def test_red_body_cache_limit_and_sandbox_log_pruning(self) -> None:
        self.assertGreaterEqual(discover._RED_BODY_CACHE_MAX_ENTRIES, 150000)

        sb_dir = self.ws / ".codex_fleet" / ".sandbox"
        sb_dir.mkdir(parents=True, exist_ok=True)
        old_log = sb_dir / "sandbox.2026-12-29.log"
        new_log = sb_dir / "sandbox.2027-01-01.log"
        marker = sb_dir / "setup_marker.json"
        old_log.write_text("old", encoding="utf-8")
        new_log.write_text("new", encoding="utf-8")
        marker.write_text("{}", encoding="utf-8")
        old_ts = time.time() - 48 * 3600
        os.utime(old_log, (old_ts, old_ts))
        os.utime(marker, (old_ts, old_ts))

        pruned = _prune_old_sandbox_logs(self.ws / ".codex_fleet", max_age_hours=24.0)
        self.assertEqual(pruned, ["sandbox.2026-12-29.log"])
        self.assertFalse(old_log.exists())
        self.assertTrue(new_log.exists())
        self.assertTrue(marker.exists())

    def test_elastic_submitters_cap_by_roots_and_scale_down_when_overprovisioned(self) -> None:
        now_t = time.time()
        # 1) 1 stuck root older than 180s must NOT scale above base=6
        (self.cfg.paths.handoff_pending / f"{int(now_t) - 1200}_0_a_solver-a_oeis-a1.json").write_text(
            json.dumps({"problem_id": "oeis-a1"}), encoding="utf-8"
        )
        with mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=_fake_sub_recs(6)), \
             mock.patch("lts_fleet.daemon_ctl.up_fleet") as m_up:
            res = _reconcile_elastic_submitters(self.cfg, now=now_t, halt={}, prov_live=False)
        self.assertNotEqual(res.get("action"), "scale_up")
        m_up.assert_not_called()

        # 2) Overprovisioned count=10 with 1 ongoing pending root (needed=6) starts idle timer and steps down 10 -> 9
        es_path = self.cfg.paths.elastic_submitters_file
        es_path.write_text(
            json.dumps({"count": 10, "base": 6, "ceiling": 24, "last_scale_epoch": now_t - 600.0, "idle_since_epoch": 0.0}),
            encoding="utf-8",
        )
        with mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=_fake_sub_recs(10)):
            r1 = _reconcile_elastic_submitters(self.cfg, now=now_t, halt={}, prov_live=False)
        self.assertEqual(r1["action"], "idle_timer_started")

        with mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=_fake_sub_recs(10)), \
             mock.patch("lts_fleet.daemon_ctl.stop_named_daemon", return_value={"ok": True}) as m_stop:
            r2 = _reconcile_elastic_submitters(self.cfg, now=now_t + 200.0, halt={}, prov_live=False)
        self.assertEqual(r2["action"], "scale_down")
        self.assertEqual((r2["from"], r2["to"], r2["stopped"]), (10, 9, "submitter-10"))
        m_stop.assert_called_once_with(self.cfg, "submitter-10", timeout_sec=15.0)

    def test_reap_runaway_solver_scratch_procs_is_strictly_scoped(self) -> None:
        w = self.cfg.worker_names[0]
        ws_script = str(self.cfg.paths.workers_dir / f"solver-{w}" / "scratch" / "gp" / "pairs.py")
        other_script = r"C:\ws\other\workers\solver-a\scratch\job.py"
        # Register a live pool daemon record for pool_default_a (PID 48000): the daemon PID
        # itself must be protected, while its runaway multiprocessing.spawn scratch descendant IS reaped.
        pool_rec = self.cfg.paths.daemons_dir / f"pool_default_{w}.json"
        pool_rec.write_text(
            json.dumps({"kind": "pool", "pool": "default", "worker": w, "pid": 48000, "proc_start": "100000"}),
            encoding="utf-8",
        )
        fake_procs = [
            # Live pool_default_a daemon itself (high CPU + matching scratch path) -> protected
            {"pid": 48000, "ppid": 100, "name": "python.exe", "cpu_sec": 250.0, "proc_start": "100000", "cmdline": f"python.exe {ws_script}"},
            # Scratch parent spawned under live pool_default_a daemon
            {"pid": 49999, "ppid": 48000, "name": "python.exe", "cpu_sec": 5.0, "proc_start": "100100", "cmdline": f"python.exe {ws_script}"},
            # Runaway multiprocessing.spawn child under 49999 (descendant of live pool_default_a) -> reaped
            {"pid": 50001, "ppid": 49999, "name": "python.exe", "cpu_sec": 120.0, "proc_start": "100200", "cmdline": 'python.exe -c "from multiprocessing.spawn import spawn_main"'},
            # Runaway script in another workspace -> ignored
            {"pid": 50002, "ppid": 100, "name": "python.exe", "cpu_sec": 200.0, "proc_start": "100200", "cmdline": f"python.exe {other_script}"},
            # Below CPU threshold -> ignored
            {"pid": 50003, "ppid": 49999, "name": "python.exe", "cpu_sec": 10.0, "proc_start": "100200", "cmdline": 'python.exe -c "from multiprocessing.spawn import spawn_main"'},
            # Recycled parent case: child proc_start (100050) < parent proc_start (100100) -> NOT reaped
            {"pid": 50004, "ppid": 49999, "name": "python.exe", "cpu_sec": 120.0, "proc_start": "100050", "cmdline": 'python.exe -c "from multiprocessing.spawn import spawn_main"'},
            # Missing enumeration-time proc_start on mp child -> NOT reaped
            {"pid": 50005, "ppid": 49999, "name": "python.exe", "cpu_sec": 120.0, "cmdline": 'python.exe -c "from multiprocessing.spawn import spawn_main"'},
            # Missing enumeration-time proc_start on direct scratch python -> NOT reaped
            {"pid": 50006, "ppid": 48000, "name": "python.exe", "cpu_sec": 250.0, "cmdline": f"python.exe {ws_script}"},
            # Parent missing enumeration-time proc_start -> child ancestry rejected, NOT reaped
            {"pid": 49998, "ppid": 48000, "name": "python.exe", "cpu_sec": 5.0, "cmdline": f"python.exe {ws_script}"},
            {"pid": 50007, "ppid": 49998, "name": "python.exe", "cpu_sec": 120.0, "proc_start": "100200", "cmdline": 'python.exe -c "from multiprocessing.spawn import spawn_main"'},
        ]
        start_ids = {
            48000: "100000",
            49999: "100100",
            49998: "100100",
            50001: "100200",
            50002: "100200",
            50003: "100200",
            50004: "100050",
            50005: "100200",
            50006: "100200",
            50007: "100200",
        }
        st: dict = {}
        with mock.patch("lts_fleet.hygiene._list_procs_with_cpu", return_value=fake_procs), \
             mock.patch("lts_fleet.hygiene.lock_owner_is_alive", side_effect=lambda meta: int(meta.get("pid") or 0) == 48000), \
             mock.patch("lts_fleet.hygiene.process_start_id", side_effect=lambda p: start_ids.get(p, "")), \
             mock.patch("lts_fleet.hygiene.terminate_process_tree", return_value=True) as m_term:
            reaped = _reap_runaway_solver_scratch_procs(self.cfg, max_cpu_sec=60.0, state=st, now=time.time())
        reaped_pids = [r["pid"] for r in reaped]
        self.assertEqual(reaped_pids, [50001])
        self.assertNotIn(48000, reaped_pids)
        self.assertNotIn(50004, reaped_pids)
        self.assertNotIn(50005, reaped_pids)
        self.assertNotIn(50006, reaped_pids)
        self.assertNotIn(50007, reaped_pids)
        m_term.assert_called_once_with(50001, expected_start_id="100200", grace_sec=1.0)


if __name__ == "__main__":
    unittest.main()
