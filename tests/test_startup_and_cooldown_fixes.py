"""Regression tests for startup, PID-reuse tree kill, false 429 cooldown, and hygiene recovery."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from lts_fleet import hygiene, resources
from lts_fleet.config import FleetConfig
from lts_fleet.harnesses import dispatch


def _make_cfg(tmp_dir: Path) -> FleetConfig:
    ws = tmp_dir / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    cfg_path = ws / "fleet.config.json"
    cfg = FleetConfig(
        {
            "schema_version": 2,
            "github_handle": "testuser",
            "workspace_dir": str(ws),
            "pools": [
                {
                    "name": "default",
                    "harness": "codex",
                    "model": "default",
                    "workers": 2,
                    "worker_names": ["a", "b"],
                    "tier": "any",
                }
            ],
            "submission": {"mode": "site", "submitters": 1},
            "aggressiveness": "balanced",
        },
        cfg_path,
    )
    cfg.save()
    return cfg


class TestStartupAndCooldownFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="lts_startup_fix_")
        self.cfg = _make_cfg(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_detect_quota_hit_ignores_lts_lease_429_and_keeps_real_llm_429(self) -> None:
        lease_tail = (
            "=== lts-fleet pool start @ 2027-01-01T10:12:12Z ===\n"
            "[lease] Desk lease unavailable (http_429): HTTP 429:\n"
            "[warn] live race check unavailable (shared API rate-limit backoff active)\n"
        )
        self.assertEqual(dispatch.detect_quota_hit(1, lease_tail), "")

        real_tail = (
            "=== lts-fleet pool start @ 2027-01-01T10:12:12Z ===\n"
            "Error: HTTP 429 Too Many Requests: Rate limit exceeded for gpt-6.3-astra\n"
        )
        self.assertEqual(dispatch.detect_quota_hit(1, real_tail), "quota_hit:http_429")

        prose_tail = (
            "=== lts-fleet pool start @ 2027-01-01T10:12:12Z ===\n"
            "Retrying local check (not the rate-limited API); rate limit exceeded on lefttosolve desk.\n"
        )
        self.assertEqual(dispatch.detect_quota_hit(1, prose_tail), "")

    def test_win_terminate_process_tree_never_calls_taskkill_or_kills_older_pid_reuse_child(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Windows-only PID-reuse regression test")

        # PID 18884 (ctime=2000) is a younger reused PID.
        # PID 17064 (ctime=1000) is an OLDER unrelated process whose dead parent happened to be 18884.
        # PID 19999 (ctime=2500) is a genuine child spawned by PID 18884.
        ctimes = {18884: "2000", 17064: "1000", 19999: "2500"}
        killed: list[tuple[int, str]] = []

        def _fake_start(pid: int) -> str:
            return ctimes.get(pid, "")

        def _fake_term(pid: int, *, expected_start_id: str = "") -> bool:
            killed.append((pid, expected_start_id))
            return True

        with (
            mock.patch.object(resources, "process_start_id", side_effect=_fake_start),
            mock.patch.object(resources, "_win_descendant_pids", return_value=[18884, 19999]),
            mock.patch.object(resources, "_win_terminate_process", side_effect=_fake_term),
            mock.patch.object(resources.subprocess, "run", side_effect=AssertionError("taskkill must never be called")),
        ):
            ok = resources.terminate_process_tree(18884, expected_start_id="2000")
        self.assertTrue(ok)
        self.assertEqual(killed, [(19999, "2500"), (18884, "2000")])

    def test_recover_wedged_submitters_skips_fresh_or_actively_logging_submitter(self) -> None:
        now = time.time()
        proc_dir = self.cfg.paths.handoff_processing
        proc_dir.mkdir(parents=True, exist_ok=True)
        old_item = proc_dir / "submitter-5__old_bundle.json"
        old_item.write_text("{}\n", encoding="utf-8")
        old_mtime = now - 5000.0
        os.utime(old_item, (old_mtime, old_mtime))

        log_dir = self.cfg.paths.daemon_logs_dir
        log_dir.mkdir(parents=True, exist_ok=True)
        sub_log = log_dir / "submitter-5.log"
        sub_log.write_text("[submitter-5] working\n", encoding="utf-8")
        os.utime(sub_log, (now - 10.0, now - 10.0))

        self.cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
        rec_p = self.cfg.paths.daemons_dir / "submitter-5.json"
        rec_p.write_text(
            json.dumps({"name": "submitter-5", "started_epoch": now - 60.0}),
            encoding="utf-8",
        )

        with (
            mock.patch("lts_fleet.daemon_ctl.daemon_status", return_value={"daemons": [{"name": "submitter-5", "running": True}]}),
            mock.patch("lts_fleet.daemon_ctl.stop_named_daemon") as m_stop,
            mock.patch.object(hygiene, "_active_submitter_compile_workers", return_value=set()),
        ):
            out1 = hygiene._recover_wedged_submitters(self.cfg, now=now, halt={}, prov_live=False, state={})
        self.assertEqual(out1, [])
        m_stop.assert_not_called()

        # Even if uptime >= 300s, active log output (<120s silent) must prevent bouncing.
        rec_p.write_text(
            json.dumps({"name": "submitter-5", "started_epoch": now - 600.0}),
            encoding="utf-8",
        )
        with (
            mock.patch("lts_fleet.daemon_ctl.daemon_status", return_value={"daemons": [{"name": "submitter-5", "running": True}]}),
            mock.patch("lts_fleet.daemon_ctl.stop_named_daemon") as m_stop,
            mock.patch.object(hygiene, "_active_submitter_compile_workers", return_value=set()),
        ):
            out2 = hygiene._recover_wedged_submitters(self.cfg, now=now, halt={}, prov_live=False, state={})
        self.assertEqual(out2, [])
        m_stop.assert_not_called()

    def test_win_descendant_bfs_rejects_older_child_via_creation_time(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Windows-only creation time BFS check")
        # Real sanity check against current process tree: our parent PID must NEVER appear as a descendant of self.
        self_pid = os.getpid()
        ppid = os.getppid()
        desc = resources._win_descendant_pids(self_pid)
        self.assertIn(self_pid, desc)
        if ppid > 0 and ppid != self_pid:
            self.assertNotIn(ppid, desc)


if __name__ == "__main__":
    unittest.main()
