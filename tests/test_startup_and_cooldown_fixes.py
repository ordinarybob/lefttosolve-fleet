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

    def test_drain_stranded_offline_submitters_flushes_offline_queue_and_respects_cooldown(self) -> None:
        now = time.time()
        # Active cfg has submitter count=1 ("submitter"). Create stranded offline submitter-11, -13, -14.
        for sname in ("submitter-11", "submitter-13", "submitter-14"):
            bdir = self.cfg.paths.submitter_oma(sname) / ".oma" / "batch"
            bdir.mkdir(parents=True, exist_ok=True)
            (bdir / "queue.tsv").write_text("row1\n", encoding="utf-8")

        fake_proc = mock.Mock(pid=4242)
        state: dict[str, object] = {}

        # No-op when zero submitters are running.
        with (
            mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=[]),
            mock.patch("lts_fleet.daemon_ctl._spawn_detached_with_meta") as m_spawn,
        ):
            out0 = hygiene._drain_stranded_offline_submitters(
                self.cfg, now=now, halt={}, prov_live=False, state=state
            )
        self.assertEqual(out0, [])
        m_spawn.assert_not_called()

        running_recs = [{"kind": "submitter", "name": "submitter", "running": True}]

        # Defer without setting cooldown when global claims/send.lock is live.
        self.cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.send_lock.write_text(json.dumps({"pid": os.getpid()}), encoding="utf-8")
        with (
            mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=running_recs),
            mock.patch("lts_fleet.daemon_ctl._spawn_detached_with_meta") as m_spawn,
            mock.patch.object(hygiene, "lock_owner_is_alive", return_value=True),
        ):
            out_locked = hygiene._drain_stranded_offline_submitters(
                self.cfg, now=now, halt={}, prov_live=False, state=state
            )
        self.assertEqual(out_locked, [])
        self.assertEqual(state, {})
        m_spawn.assert_not_called()
        self.cfg.paths.send_lock.unlink(missing_ok=True)

        # First live pass spawns at most 2 one-shot flushers with below_normal=True.
        with (
            mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=running_recs),
            mock.patch("lts_fleet.daemon_ctl._spawn_detached_with_meta", return_value=(fake_proc, True)) as m_spawn,
            mock.patch("lts_fleet.submitter._oma_batch_lock_is_live", return_value=False),
        ):
            out1 = hygiene._drain_stranded_offline_submitters(
                self.cfg, now=now, halt={}, prov_live=False, state=state
            )
        self.assertEqual(out1, ["submitter-11", "submitter-13"])
        self.assertEqual(m_spawn.call_count, 2)
        first_args, first_kwargs = m_spawn.call_args_list[0]
        cmd = first_args[0]
        self.assertIn("submitter", cmd)
        self.assertIn("--name", cmd)
        self.assertIn("submitter-11", cmd)
        self.assertIn("--flush-only", cmd)
        self.assertNotIn("--once", cmd)
        self.assertTrue(first_kwargs.get("below_normal"))
        self.assertEqual(first_kwargs.get("cwd"), self.cfg.paths.root)
        self.assertEqual(first_kwargs.get("log_path"), self.cfg.paths.daemon_logs_dir / "submitter-11.log")

        # Within 180s cooldown, submitter-11/-13 are skipped and remaining submitter-14 spawns.
        with (
            mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=running_recs),
            mock.patch("lts_fleet.daemon_ctl._spawn_detached_with_meta", return_value=(fake_proc, True)) as m_spawn,
            mock.patch("lts_fleet.submitter._oma_batch_lock_is_live", return_value=False),
        ):
            out2 = hygiene._drain_stranded_offline_submitters(
                self.cfg, now=now + 60.0, halt={}, prov_live=False, state=state
            )
        self.assertEqual(out2, ["submitter-14"])
        self.assertEqual(m_spawn.call_count, 1)

        # After 180s cooldown, submitter-11/-13 become eligible again.
        with (
            mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=running_recs),
            mock.patch("lts_fleet.daemon_ctl._spawn_detached_with_meta", return_value=(fake_proc, True)) as m_spawn,
            mock.patch("lts_fleet.submitter._oma_batch_lock_is_live", return_value=False),
        ):
            out3 = hygiene._drain_stranded_offline_submitters(
                self.cfg, now=now + 185.0, halt={}, prov_live=False, state=state
            )
        self.assertEqual(out3, ["submitter-11", "submitter-13"])

    def test_run_oma_send_skips_429_retry_when_budget_half_spent_and_retries_shallow_lock(self) -> None:
        from lts_fleet import submitter
        from lts_fleet.resources import ManagedProcResult

        sub_oma = self.cfg.paths.submitter_oma("submitter")
        sub_fc = self.cfg.paths.submitter_fc("submitter")
        (sub_oma / "tools").mkdir(parents=True, exist_ok=True)
        (sub_oma / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        bdir = sub_oma / ".oma" / "batch"
        bdir.mkdir(parents=True, exist_ok=True)
        (bdir / "sending.tsv").write_bytes(b"1700000000\tproofs/mo-1.lean\t" + b"a" * 40 + b"\tmo-1\tnone\n")
        self.cfg.data["submission"]["send_retry_backoff_sec"] = 0.0

        # Sub-case 1: attempt 0 burns >50% of 300s budget on HTTP 429 -> must return immediately without retrying.
        calls = {"n": 0}
        mono = {"t": 100.0}

        def _fake_slow_429(cmd, **kwargs):
            if "send" not in cmd:
                return ManagedProcResult(0, "", "")
            calls["n"] += 1
            mono["t"] += 160.0
            return ManagedProcResult(1, "", "HTTP 429 rate_limited")

        with (
            mock.patch.object(FleetConfig, "resolve_bash", return_value="bash"),
            mock.patch("lts_fleet.submitter.time.monotonic", side_effect=lambda: mono["t"]),
            mock.patch("lts_fleet.submitter.run_managed_subprocess", side_effect=_fake_slow_429),
            mock.patch("lts_fleet.submitter.seed_oma_upstream_ref"),
            mock.patch("lts_fleet.submitter._try_sync_fork_upstream"),
        ):
            rc, out = submitter._run_oma_send(
                self.cfg, sub_oma, sub_fc, watchdog_sec=300, skip_pre_fetch=True
            )
        self.assertEqual(rc, 1)
        self.assertIn("429", out)
        self.assertEqual(calls["n"], 1)

        # Sub-case 2: fast shallow.lock contention retries once and succeeds.
        calls["n"] = 0
        mono["t"] = 100.0

        def _fake_shallow_lock(cmd, **kwargs):
            if "send" not in cmd:
                return ManagedProcResult(0, "", "")
            calls["n"] += 1
            if calls["n"] == 1:
                return ManagedProcResult(
                    1, "", "fatal: Unable to create 'G:/ws/.git/shallow.lock': File exists."
                )
            return ManagedProcResult(0, "submitted ok", "")

        with (
            mock.patch.object(FleetConfig, "resolve_bash", return_value="bash"),
            mock.patch("lts_fleet.submitter.time.monotonic", side_effect=lambda: mono["t"]),
            mock.patch("lts_fleet.submitter.run_managed_subprocess", side_effect=_fake_shallow_lock),
            mock.patch("lts_fleet.submitter.seed_oma_upstream_ref"),
            mock.patch("lts_fleet.submitter._try_sync_fork_upstream"),
            mock.patch("lts_fleet.submitter._cleanup_stale_git_and_batch_locks"),
        ):
            rc2, out2 = submitter._run_oma_send(
                self.cfg, sub_oma, sub_fc, watchdog_sec=300, skip_pre_fetch=True
            )
        self.assertEqual(rc2, 0, out2)
        self.assertEqual(calls["n"], 2)

    def test_try_sync_fork_upstream_backs_off_long_on_http_422_workflow_scope(self) -> None:
        from lts_fleet import submitter

        cd_key = os.path.normcase(os.path.abspath(str(self.cfg.paths.api_backoff_file)))
        self.addCleanup(lambda: submitter._FORK_SYNC_BLOCKED_UNTIL_MONO.pop(cd_key, None))
        self.addCleanup(lambda: submitter._FORK_SYNC_LAST_MONO.pop(cd_key, None))

        err_res = {
            "ok": False,
            "status": "http_422",
            "message": "refusing to allow an OAuth App to create or update workflow `.github/workflows/backlog.yml` without `workflow` scope",
        }
        with (
            mock.patch("lts_fleet.submitter.sync_github_fork_upstream", return_value=err_res) as m_sync,
            mock.patch("lts_fleet.submitter._read_api_backoff_until", return_value=0.0),
        ):
            r1 = submitter._try_sync_fork_upstream(
                self.cfg, reason="site_cap_or_pr_fallback", cooldown_sec=0.0
            )
            r2 = submitter._try_sync_fork_upstream(
                self.cfg, reason="site_cap_or_pr_fallback", cooldown_sec=0.0
            )
            # Clear in-memory map to verify disk persistence in fork_sync_state.json as well.
            submitter._FORK_SYNC_BLOCKED_UNTIL_MONO.pop(cd_key, None)
            r3 = submitter._try_sync_fork_upstream(
                self.cfg, reason="site_cap_or_pr_fallback", cooldown_sec=0.0
            )

        self.assertEqual(r1.get("status"), "http_422")
        self.assertTrue(r2.get("skipped"))
        self.assertEqual(r2.get("status"), "cooldown")
        self.assertTrue(r3.get("skipped"))
        self.assertEqual(r3.get("status"), "cooldown")
        self.assertEqual(m_sync.call_count, 1)

    def test_run_oma_send_sets_adaptive_batch_send_limit_and_respects_env_override(self) -> None:
        from lts_fleet import submitter
        from lts_fleet.resources import ManagedProcResult

        sub_oma = self.cfg.paths.submitter_oma("submitter")
        sub_fc = self.cfg.paths.submitter_fc("submitter")
        (sub_oma / "tools").mkdir(parents=True, exist_ok=True)
        (sub_oma / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        captured: list[str | None] = []

        def _fake_send(cmd, **kwargs):
            if "send" in cmd:
                captured.append((kwargs.get("env") or {}).get("OMA_BATCH_SEND_LIMIT"))
            return ManagedProcResult(0, "ok", "")

        clean_env = {k: v for k, v in os.environ.items() if k != "OMA_BATCH_SEND_LIMIT"}
        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(FleetConfig, "resolve_bash", return_value="bash"),
            mock.patch("lts_fleet.submitter.run_managed_subprocess", side_effect=_fake_send),
            mock.patch("lts_fleet.submitter.seed_oma_upstream_ref"),
            mock.patch("lts_fleet.submitter._try_sync_fork_upstream"),
        ):
            submitter._run_oma_send(self.cfg, sub_oma, sub_fc, watchdog_sec=300, skip_pre_fetch=True)
            submitter._run_oma_send(
                self.cfg, sub_oma, sub_fc, watchdog_sec=300, skip_pre_fetch=True, batch_send_limit=8
            )
            submitter._run_oma_send(
                self.cfg, sub_oma, sub_fc, watchdog_sec=300, skip_pre_fetch=True, batch_send_limit=4
            )
        self.assertEqual(captured, ["15", "8", "4"])

        captured.clear()
        with (
            mock.patch.dict(os.environ, {"OMA_BATCH_SEND_LIMIT": "25"}, clear=False),
            mock.patch.object(FleetConfig, "resolve_bash", return_value="bash"),
            mock.patch("lts_fleet.submitter.run_managed_subprocess", side_effect=_fake_send),
            mock.patch("lts_fleet.submitter.seed_oma_upstream_ref"),
            mock.patch("lts_fleet.submitter._try_sync_fork_upstream"),
        ):
            submitter._run_oma_send(
                self.cfg, sub_oma, sub_fc, watchdog_sec=300, skip_pre_fetch=True, batch_send_limit=4
            )
        self.assertEqual(captured, ["25"])

    def test_run_submitter_daemon_flush_only_drains_queue_without_claiming_pending(self) -> None:
        from lts_fleet import submitter

        sub_oma = self.cfg.paths.submitter_oma("submitter-13")
        bdir = sub_oma / ".oma" / "batch"
        bdir.mkdir(parents=True, exist_ok=True)
        q_file = bdir / "queue.tsv"
        q_file.write_text("1700000000\tproofs/stranded.lean\t" + "a" * 40 + "\tstranded\tnone\n", encoding="utf-8")

        pend_dir = self.cfg.paths.handoff_pending
        pend_dir.mkdir(parents=True, exist_ok=True)
        pend_ticket = pend_dir / "1700000001_1_abc_solver-a_new_prob.json"
        pend_ticket.write_text(
            json.dumps({"problem": "new_prob", "worker": "solver-a", "solver": "a", "kind": "proof"}),
            encoding="utf-8",
        )

        def _fake_send(_cfg, _oma, _fc, _wd, **_kwargs):
            q_file.unlink(missing_ok=True)
            return 0, "sent ok"

        fake_backend = mock.Mock(name="stub_backend")
        fake_backend.name = "stub"
        with (
            mock.patch("lts_fleet.submitter.load_backend", return_value=fake_backend),
            mock.patch("lts_fleet.submitter._run_oma_send", side_effect=_fake_send) as m_send,
        ):
            rc = submitter.run_submitter_daemon(self.cfg, sub_name="submitter-13", flush_only=True)

        self.assertEqual(rc, 0)
        self.assertEqual(m_send.call_count, 1)
        self.assertFalse(q_file.exists())
        self.assertTrue(pend_ticket.exists())

    def test_detect_quota_hit_matches_anthropic_monthly_spend_limit(self) -> None:
        monthly_msg = (
            "=== lts-fleet pool start @ 2027-01-01T16:15:23Z ===\n"
            "You've hit your monthly spend limit \u00b7 raise it at clau.de/usage-credits \u00b7 "
            "your weekly limit resets Jan 3, 11pm (America/Regina)\n"
        )
        hit = dispatch.detect_quota_hit(1, monthly_msg)
        self.assertTrue(hit.startswith("quota_hit:"), hit)
        self.assertTrue(dispatch.detect_quota_hit(1, "reached your weekly spend limit\n").startswith("quota_hit:"))
        self.assertEqual(dispatch.detect_quota_hit(0, monthly_msg), "")


if __name__ == "__main__":
    unittest.main()
