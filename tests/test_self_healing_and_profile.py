"""Tests for Layer-2 Hygiene/Overseer self-healing and profile/rejection-leak fixes."""
from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from lts_fleet import discover, hygiene, mcp_server, profile_sync, submitter
from lts_fleet.config import FleetConfig
from lts_fleet.harnesses import dispatch as dispatch_mod


class SelfHealingAndProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        ws = self.root / "ws"
        ws.mkdir(parents=True, exist_ok=True)
        cfg_path = ws / "fleet.config.json"
        self.cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "demo-user",
                "aggressiveness": "balanced",
                "pools": [
                    {
                        "name": "codex",
                        "harness": "codex",
                        "model": "gpt-6.3-astra",
                        "effort": "xhigh",
                        "workers": 2,
                        "worker_names": ["a", "b"],
                    },
                    {
                        "name": "claude-code",
                        "harness": "claude-code",
                        "model": "claude-opus-5-6",
                        "effort": "default",
                        "workers": 2,
                        "worker_names": ["m", "n"],
                    },
                ],
            },
            cfg_path,
        )
        self.cfg.save()
        self.cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.handoff_pending.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.handoff_processing.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.daemon_logs_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_legacy_permanent_suppression_expires_and_safety_refusal_uses_bounded_backoff(self) -> None:
        now = time.time()
        sup = {
            "claude-code:m": {
                "identity": "id-1",
                "reason": "safety_refusal",
                "retry_after_epoch": 0.0,
                "recorded_epoch": now - 120.0,
            },
            "claude-code:n": {
                "identity": "id-2",
                "reason": "clean_exit_rc0",
                "retry_after_epoch": 0.0,
                "recorded_epoch": now - 10.0,
            },
        }
        self.assertFalse(hygiene._is_worker_suppressed(sup, "claude-code", "m", "id-1", now=now))
        self.assertTrue(hygiene._is_worker_suppressed(sup, "claude-code", "n", "id-2", now=now))

        # Verify run_hygiene_tick sets retry_after_epoch > 0 on safety_refusal and revives once elapsed
        log_m = self.cfg.paths.daemon_logs_dir / "pool_claude-code_m.log"
        log_m.write_text(
            "API Error: Opus 5.6's safeguards flagged this session\nDetails: `[cryptanalysis]`\n",
            encoding="utf-8",
        )
        rec_m = self.cfg.paths.daemons_dir / "pool_claude-code_m.json"
        rec_m.write_text(json.dumps({"pid": 1111, "exit_code": 1, "started_at": "2027-01-01T00:00:00Z"}), encoding="utf-8")
        rt = {
            "pools": [
                {
                    "name": "claude-code",
                    "harness": "claude-code",
                    "paused": False,
                    "cooling_down": False,
                    "binary_available": True,
                    "running_count": 1,
                    "workers": [
                        {
                            "worker": "m",
                            "running": False,
                            "cooling_down": False,
                            "exit_code": 1,
                            "pid": 1111,
                            "started_at": "2027-01-01T00:00:00Z",
                            "log_path": str(log_m),
                            "record_path": str(rec_m),
                        },
                        {"worker": "n", "running": True, "cooling_down": False, "pid": 2222},
                    ],
                }
            ]
        }
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value={"overseers": []}),
            mock.patch.object(dispatch_mod, "start_pool_workers", return_value={"ok": True, "workers": [{"worker": "m", "status": "started"}]}) as m_start,
            mock.patch("lts_fleet.safety_triggers.handle_worker_api_safety_refusal", return_value={"recorded": False, "released": []}) as m_handle,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
            m_handle.assert_called_once()
            m_start.assert_not_called()

        st_obj = json.loads((self.cfg.paths.claims_dir / ".hygiene_state.json").read_text(encoding="utf-8"))
        ent = st_obj["suppressed_workers"]["claude-code:m"]
        self.assertGreater(ent["retry_after_epoch"], now)

        # Backdate retry_after_epoch into the past -> next tick must revive without re-suppressing or re-emitting
        ent["retry_after_epoch"] = now - 5.0
        (self.cfg.paths.claims_dir / ".hygiene_state.json").write_text(json.dumps(st_obj), encoding="utf-8")
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value={"overseers": []}),
            mock.patch.object(dispatch_mod, "start_pool_workers", return_value={"ok": True, "workers": [{"worker": "m", "status": "started"}]}) as m_start2,
            mock.patch("lts_fleet.safety_triggers.handle_worker_api_safety_refusal") as m_handle2,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
            m_start2.assert_called_once_with(self.cfg, "claude-code", workers={"m"})
            m_handle2.assert_not_called()

    def test_recover_wedged_submitters_respects_active_compile_slot_and_bounces_wedged(self) -> None:
        now = time.time()
        pf = self.cfg.paths.handoff_processing / "submitter-8__12345_test.json"
        pf.write_text(json.dumps({"problem": "oeis-a000001"}), encoding="utf-8")
        os.utime(pf, (now - 1500.0, now - 1500.0))
        sub_log = self.cfg.paths.daemon_logs_dir / "submitter-8.log"
        sub_log.write_text("waiting\n", encoding="utf-8")
        os.utime(sub_log, (now - 1000.0, now - 1000.0))

        state: dict = {}
        fake_ds = {"daemons": [{"name": "submitter-8", "running": True}]}

        # Active compile slot -> must NOT bounce
        with (
            mock.patch.object(hygiene, "_active_submitter_compile_workers", return_value={"submitter-8"}),
            mock.patch("lts_fleet.daemon_ctl.daemon_status", return_value=fake_ds),
            mock.patch("lts_fleet.daemon_ctl.stop_named_daemon") as m_stop,
            mock.patch("lts_fleet.daemon_ctl.up_fleet") as m_up,
        ):
            res_busy = hygiene._recover_wedged_submitters(self.cfg, now=now, halt={}, prov_live=False, state=state)
        self.assertEqual(res_busy, [])
        m_stop.assert_not_called()
        m_up.assert_not_called()

        # No active compile slot + silent log -> bounces, requeues, restarts, enforces cooldown
        with (
            mock.patch.object(hygiene, "_active_submitter_compile_workers", return_value=set()),
            mock.patch("lts_fleet.daemon_ctl.daemon_status", return_value=fake_ds),
            mock.patch("lts_fleet.daemon_ctl.stop_named_daemon", return_value={"ok": True}) as m_stop2,
            mock.patch("lts_fleet.daemon_ctl.up_fleet", return_value={"ok": True}) as m_up2,
        ):
            res_ok = hygiene._recover_wedged_submitters(self.cfg, now=now, halt={}, prov_live=False, state=state)
        self.assertEqual(len(res_ok), 1)
        self.assertEqual(res_ok[0]["submitter"], "submitter-8")
        self.assertEqual(res_ok[0]["requeued"], ["12345_test.json"])
        self.assertTrue((self.cfg.paths.handoff_pending / "12345_test.json").is_file())
        m_stop2.assert_called_once()
        m_up2.assert_called_once()

        # Second call inside cooldown -> skipped
        pf2 = self.cfg.paths.handoff_processing / "submitter-8__99999_test.json"
        pf2.write_text("{}", encoding="utf-8")
        os.utime(pf2, (now - 1500.0, now - 1500.0))
        with (
            mock.patch.object(hygiene, "_active_submitter_compile_workers", return_value=set()),
            mock.patch("lts_fleet.daemon_ctl.daemon_status", return_value=fake_ds),
            mock.patch("lts_fleet.daemon_ctl.stop_named_daemon") as m_stop3,
        ):
            res_cd = hygiene._recover_wedged_submitters(self.cfg, now=now + 60.0, halt={}, prov_live=False, state=state)
        self.assertEqual(res_cd, [])
        m_stop3.assert_not_called()

    def test_mcp_recovery_tools_role_and_boundary_guards(self) -> None:
        self.assertNotIn("fleet_worker_restart", mcp_server._SOLVER_ALLOWED_TOOLS)
        self.assertNotIn("fleet_submitter_bounce", mcp_server._SOLVER_ALLOWED_TOOLS)
        self.assertEqual(len(mcp_server._SOLVER_ALLOWED_TOOLS), 23)

        solver_srv = mcp_server.FleetMcpDispatcher(self.cfg, role="solver")
        with self.assertRaises(ValueError):
            solver_srv._tool_worker_restart({"pool": "claude-code", "reason": "test"})
        with self.assertRaises(ValueError):
            solver_srv._tool_submitter_bounce({"submitter": "submitter-2", "reason": "test"})

        ov_srv = mcp_server.FleetMcpDispatcher(self.cfg, role="overseer")
        with mock.patch.dict(os.environ, {"LTS_HARNESS": "claude-code"}):
            with self.assertRaises(ValueError):
                ov_srv._tool_worker_restart({"pool": "codex", "reason": "wrong harness"})

            hyg_p = self.cfg.paths.claims_dir / ".hygiene_state.json"
            hyg_p.write_text(json.dumps({"suppressed_workers": {"claude-code:m": {"reason": "safety_refusal"}}}), encoding="utf-8")
            fake_rt = {
                "pools": [
                    {
                        "name": "claude-code",
                        "harness": "claude-code",
                        "workers": [
                            {"worker": "m", "running": False, "cooling_down": False},
                            {"worker": "n", "running": True, "cooling_down": False},
                        ],
                    }
                ]
            }
            with (
                mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=fake_rt),
                mock.patch.object(dispatch_mod, "start_pool_workers", return_value={"ok": True, "workers": [{"worker": "m", "status": "started"}]}) as m_start,
            ):
                r = ov_srv._tool_worker_restart({"pool": "claude-code", "workers": ["m"], "reason": "revive"})
            self.assertTrue(r["ok"])
            self.assertEqual(r["restarted"], ["m"])
            m_start.assert_called_once_with(mock.ANY, "claude-code", workers={"m"})
            after_st = json.loads(hyg_p.read_text(encoding="utf-8"))
            self.assertNotIn("claude-code:m", after_st["suppressed_workers"])

        # Submitter bounce refuses active compile slot unless force=True
        self.cfg.paths.slots_dir.mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.slots_dir / "slot_0.lock").write_text(
            json.dumps({"worker": "submitter-2"}), encoding="utf-8"
        )
        with mock.patch("lts_fleet.resources.snapshot_remote_compile_slots", return_value=[]):
            with self.assertRaises(ValueError):
                ov_srv._tool_submitter_bounce({"submitter": "submitter-2", "reason": "stuck"})

        pf = self.cfg.paths.handoff_processing / "submitter-2__555_x.json"
        pf.write_text("{}", encoding="utf-8")
        with (
            mock.patch("lts_fleet.daemon_ctl.stop_named_daemon", return_value={"ok": True}),
            mock.patch("lts_fleet.daemon_ctl.up_fleet", return_value={"ok": True}),
        ):
            rb = ov_srv._tool_submitter_bounce({"submitter": "submitter-2", "force": True, "reason": "forced bounce"})
        self.assertTrue(rb["ok"])
        self.assertEqual(rb["requeued"], ["555_x.json"])
        self.assertTrue((self.cfg.paths.handoff_pending / "555_x.json").is_file())

    def test_profile_sync_open_rejections_held_priority_and_credit_env(self) -> None:
        self.assertEqual(profile_sync._MAX_PROOFS_PAGES, 30)
        payload = json.dumps(
            {
                "submissions": [
                    {
                        "id": "mo-12345.R1.H1",
                        "state": "rejected",
                        "reason": "already on main: another proof was merged first",
                    },
                    {
                        "id": "mo-99999",
                        "state": "rejected",
                        "reason": "compile timeout",
                    },
                ]
            }
        )
        with mock.patch.object(profile_sync, "http_get_text", return_value=(200, payload)):
            res = profile_sync._sync_open_rejections_to_raced_cache(self.cfg, "demo-user")
        self.assertEqual(res["synced"], 1)
        rc_txt = self.cfg.paths.raced_cache_file.read_text(encoding="utf-8")
        self.assertIn("mo-12345.R1.H1", rc_txt)
        self.assertNotIn("mo-99999", rc_txt)

        # held_priority.json feeds discover._ours_done_and_held_problems
        (self.cfg.paths.claims_dir / "held_priority.json").write_text(
            json.dumps({"ids": ["oeis-a999999.R1.H2", "oeis-a111111.R1"]}), encoding="utf-8"
        )
        _ours, held = discover._ours_done_and_held_problems(self.cfg)
        self.assertIn("oeis-a999999.R1.H2", held)
        self.assertNotIn("oeis-a111111.R1", held)

        # resolve_oma_env populates non-empty OMA_AGENT and OMA_MODEL
        env = self.cfg.resolve_oma_env(self.root / "fc", create_shims=False)
        self.assertTrue(env.get("OMA_AGENT") and env["OMA_AGENT"] != "unknown")
        self.assertTrue(env.get("OMA_MODEL") and env["OMA_MODEL"] != "unknown")

    def test_find_unmerged_parent_reductions(self) -> None:
        sub_oma = self.root / "oma"
        sub_oma.mkdir(parents=True)
        # No upstream/main ref -> returns ([], False) so offline repos aren't blocked
        with mock.patch.object(submitter, "run_managed_subprocess", return_value=mock.Mock(returncode=1)):
            missing, has_ref = submitter._find_unmerged_parent_reductions(
                sub_oma, "oeis-a123.R1.H1.R2.H1", git_bin="git", git_env={}
            )
        self.assertEqual((missing, has_ref), ([], False))

        # upstream/main exists and R1.lean is missing while R1.H1.R2 exists
        def fake_git(cmd, env=None, timeout=10):
            if "rev-parse" in cmd:
                return mock.Mock(returncode=0)
            target = cmd[-1]
            if target.endswith("oeis-a123.R1.lean"):
                return mock.Mock(returncode=1)
            return mock.Mock(returncode=0)

        with mock.patch.object(submitter, "run_managed_subprocess", side_effect=fake_git):
            missing, has_ref = submitter._find_unmerged_parent_reductions(
                sub_oma, "oeis-a123.R1.H1.R2.H1", git_bin="git", git_env={}
            )
        self.assertTrue(has_ref)
        self.assertEqual(missing, ["oeis-a123.R1"])


if __name__ == "__main__":
    unittest.main()
