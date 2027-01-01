"""Tests for Layer-2 Hygiene/Overseer self-healing and profile/rejection-leak fixes."""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from lts_fleet import discover, hygiene, mcp_server, profile_sync, submitter
from lts_fleet.config import FleetConfig
from lts_fleet.harnesses import dispatch as dispatch_mod
from lts_fleet.resources import host_boot_id, process_start_id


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

        # upstream/main exists: ls-tree --name-only runs with GIT_NO_LAZY_FETCH=1 (never cat-file blob fetch)
        seen_cmds: list[list[str]] = []
        seen_envs: list[dict[str, str]] = []

        def fake_git(cmd, env=None, timeout=10):
            seen_cmds.append(list(cmd))
            seen_envs.append(dict(env or {}))
            if "rev-parse" in cmd:
                return mock.Mock(returncode=0, stdout="abc123\n")
            return mock.Mock(returncode=0, stdout="reductions/oeis-a123.R1.H1.R2.lean\n")

        with mock.patch.object(submitter, "run_managed_subprocess", side_effect=fake_git):
            missing, has_ref = submitter._find_unmerged_parent_reductions(
                sub_oma, "oeis-a123.R1.H1.R2.H1", git_bin="git", git_env={}
            )
        self.assertTrue(has_ref)
        self.assertEqual(missing, ["oeis-a123.R1"])
        self.assertIn("ls-tree", seen_cmds[-1])
        self.assertNotIn("cat-file", seen_cmds[-1])
        self.assertEqual(seen_envs[-1].get("GIT_NO_LAZY_FETCH"), "1")

        # ls-tree failure returns ([], False) instead of falsely refusing a valid parent
        def fake_git_fail(cmd, env=None, timeout=10):
            if "rev-parse" in cmd:
                return mock.Mock(returncode=0, stdout="abc123\n")
            return mock.Mock(returncode=128, stdout="")

        with mock.patch.object(submitter, "run_managed_subprocess", side_effect=fake_git_fail):
            missing_f, has_ref_f = submitter._find_unmerged_parent_reductions(
                sub_oma, "oeis-a123.R1.H1.R2.H1", git_bin="git", git_env={}
            )
        self.assertEqual((missing_f, has_ref_f), ([], False))

    def test_python3_shim_fast_upstream_rewrite_and_passthrough(self) -> None:
        bash = self.cfg.resolve_bash()
        if not bash:
            self.skipTest("bash not available")
        shim_dir = self.root / "shims_fu"
        self.cfg.ensure_tool_shims(shim_dir=shim_dir, create=True)
        py_shim = shim_dir / "python3"
        self.assertTrue(py_shim.is_file())
        url = "https://github.com/lefttosolve2/open-math-agents.git"
        ref = "+refs/heads/main:refs/oma/upstream/lefttosolve2/open-math-agents"
        env = os.environ.copy()
        env.update(
            {
                "LTS_OMA_FAST_UPSTREAM_URL": url,
                "LTS_OMA_FAST_UPSTREAM_REMOTE": "upstream",
                "LTS_OMA_FAST_UPSTREAM_SHALLOW": "1",
                "LTS_OMA_FAST_UPSTREAM_BLOBLESS": "1",
            }
        )
        # 1) Exact oma.sh git_net fetch call is rewritten to remote + --depth=1 --filter=blob:none
        res = subprocess.run(
            [
                bash,
                str(py_shim),
                "-I",
                "-c",
                "import json, sys; print(json.dumps(sys.argv[1:]))",
                "fetch",
                "-q",
                "--no-tags",
                "--no-write-fetch-head",
                url,
                ref,
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=True,
        )
        got = json.loads(res.stdout.strip())
        self.assertEqual(
            got,
            ["fetch", "--depth=1", "--filter=blob:none", "-q", "--no-tags", "--no-write-fetch-head", "upstream", ref],
        )

        # 2) Non-matching python3 -I -c calls pass through completely untouched
        res_pass = subprocess.run(
            [
                bash,
                str(py_shim),
                "-I",
                "-c",
                "import json, sys; print(json.dumps(sys.argv[1:]))",
                "fetch",
                "-q",
                "https://github.com/other/repo.git",
                ref,
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=True,
        )
        self.assertEqual(
            json.loads(res_pass.stdout.strip()),
            ["fetch", "-q", "https://github.com/other/repo.git", ref],
        )

        # 3) POSIX sh shim uses pure POSIX syntax (no bash arrays or [[)
        posix_dir = self.root / "shims_posix"
        with mock.patch("lts_fleet.config.sys.platform", "linux"):
            self.cfg.ensure_tool_shims(shim_dir=posix_dir, create=True)
        posix_txt = (posix_dir / "python3").read_text(encoding="utf-8")
        self.assertTrue(posix_txt.startswith("#!/bin/sh\n"))
        self.assertNotIn("[[", posix_txt)
        self.assertNotIn("_lts_fu_out=(", posix_txt)
        chk = subprocess.run([bash, "-n", str(posix_dir / "python3")], capture_output=True, text=True, timeout=10)
        self.assertEqual(chk.returncode, 0, chk.stderr)

    def test_resolve_oma_env_send_vs_check_timeouts(self) -> None:
        fc = self.root / "fc"
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OMA_GIT_TIMEOUT", None)
            os.environ.pop("OMA_HINT_SECONDS", None)
            env_chk = self.cfg.resolve_oma_env(fc, disable_auto_send=True, create_shims=False)
            self.assertEqual(env_chk["OMA_GIT_TIMEOUT"], "90")
            self.assertNotIn("OMA_HINT_SECONDS", env_chk)
            env_snd = self.cfg.resolve_oma_env(fc, disable_auto_send=False, create_shims=False)
            self.assertEqual(env_snd["OMA_GIT_TIMEOUT"], "240")
            self.assertEqual(env_snd["OMA_HINT_SECONDS"], "15")

    def test_run_oma_send_sets_fast_upstream_env_and_updates_ref(self) -> None:
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        sub_fc = self.cfg.paths.submitter_fc("submitter")
        (sub_oma / "tools").mkdir(parents=True, exist_ok=True)
        (sub_oma / "tools" / "oma.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (sub_oma / ".oma" / "batch").mkdir(parents=True, exist_ok=True)
        sub_fc.mkdir(parents=True, exist_ok=True)
        sha = "b" * 40
        seen_env: dict[str, str] = {}
        cmds: list[list[str]] = []

        def _fake_run(cmd, env=None, timeout=None, **_kw):
            cmds.append(list(cmd))
            if str(cmd[-1]) == "send":
                seen_env.update(env or {})
                return mock.Mock(returncode=0, stdout="ok", stderr="", timed_out=False)
            if "rev-parse" in cmd:
                return mock.Mock(returncode=0, stdout=sha + "\n", stderr="", timed_out=False)
            return mock.Mock(returncode=0, stdout="", stderr="", timed_out=False)

        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(self.cfg, "resolve_bash", return_value="bash"),
            mock.patch.object(self.cfg, "tool_bin", return_value="git"),
            mock.patch.object(submitter, "_resolve_git_remote_url", return_value="https://github.com/lefttosolve2/open-math-agents"),
            mock.patch.object(submitter, "_repo_is_shallow", return_value=True),
            mock.patch.object(submitter, "_repo_upstream_is_blobless", return_value=True),
            mock.patch.object(submitter, "_cleanup_dead_batch_locks", return_value=[]),
            mock.patch.object(submitter, "_record_upstream_fetch_ok") as m_ok,
            mock.patch.object(submitter, "run_managed_subprocess", side_effect=_fake_run),
        ):
            os.environ.pop("OMA_GIT_TIMEOUT", None)
            rc, _ = submitter._run_oma_send(self.cfg, sub_oma, sub_fc, 240, skip_pre_fetch=True)
        self.assertEqual(rc, 0)
        self.assertEqual(seen_env["OMA_GIT_TIMEOUT"], "210")
        self.assertEqual(seen_env["OMA_HINT_SECONDS"], "15")
        self.assertEqual(seen_env["LTS_OMA_FAST_UPSTREAM_URL"], "https://github.com/lefttosolve2/open-math-agents.git")
        self.assertEqual(seen_env["LTS_OMA_FAST_UPSTREAM_REMOTE"], "upstream")
        self.assertEqual(seen_env["LTS_OMA_FAST_UPSTREAM_SHALLOW"], "1")
        self.assertEqual(seen_env["LTS_OMA_FAST_UPSTREAM_BLOBLESS"], "1")
        self.assertTrue(
            any("update-ref" in c and "refs/remotes/upstream/main" in c and sha in c for c in cmds),
            cmds,
        )
        m_ok.assert_called_once()

        # Non-shallow, non-blobless repo does NOT set LTS_OMA_FAST_UPSTREAM_URL
        seen_env.clear()
        with (
            mock.patch.object(self.cfg, "resolve_bash", return_value="bash"),
            mock.patch.object(self.cfg, "tool_bin", return_value="git"),
            mock.patch.object(submitter, "_resolve_git_remote_url", return_value="https://github.com/lefttosolve2/open-math-agents.git"),
            mock.patch.object(submitter, "_repo_is_shallow", return_value=False),
            mock.patch.object(submitter, "_repo_upstream_is_blobless", return_value=False),
            mock.patch.object(submitter, "_cleanup_dead_batch_locks", return_value=[]),
            mock.patch.object(submitter, "run_managed_subprocess", side_effect=_fake_run),
        ):
            submitter._run_oma_send(self.cfg, sub_oma, sub_fc, 240, skip_pre_fetch=True)
        self.assertNotIn("LTS_OMA_FAST_UPSTREAM_URL", seen_env)

        # Direct pure-Python check of _repo_upstream_is_blobless against .git/config
        cfg_repo = self.root / "blobless_repo"
        (cfg_repo / ".git").mkdir(parents=True, exist_ok=True)
        (cfg_repo / ".git" / "config").write_text(
            '[core]\n\trepositoryformatversion = 1\n[remote "upstream"]\n\tpromisor = true\n\tpartialclonefilter = blob:none\n',
            encoding="utf-8",
        )
        self.assertTrue(submitter._repo_upstream_is_blobless(cfg_repo))
        (cfg_repo / ".git" / "config").write_text(
            '[remote "upstream"]\n\tpromisor = false\n\tpartialclonefilter = blob:none\n',
            encoding="utf-8",
        )
        self.assertFalse(submitter._repo_upstream_is_blobless(cfg_repo))

    def test_submitter_drains_backlog_before_claiming_and_caps_failure_cooldown(self) -> None:
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        batch_dir = sub_oma / ".oma" / "batch"
        batch_dir.mkdir(parents=True, exist_ok=True)
        (batch_dir / "sending.tsv").write_text(
            "1000\tproofs/stuck.lean\t" + ("a" * 40) + "\tstuck\tnone\n", encoding="utf-8"
        )
        pending_file = self.cfg.paths.handoff_pending / "999_new_item.json"
        pending_file.parent.mkdir(parents=True, exist_ok=True)
        pending_file.write_text(json.dumps({"worker": "a", "problem_id": "new_item"}), encoding="utf-8")
        stop_file = self.cfg.paths.daemons_dir / "submitter.stop"
        stop_file.parent.mkdir(parents=True, exist_ok=True)
        my_stop = json.dumps({"pid": os.getpid(), "boot_id": host_boot_id(), "proc_start": process_start_id(os.getpid())})
        clock = [1000.0]
        calls = {"n": 0}
        pending_existed_during_send: list[bool] = []

        def _fake_sleep(sec: float) -> None:
            clock[0] += max(0.01, float(sec))

        def _fake_send(*_a, **_kw) -> tuple[int, str]:
            calls["n"] += 1
            pending_existed_during_send.append(pending_file.is_file())
            if calls["n"] >= 5:
                stop_file.write_text(my_stop, encoding="utf-8")
            return 1, "transient network error"

        buf = io.StringIO()
        stub = mock.Mock(name="stub")
        stub.name = "stub"
        with (
            mock.patch.object(submitter, "load_backend", return_value=stub),
            mock.patch.object(submitter, "_run_oma_send", side_effect=_fake_send),
            mock.patch.object(submitter, "_prune_conflicted_atomic_rows_before_send", return_value=[]),
            mock.patch.object(submitter.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(submitter.time, "sleep", side_effect=_fake_sleep),
            mock.patch.object(submitter.random, "uniform", return_value=1.0),
            contextlib.redirect_stdout(buf),
        ):
            self.assertEqual(submitter.run_submitter_daemon(self.cfg, sub_name="submitter", once=False), 0)
        stop_file.unlink(missing_ok=True)
        self.assertTrue(pending_existed_during_send[0], "backlog send must run before claiming pending handoff")
        cooldowns = [int(m.group(1)) for m in re.finditer(r"next_cooldown=(\d+)s", buf.getvalue())]
        self.assertEqual(cooldowns[:5], [60, 120, 240, 240, 240], buf.getvalue())

    def test_worker_hung_respects_claude_threshold_lean_writes_and_session_jsonl(self) -> None:
        now = time.time()
        old_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 2000.0))
        log_old = self.root / "old.log"
        log_old.write_text("old\n", encoding="utf-8")
        os.utime(log_old, (now - 2000.0, now - 2000.0))

        # 1) Claude worker silent 12m (< 25m Claude threshold) -> NOT hung
        iso_12m = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 720.0))
        log_12m = self.root / "claude12.log"
        log_12m.write_text("old\n", encoding="utf-8")
        os.utime(log_12m, (now - 720.0, now - 720.0))
        self.assertIsNone(
            hygiene._worker_hung_silent_sec(
                self.cfg,
                {"worker": "m", "harness": "claude-code", "running": True, "started_at": iso_12m, "log_path": str(log_12m)},
                now=now,
                active_slot_workers=set(),
                locks_by_worker={},
            )
        )

        # 2) Claude worker silent 30m with fresh mocked session JSONL -> NOT hung
        fresh_jsonl = self.root / "sess.jsonl"
        fresh_jsonl.write_text("{}\n", encoding="utf-8")
        os.utime(fresh_jsonl, (now - 30.0, now - 30.0))
        from lts_fleet import transcript_feed

        with (
            mock.patch.dict(os.environ, {"LTS_FLEET_NO_EXTERNAL_SESSION_PROBE": "0"}),
            mock.patch.object(transcript_feed, "_match_claude_session", return_value=(("claude_jsonl", str(fresh_jsonl)), {})),
        ):
            self.assertIsNone(
                hygiene._worker_hung_silent_sec(
                    self.cfg,
                    {"worker": "m", "harness": "claude-code", "running": True, "started_at": old_iso, "log_path": str(log_old)},
                    now=now,
                    active_slot_workers=set(),
                    locks_by_worker={},
                )
            )

        # 3) Claude worker silent 30m with NO fresh session/files -> IS hung
        with mock.patch.dict(os.environ, {"LTS_FLEET_NO_EXTERNAL_SESSION_PROBE": "1"}):
            self.assertIsNotNone(
                hygiene._worker_hung_silent_sec(
                    self.cfg,
                    {"worker": "m", "harness": "claude-code", "running": True, "started_at": old_iso, "log_path": str(log_old)},
                    now=now,
                    active_slot_workers=set(),
                    locks_by_worker={},
                )
            )

        # 4) Codex worker silent 11m with fresh scratch .lean write -> NOT hung; without write -> IS hung
        iso_11m = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 660.0))
        log_11m = self.root / "codex11.log"
        log_11m.write_text("old\n", encoding="utf-8")
        os.utime(log_11m, (now - 660.0, now - 660.0))
        we_codex = {"worker": "a", "harness": "codex", "running": True, "started_at": iso_11m, "log_path": str(log_11m)}
        self.assertIsNotNone(
            hygiene._worker_hung_silent_sec(self.cfg, we_codex, now=now, active_slot_workers=set(), locks_by_worker={})
        )
        scr_dir = self.cfg.paths.worker_oma("a") / "scratch"
        scr_dir.mkdir(parents=True, exist_ok=True)
        (scr_dir / "work.lean").write_text("theorem x : True := trivial\n", encoding="utf-8")
        self.assertIsNone(
            hygiene._worker_hung_silent_sec(self.cfg, we_codex, now=now, active_slot_workers=set(), locks_by_worker={})
        )

    def test_prune_old_failed_handoffs_and_audit_flag_scoping(self) -> None:
        from lts_fleet import overseer

        now = time.time()
        fdir = self.cfg.paths.handoff_failed
        fdir.mkdir(parents=True, exist_ok=True)
        old_j = fdir / "old_fail.json"
        old_l = fdir / "old_fail.log"
        new_j = fdir / "new_fail.json"
        new_l = fdir / "new_fail.log"
        for p in (old_j, old_l):
            p.write_text("old", encoding="utf-8")
            os.utime(p, (now - 8 * 3600.0, now - 8 * 3600.0))
        for p in (new_j, new_l):
            p.write_text("new", encoding="utf-8")
            os.utime(p, (now - 120.0, now - 120.0))

        # Prune deletes >6h failed json + log while keeping fresh failures
        pruned = hygiene._prune_old_failed_handoffs(self.cfg, max_age_hours=6.0)
        self.assertEqual(pruned, 1)
        self.assertFalse(old_j.exists())
        self.assertFalse(old_l.exists())
        self.assertTrue(new_j.exists())
        self.assertTrue(new_l.exists())

        # Audit: >1h failed handoff does NOT trigger HANDOFF_FAILURES; fresh <1h DOES
        os.utime(new_j, (now - 7200.0, now - 7200.0))
        rep_stale = overseer.run_audit(self.cfg, read_only=True)
        self.assertFalse(any(f.startswith("HANDOFF_FAILURES") for f in rep_stale["fleet_flags"]), rep_stale["fleet_flags"])
        os.utime(new_j, (now - 60.0, now - 60.0))
        rep_fresh = overseer.run_audit(self.cfg, read_only=True)
        self.assertTrue(any(f.startswith("HANDOFF_FAILURES (1)") for f in rep_fresh["fleet_flags"]), rep_fresh["fleet_flags"])

        # Chained same-root atomic pending item behind processing item does NOT trigger BACKLOG_PRESSURE age
        pdir = self.cfg.paths.handoff_pending
        prdir = self.cfg.paths.handoff_processing
        pdir.mkdir(parents=True, exist_ok=True)
        prdir.mkdir(parents=True, exist_ok=True)
        proc_f = prdir / "submitter__1_solver-c_oeis-a123__atomic.json"
        proc_f.write_text(json.dumps({"bundle_type": "atomic_multi", "problem_id": "oeis-a123"}), encoding="utf-8")
        pend_f = pdir / "2_solver-c_oeis-a123__atomic.json"
        pend_f.write_text(json.dumps({"bundle_type": "atomic_multi", "problem_id": "oeis-a123"}), encoding="utf-8")
        os.utime(pend_f, (now - 3600.0, now - 3600.0))
        sub_s = overseer._submitter_summary(self.cfg)
        self.assertGreater(sub_s["oldest_pending_min"], 50.0)
        self.assertEqual(sub_s["oldest_actionable_pending_min"], 0.0)
        rep_chain = overseer.run_audit(self.cfg, read_only=True)
        self.assertFalse(any(f.startswith("BACKLOG_PRESSURE") for f in rep_chain["fleet_flags"]), rep_chain["fleet_flags"])

        # Remote configs scale continuously with worker count (no hardcoded ceiling of 16)
        big_cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "demo-user",
                "backend": {"provider": "ssh"},
                "submission": {"submitters": "auto"},
                "pools": [
                    {"name": "p1", "harness": "codex", "workers": 12},
                    {"name": "p2", "harness": "claude-code", "workers": 12},
                ],
            },
            self.root / "big.json",
        )
        self.assertEqual(big_cfg.submitter_auto_bounds, (6, 24))
        huge_cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "demo-user",
                "backend": {"provider": "ssh"},
                "submission": {"submitters": "auto"},
                "pools": [
                    {"name": "p1", "harness": "codex", "workers": 24},
                    {"name": "p2", "harness": "claude-code", "workers": 24},
                ],
            },
            self.root / "huge.json",
        )
        self.assertEqual(huge_cfg.submitter_auto_bounds, (12, 48))

    def test_claude_session_match_headless_bootstrap_and_workspace_priority(self) -> None:
        from lts_fleet import transcript_feed

        ws_dir = self.root / "ws_match_test"
        ws_dir.mkdir(parents=True, exist_ok=True)
        ws_raw = str(ws_dir)
        ws_slug = re.sub(r"[^a-z0-9]+", "-", ws_raw.lower()).strip("-")
        fake_home = self.root / "fake_home"
        proj_root = fake_home / ".claude" / "projects"
        ws_proj = proj_root / ws_slug
        ws_proj.mkdir(parents=True, exist_ok=True)

        now = time.time()
        # Write matching headless Claude solver-u session with CLAUDE.md mentioning overseer.md
        target_jsonl = ws_proj / "target-u.jsonl"
        lines = [
            json.dumps({"type": "session-owner", "sessionId": "target-u"}),
            json.dumps(
                {
                    "type": "user",
                    "message": {
                        "role": "user",
                        "content": (
                            f"Read `{ws_raw}\\prompts\\ready\\solver-u.md` "
                            "(or fetch MCP prompt `solver-u` from `lefttosolve-fleet`) "
                            "and run as solver worker `u`."
                        ),
                    },
                }
            ),
            json.dumps({"type": "attachment", "cwd": ws_raw, "text": "Docs also mention overseer.md"}),
        ]
        target_jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.utime(target_jsonl, (now - 100.0, now - 100.0))

        # Create 25 newer JSONL files in an unrelated project dir (must NOT crowd out ws_proj!)
        other_proj = proj_root / "Unrelated-Project"
        other_proj.mkdir(parents=True, exist_ok=True)
        other_ws = str(self.root / "unrelated_project")
        for i in range(25):
            fp = other_proj / f"other-{i}.jsonl"
            fp.write_text(json.dumps({"type": "user", "cwd": other_ws}) + "\n", encoding="utf-8")
            os.utime(fp, (now - i, now - i))

        with (
            mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(fake_home / ".claude")}),
            mock.patch.object(transcript_feed.Path, "home", return_value=fake_home),
        ):
            with transcript_feed._MATCH_CACHE_LOCK:
                transcript_feed._CLAUDE_SCAN_CACHE.clear()
                transcript_feed._MATCH_CACHE.clear()
            m_u, _ = transcript_feed._match_claude_session(ws_raw, role="solver", worker="u")
            m_v, _ = transcript_feed._match_claude_session(ws_raw, role="solver", worker="v")
            m_ov, _ = transcript_feed._match_claude_session(ws_raw, role="overseer", worker="")

        self.assertIsNotNone(m_u)
        self.assertEqual(Path(m_u[1]).name, "target-u.jsonl")
        self.assertIsNone(m_v)
        self.assertIsNone(m_ov)

    def test_claim_shopping_churn_audit_and_hygiene_nudge(self) -> None:
        from lts_fleet import overseer
        from lts_fleet.events import read_inbox

        now = time.time()
        ev_file = self.cfg.paths.events_file
        ev_file.parent.mkdir(parents=True, exist_ok=True)
        evs: list[dict[str, object]] = []
        # Worker a: 5 <30s non-handoff releases -> SHOULD flag CLAIM_SHOPPING_CHURN
        for i in range(5):
            pid = f"oeis-a90000{i}"
            evs.append({"ts_epoch": now - 300 + i * 20, "worker": "a", "kind": "claim", "target": pid})
            evs.append({"ts_epoch": now - 290 + i * 20, "worker": "a", "kind": "claim_release", "target": pid})
        # Worker b: 5 >=30s holds + 2 <30s handed-off releases -> must NOT flag
        for i in range(5):
            pid = f"oeis-b90000{i}"
            evs.append({"ts_epoch": now - 500 + i * 60, "worker": "b", "kind": "claim", "target": pid})
            evs.append({"ts_epoch": now - 455 + i * 60, "worker": "b", "kind": "claim_release", "target": pid})
        for i in range(2):
            pid = f"oeis-c90000{i}"
            evs.append({"ts_epoch": now - 100 + i * 20, "worker": "b", "kind": "claim", "target": pid})
            evs.append({"ts_epoch": now - 95 + i * 20, "worker": "b", "kind": "handoff", "target": pid})
            evs.append({"ts_epoch": now - 94 + i * 20, "worker": "b", "kind": "claim_release", "target": pid})
        ev_file.write_text("\n".join(json.dumps(e) for e in evs) + "\n", encoding="utf-8")

        rep = overseer.run_audit(
            self.cfg,
            window_minutes=20,
            read_only=True,
            pool_status={
                "pools": [
                    {
                        "name": "codex",
                        "mode": "cli_dispatch",
                        "workers": [
                            {"worker": "a", "running": True},
                            {"worker": "b", "running": True},
                        ],
                    }
                ]
            },
        )
        by_w = {w["worker"]: w for w in rep["workers"]}
        self.assertEqual(by_w["a"]["window_stats"]["quick_releases"], 5)
        self.assertTrue(any(f.startswith("CLAIM_SHOPPING_CHURN (5") for f in by_w["a"]["flags"]), by_w["a"]["flags"])
        self.assertEqual(by_w["b"]["window_stats"]["quick_releases"], 0)
        self.assertFalse(any(f.startswith("CLAIM_SHOPPING_CHURN") for f in by_w["b"]["flags"]), by_w["b"]["flags"])

        # Hygiene nudge sends 1 urgent Maildir advisory and respects 30m cooldown
        st: dict[str, object] = {}
        first = hygiene._nudge_claim_shopping_workers(self.cfg, audit_report=rep, now=now, state=st)
        self.assertEqual(first, ["a"])
        msgs = read_inbox(self.cfg, "a", unread_only=True)
        self.assertEqual(len(msgs), 1)
        self.assertIn("STOP off-queue scanning", msgs[0]["message"])
        second = hygiene._nudge_claim_shopping_workers(self.cfg, audit_report=rep, now=now + 60.0, state=st)
        self.assertEqual(second, [])
        third = hygiene._nudge_claim_shopping_workers(self.cfg, audit_report=rep, now=now + 1801.0, state=st)
        self.assertEqual(third, ["a"])

    def test_ls_tree_for_roots_filters_and_evicts_stale_shas(self) -> None:
        from lts_fleet import claims

        oma_dir = self.root / "oma_ls"
        oma_dir.mkdir(parents=True, exist_ok=True)
        raw_lines = [
            b"proofs/oeis-a1.lean\n",
            b"proofs/oeis-a1.R1.H1.lean\n",
            b"proofs/oeis-a1.R1.lean\n",  # reduction id in proofs/ -> ignored
            b"proofs/oeis-a1.variant.R1.H1.lean\n",  # sibling root prefix -> ignored
            b"reductions/oeis-a1.R1.lean\n",
            b"reductions/oeis-a1.variant.R1.lean\n",  # sibling root prefix -> ignored
            b"proofs/other-root.lean\n",
        ]

        class _FakeStdout(io.BytesIO):
            pass

        class _FakeProc:
            def __init__(self, lines: list[bytes]) -> None:
                self.stdout = _FakeStdout(b"".join(lines))
                self.returncode = 0

            def poll(self) -> int:
                return 0

            def wait(self, timeout: float | None = None) -> int:
                return 0

            def kill(self) -> None:
                pass

        popen_calls: list[list[str]] = []

        def _fake_popen(cmd, **_kw):
            popen_calls.append(list(cmd))
            return _FakeProc(raw_lines)

        with claims._LS_TREE_ROOT_CACHE_LOCK:
            claims._LS_TREE_ROOT_SCOPED_CACHE.clear()
            claims._LS_TREE_ROOT_CACHE.clear()

        with mock.patch.object(claims.subprocess, "Popen", side_effect=_fake_popen):
            p1, r1 = claims._load_ls_tree_for_roots(oma_dir, "git", "refs/test", "sha1", {"oeis-a1"})
            self.assertEqual(p1, {"oeis-a1", "oeis-a1.R1.H1"})
            self.assertEqual(r1, {"oeis-a1.R1"})
            self.assertEqual(len(popen_calls), 1)

            # Same SHA + root hits cache without spawning git again
            p2, r2 = claims._load_ls_tree_for_roots(oma_dir, "git", "refs/test", "sha1", {"oeis-a1"})
            self.assertEqual((p2, r2), (p1, r1))
            self.assertEqual(len(popen_calls), 1)

            # Advancing SHA drops stale sha1 entries immediately
            p3, r3 = claims._load_ls_tree_for_roots(oma_dir, "git", "refs/test", "sha2", {"oeis-a1"})
            self.assertEqual((p3, r3), (p1, r1))
            self.assertEqual(len(popen_calls), 2)
            scope_key = (str(oma_dir.resolve()), "refs/test")
            self.assertEqual(claims._LS_TREE_ROOT_SCOPED_CACHE[scope_key][0], "sha2")

        # Direct _load_ls_tree_index_by_root also evicts previous SHAs for the same (root, ref)
        fake_res = mock.Mock(returncode=0, stdout="proofs/oeis-a1.lean\nreductions/oeis-a1.R1.lean\n")
        with mock.patch.object(claims.subprocess, "run", return_value=fake_res):
            for i in range(5):
                claims._load_ls_tree_index_by_root(oma_dir, "git", "refs/test", f"sha_idx_{i}")
        self.assertEqual(len(claims._LS_TREE_ROOT_CACHE), 1)
        only_key = next(iter(claims._LS_TREE_ROOT_CACHE))
        self.assertEqual(only_key[2], "sha_idx_4")


if __name__ == "__main__":
    unittest.main()
