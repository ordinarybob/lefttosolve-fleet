"""Regression tests for Claude blank session logs, RuntimeWarning spam, screening/recycling, and refusal handling."""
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

from lts_fleet import claims, discover, hygiene, safety_triggers, transcript_feed
from lts_fleet.config import FleetConfig
from lts_fleet.harnesses import dispatch as dispatch_mod


class ClaudeSessionAndScreeningFixesTests(unittest.TestCase):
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
                        "name": "claude-code",
                        "harness": "claude-code",
                        "model": "claude-opus-5-6",
                        "effort": "xhigh",
                        "workers": 2,
                        "tier": "any",
                        "worker_names": ["m", "x"],
                    },
                ],
                "discovery": {"statement_auditor": False, "max_depth": 9, "block_depth_gte": 10},
            },
            cfg_path,
        )
        cfg_path.write_text(json.dumps(self.cfg.data, indent=2), encoding="utf-8")
        self.cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.daemon_logs_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.oma_root.mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "data").mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        transcript_feed._MATCH_CACHE.clear()
        transcript_feed._CLAUDE_SCAN_CACHE.clear()
        transcript_feed._PARSED_TX_CACHE.clear()
        self._tmp.cleanup()

    def test_exec_main_emits_zero_runpy_runtime_warnings(self) -> None:
        rec_path = self.cfg.paths.daemons_dir / "pool_claude-code_x.json"
        rec_path.write_text(json.dumps({"pid": 1, "worker": "x"}), encoding="utf-8")
        repo_root = str(Path(__file__).resolve().parent.parent)
        env = dict(os.environ)
        env["PYTHONPATH"] = repo_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        res = subprocess.run(
            [
                sys.executable,
                "-W",
                "error",
                "-m",
                "lts_fleet.harnesses._exec_main",
                "--worker-exec",
                "--record",
                str(rec_path),
                "--",
                sys.executable,
                "-c",
                "print('exec_ok')",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
        )
        self.assertEqual(res.returncode, 0, f"stderr={res.stderr}")
        self.assertIn("exec_ok", res.stdout)
        self.assertNotIn("RuntimeWarning", res.stderr)
        self.assertNotIn("found in sys.modules", res.stderr)

    def test_parse_cli_filters_runpy_warning_and_claude_live_jsonl_merges(self) -> None:
        raw_log = (
            "=== lts-fleet pool start @ 2027-01-01T07:32:18Z | cwd=G:\\ws ===\n"
            "<frozen runpy>:128: RuntimeWarning: 'lts_fleet.harnesses.dispatch' found in sys.modules "
            "after import of package 'lts_fleet.harnesses', but prior to execution of "
            "'lts_fleet.harnesses.dispatch'; this may result in unpredictable behaviour\n"
        )
        cli_entries, _ = transcript_feed.parse_cli_session_log(raw_log, harness="claude-code")
        joined = " ".join(str(e.get("body") or "") + str(e.get("title") or "") for e in cli_entries)
        self.assertNotIn("found in sys.modules", joined)
        self.assertNotIn("RuntimeWarning", joined)

        # Build matching fake Claude JSONL for solver-x and overseer:claude-code
        fake_home = self.root / "fake_home"
        proj = fake_home / ".claude" / "projects" / "ws-proj"
        proj.mkdir(parents=True, exist_ok=True)
        ws_norm = str(self.cfg.paths.root)

        log_x = self.cfg.paths.daemon_logs_dir / "pool_claude-code_x.log"
        log_x.write_text(
            raw_log + "API Error: Opus 5.6's safeguards flagged this message\nDetails: `[cryptanalysis]`\n",
            encoding="utf-8",
        )
        jl_x = proj / "solver-x-session.jsonl"
        jl_x.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "type": "user",
                            "timestamp": "2027-01-01T07:32:19Z",
                            "cwd": ws_norm,
                            "message": {"role": "user", "content": "Read prompts/ready/solver-x.md and run as solver worker x"},
                        }
                    ),
                    json.dumps(
                        {
                            "type": "assistant",
                            "timestamp": "2027-01-01T07:32:20Z",
                            "message": {"model": "claude-opus-5-5", "content": [{"type": "text", "text": "Checking queue."}]},
                        }
                    ),
                    json.dumps(
                        {
                            "type": "assistant",
                            "timestamp": "2027-01-01T07:32:21Z",
                            "message": {"model": "claude-opus-5-6", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "lts-fleet claim list"}}]},
                        }
                    ),
                    json.dumps(
                        {
                            "type": "assistant",
                            "timestamp": "2027-01-01T07:32:22Z",
                            "message": {"model": "<synthetic>", "content": [{"type": "text", "text": "synthetic line"}]},
                        }
                    ),
                    json.dumps(
                        {
                            "type": "system",
                            "subtype": "informational",
                            "timestamp": "2027-01-01T07:32:23Z",
                            "content": "Opus 5.6's safeguards stopped the response above",
                        }
                    ),
                    json.dumps(
                        {
                            "type": "system",
                            "subtype": "model_refusal_no_fallback",
                            "timestamp": "2027-01-01T07:32:24Z",
                            "apiRefusalCategory": "cryptanalysis",
                            "apiRefusalExplanation": "Over-flagged math proof work.",
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        now = time.time()
        os.utime(jl_x, (now, now))
        os.utime(log_x, (now + 1.0, now + 1.0))

        # Overseer log + matching JSONL
        log_ov = self.cfg.paths.daemon_logs_dir / "overseer_claude-code.log"
        log_ov.write_text(raw_log, encoding="utf-8")
        jl_ov = proj / "overseer-session.jsonl"
        jl_ov.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "type": "user",
                            "timestamp": "2027-01-01T07:32:19Z",
                            "cwd": ws_norm,
                            "message": {"role": "user", "content": "# LeftToSolve Fleet Overseer Prompt\nRead overseer.md"},
                        }
                    ),
                    json.dumps(
                        {
                            "type": "assistant",
                            "timestamp": "2027-01-01T07:32:25Z",
                            "message": {"model": "claude-opus-5-6", "content": [{"type": "text", "text": "Overseer auditing."}]},
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        os.utime(jl_ov, (now, now))

        env_clean = {k: v for k, v in os.environ.items() if k != "LTS_FLEET_NO_EXTERNAL_SESSION_PROBE"}
        env_clean["CLAUDE_CONFIG_DIR"] = str(fake_home / ".claude")
        with (
            mock.patch.dict(os.environ, env_clean, clear=True),
            mock.patch("pathlib.Path.home", return_value=fake_home),
        ):
            tx_x = transcript_feed.read_feed_transcript(
                self.cfg,
                "solver:x",
                pool_status={"pools": [{"name": "claude-code", "workers": [{"worker": "x", "running": True}]}]},
            )
            tx_ov = transcript_feed.read_feed_transcript(
                self.cfg,
                "overseer:claude-code",
                overseer_status={"overseers": [{"harness": "claude-code", "running": True}]},
            )

        self.assertEqual(tx_x["source"], "claude_jsonl")
        self.assertEqual(tx_x["model"], "claude-opus-5-6")
        self.assertTrue(tx_x["live"])
        titles = [e.get("title") for e in tx_x["entries"]]
        self.assertIn("Safeguard Notice", titles)
        self.assertIn("API Safeguard Refusal", titles)
        self.assertTrue(any("API Error" in str(e.get("body") or "") for e in tx_x["entries"]))
        self.assertFalse(any("found in sys.modules" in str(e.get("body") or "") for e in tx_x["entries"]))

        self.assertEqual(tx_ov["source"], "claude_jsonl")
        self.assertEqual(tx_ov["model"], "claude-opus-5-6")
        self.assertTrue(any("Overseer auditing." in str(e.get("body") or "") for e in tx_ov["entries"]))

        # Hermetic env flag falls back cleanly to cli_log
        with mock.patch.dict(os.environ, {"LTS_FLEET_NO_EXTERNAL_SESSION_PROBE": "1"}):
            tx_fb = transcript_feed.read_feed_transcript(
                self.cfg,
                "solver:x",
                pool_status={"pools": [{"name": "claude-code", "workers": [{"worker": "x", "running": True}]}]},
            )
        self.assertEqual(tx_fb["source"], "cli_log")

    def test_grade_candidate_tier_depth_and_compact_roots(self) -> None:
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "tree", "tier": "P0_own_partial", "open_leaves": 1, "depth": 6}
            ),
            "T3",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "tree", "tier": "P0_own_partial", "open_leaves": 1, "depth": 2, "prior_attempts": 0}
            ),
            "T1",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "root", "kind": "community", "difficulty": 50, "file_size": 1200, "has_reductions": False, "prior_attempts": 0}
            ),
            "T1",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "tree", "tier": "P0_own_partial", "open_leaves": 1, "depth": 2, "prior_attempts": 2}
            ),
            "T2",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "rescue", "proven_helpers": 1, "depth": 5, "prior_attempts": 3}
            ),
            "T1",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "tree", "kind": "known", "open_leaves": 1, "depth": 5, "prior_attempts": 0}
            ),
            "T2",
        )

    def test_next_targets_prioritizes_untried_over_self_attempted_and_strips_internal_keys(self) -> None:
        discover.save_fleet_strategy(
            self.cfg,
            {"worker_overrides": {"x": {"prefer_tiers": ["T1"], "source": "auto"}}},
            updated_by="hygiene_auto_tier",
        )
        now = time.time()
        # Expired attempt notes so targets stay eligible but carry prior_attempts + solver attribution
        notes = [
            {
                "problem": "p-self.R1.H1",
                "solver": "x",
                "note": "breaks_at: prior attempt by x",
                "ts": "2026-12-30T00:00:00Z",
                "ts_epoch": now - 86400,
                "attempt": 1,
                "cooldown_until_epoch": 0.0,
            },
            {
                "problem": "p-other.R1.H1",
                "solver": "m",
                "note": "breaks_at: prior attempt by m",
                "ts": "2026-12-30T00:00:00Z",
                "ts_epoch": now - 86400,
                "attempt": 1,
                "cooldown_until_epoch": 0.0,
            },
        ]
        self.cfg.paths.attempt_notes_file.write_text(
            "\n".join(json.dumps(n) for n in notes) + "\n", encoding="utf-8"
        )
        tree_q = {
            "refreshed_epoch": 9_999_999_999.0,
            "items": [
                {
                    "tier": "P0_own_partial",
                    "rid": "p-self.R1",
                    "root": "p-self",
                    "kind": "known",
                    "depth": 1,
                    "hs_verified": True,
                    "open_hs": ["H1"],
                    "targets": ["p-self.R1.H1"],
                    "tractability_score": 99.0,
                    "file_size": 1000,
                },
                {
                    "tier": "P0_own_partial",
                    "rid": "p-other.R1",
                    "root": "p-other",
                    "kind": "known",
                    "depth": 1,
                    "hs_verified": True,
                    "open_hs": ["H1"],
                    "targets": ["p-other.R1.H1"],
                    "tractability_score": 95.0,
                    "file_size": 1000,
                },
                {
                    "tier": "P2_fresh_sweep",
                    "rid": "p-fresh-unver.R1",
                    "root": "p-fresh-unver",
                    "kind": "community",
                    "depth": 2,
                    "hs_verified": False,
                    "open_hs": ["H1", "H2"],
                    "targets": ["p-fresh-unver.R1.H1"],
                    "tractability_score": 80.0,
                    "file_size": 2000,
                },
                {
                    "tier": "P2_fresh_sweep",
                    "rid": "p-fresh-ver.R1",
                    "root": "p-fresh-ver",
                    "kind": "community",
                    "depth": 2,
                    "hs_verified": True,
                    "open_hs": ["H1", "H2"],
                    "targets": ["p-fresh-ver.R1.H1"],
                    "tractability_score": 70.0,
                    "file_size": 2000,
                },
            ],
        }
        self.cfg.paths.tree_queue.parent.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.tree_queue.write_text(json.dumps(tree_q), encoding="utf-8")

        with mock.patch.object(discover, "_fetch_unregistered_rids", return_value=set()):
            res = discover.next_targets(
                self.cfg, worker="x", mode="tree", top=10, live_pending_check=False, unsharded=True
            )
        self.assertEqual(
            [c["target"] for c in res],
            ["p-fresh-ver.R1.H1", "p-fresh-unver.R1.H1", "p-other.R1.H1", "p-self.R1.H1"],
        )
        for c in res:
            self.assertFalse(any(k.startswith("_") for k in c), f"internal key leaked: {c}")

    def test_check_live_race_status_deduplicates_identical_errors(self) -> None:
        with (
            mock.patch.object(
                claims,
                "query_pending_earliest_status",
                return_value=({}, False, "shared API rate-limit backoff active"),
            ),
            mock.patch.object(
                claims,
                "query_desk_taken",
                return_value=({}, False, "shared API rate-limit backoff active"),
            ),
        ):
            _, ok, err = claims.check_live_race_status(self.cfg, ["oeis-a000001"], update_cache=False)
        self.assertFalse(ok)
        self.assertEqual(err, "shared API rate-limit backoff active")

    def test_safety_refusal_detection_resumed_claim_and_transient_backoff(self) -> None:
        snippet = (
            "<frozen runpy>:128: RuntimeWarning: 'lts_fleet.harnesses.dispatch' found in sys.modules\n"
            "API Error: Opus 5.6's safeguards flagged this message (https://www.anthropic.com/legal/aup).\n"
            "Try rephrasing the request in a new session or change your model.\n"
            "Details: `[cryptanalysis]`\n"
            "Request ID: req_123\n"
        )
        hit = safety_triggers.detect_api_safety_refusal(1, snippet)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["trigger_type"], "cyber")

        sp_ns = 1_700_000_010_000_000_000
        old_claimed_ns = sp_ns - 60_000_000_000
        resumed_lk = {"claimed_ns": old_claimed_ns, "mtime_ns": sp_ns + 10_000_000_000, "pid": 999}
        untouched_lk = {"claimed_ns": old_claimed_ns, "mtime_ns": sp_ns + 1_000_000_000, "pid": 999}
        self.assertTrue(
            safety_triggers._lock_belongs_to_spawned_worker(
                resumed_lk, worker_pid=1234, spawned_ns=sp_ns, is_startup_crash=None
            )
        )
        self.assertFalse(
            safety_triggers._lock_belongs_to_spawned_worker(
                resumed_lk, worker_pid=1234, spawned_ns=sp_ns, is_startup_crash=True
            )
        )
        self.assertFalse(
            safety_triggers._lock_belongs_to_spawned_worker(
                untouched_lk, worker_pid=1234, spawned_ns=sp_ns, is_startup_crash=None
            )
        )

        # Transient zero-target refusal backoff is capped at <= 120s
        now = time.time()
        log_m = self.cfg.paths.daemon_logs_dir / "pool_claude-code_m.log"
        log_m.write_text(snippet, encoding="utf-8")
        rec_m = self.cfg.paths.daemons_dir / "pool_claude-code_m.json"
        rec_m.write_text(
            json.dumps({"pid": 1111, "exit_code": 1, "started_at": "2027-01-01T00:00:00Z"}),
            encoding="utf-8",
        )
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
                        {"worker": "x", "running": True, "cooling_down": False, "pid": 2222},
                    ],
                }
            ]
        }
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value={"overseers": []}),
            mock.patch.object(dispatch_mod, "start_pool_workers", return_value={"ok": True, "workers": []}),
            mock.patch(
                "lts_fleet.safety_triggers.handle_worker_api_safety_refusal",
                return_value={"recorded": False, "released": []},
            ),
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)

        st_obj = json.loads((self.cfg.paths.claims_dir / ".hygiene_state.json").read_text(encoding="utf-8"))
        ent = st_obj["suppressed_workers"]["claude-code:m"]
        backoff_s = ent["retry_after_epoch"] - now
        self.assertGreaterEqual(backoff_s, 25.0)
        self.assertLessEqual(backoff_s, 130.0)


if __name__ == "__main__":
    unittest.main()
