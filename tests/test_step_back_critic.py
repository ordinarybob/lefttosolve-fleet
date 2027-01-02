"""Regression tests for Blind Step-Back Critic, harvest ban, and rescue caps/guards."""
from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from lts_fleet import claims, overseer, profile_sync, rescue, step_back_critic, systematize
from lts_fleet.config import FleetConfig


class StepBackCriticAndGuardsTests(unittest.TestCase):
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
                        "name": "default",
                        "harness": "codex",
                        "model": "default",
                        "effort": "high",
                        "workers": 2,
                        "tier": "any",
                        "worker_names": ["a", "b"],
                    },
                    {
                        "name": "claude-code",
                        "harness": "claude-code",
                        "model": "claude-opus-5-6",
                        "effort": "xhigh",
                        "workers": 2,
                        "tier": "any",
                        "worker_names": ["m", "n"],
                    },
                ],
                "discovery": {"statement_auditor": False, "max_depth": 3, "block_depth_gte": 4},
            },
            cfg_path,
        )
        cfg_path.write_text(json.dumps(self.cfg.data, indent=2), encoding="utf-8")
        self.cfg.paths.ensure_runtime_dirs()
        (self.cfg.paths.oma_root / "data").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "statements").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "reductions").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "proofs").mkdir(parents=True, exist_ok=True)
        profile_sync._OWN_REDS_CACHE.clear()
        rescue._CATALOG_KIND_CACHE.clear()

    def tearDown(self) -> None:
        profile_sync._OWN_REDS_CACHE.clear()
        rescue._CATALOG_KIND_CACHE.clear()
        self._tmp.cleanup()

    def test_harvest_permanently_blocks_unclosed_reduction_and_allows_closed_and_general(self) -> None:
        done_dir = self.cfg.paths.handoff_done
        done_dir.mkdir(parents=True, exist_ok=True)
        (done_dir / "uncl.json").write_text(
            json.dumps({
                "worker": "a",
                "declared_hyps": {"openfarm.R1": ["H1", "H2", "H3"]},
                "items": [{"problem": "openfarm.R1", "kind": "reduction"}],
            }),
            encoding="utf-8",
        )
        (done_dir / "closed.json").write_text(
            json.dumps({
                "worker": "a",
                "declared_hyps": {"goodred.R1": ["H1", "H2"]},
                "items": [{"problem": "goodred.R1", "kind": "reduction"}],
            }),
            encoding="utf-8",
        )
        site_fp = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch" / "site.tsv"
        site_fp.parent.mkdir(parents=True, exist_ok=True)
        now_i = int(time.time())
        site_fp.write_text(
            "\n".join([
                f"{now_i}\taaa111\tproofs/openfarm.R1.H1.lean\treceipt 1",
                f"{now_i}\taaa222\tproofs/goodred.R1.H1.lean\treceipt 2",
                f"{now_i}\taaa333\tproofs/goodred.R1.H2.lean\treceipt 3",
            ]) + "\n",
            encoding="utf-8",
        )
        profile_sync._OWN_REDS_CACHE.clear()

        with self.assertRaisesRegex(ValueError, "unclosed partial reduction"):
            systematize.log_sys_harvest(
                self.cfg,
                "a",
                "Bernoulli trick from openfarm.R1",
                3,
                ["docs/LOCAL_PATTERNS.md"],
                "smoke ok",
            )

        rec_closed = systematize.log_sys_harvest(
            self.cfg,
            "a",
            "Closed helper from goodred.R1",
            3,
            ["docs/LOCAL_PATTERNS.md"],
            "smoke ok",
        )
        self.assertEqual(rec_closed["type"], "harvest")

        rec_general = systematize.log_sys_harvest(
            self.cfg,
            "a",
            "Generic omega prepass",
            3,
            ["docs/LOCAL_PATTERNS.md"],
            "smoke ok",
        )
        self.assertEqual(rec_general["type"], "harvest")

    def test_rescue_deep_open_guard_cap_eviction_and_36h_ttl(self) -> None:
        cat_p = self.cfg.paths.oma_root / "data" / "catalog.json"
        cat_p.write_text(
            json.dumps({
                "problems": [
                    {"id": "open-conj", "kind": "open"},
                    {"id": "known-prob", "kind": "known"},
                ]
            }),
            encoding="utf-8",
        )
        draft = self.root / "draft.lean"
        draft.write_text(
            "lemma h1 : 1 + 1 = 2 := rfl\ntheorem OMA.solution : 2 + 2 = 4 := by sorry\n",
            encoding="utf-8",
        )

        # Depth >= 2 open-conjecture rescue refused
        r_open = rescue.create_rescue_bundle(self.cfg, "a", "open-conj.R1.H1.R1.H1", draft)
        self.assertFalse(r_open["ok"])
        self.assertEqual(r_open["reason"], "deep_open_rescue_blocked")

        # Depth 1 open-conjecture rescue allowed
        r_open_d1 = rescue.create_rescue_bundle(self.cfg, "a", "open-conj.R1.H1", draft)
        self.assertTrue(r_open_d1["ok"])

        # Depth >= 2 known-problem rescue allowed
        r_known_d2 = rescue.create_rescue_bundle(self.cfg, "a", "known-prob.R1.H1.R1.H1", draft)
        self.assertTrue(r_known_d2["ok"])

        # Cap enforcement: preserve active claim and shallow rescues, evict deep unclaimed oldest
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "k2.R1.H1.R1.H1.R1.H1", draft)["ok"])
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "k3.R1.H1.R1.H1", draft)["ok"])
        claims.claim_problem(self.cfg, "a", "k2.R1.H1.R1.H1.R1.H1")
        evicted = rescue.enforce_rescue_cap(self.cfg, max_open=2)
        self.assertEqual(evicted, 2)
        rdir = self.cfg.paths.claims_dir / "rescue"
        remaining = {p.stem for p in rdir.glob("*.json")}
        self.assertIn("open-conj.R1.H1", remaining)
        self.assertIn("k2.R1.H1.R1.H1.R1.H1", remaining)

        # 36h default TTL prune
        old_p = rdir / "open-conj.R1.H1.json"
        old_data = json.loads(old_p.read_text(encoding="utf-8"))
        old_ts = time.time() - 40.0 * 3600.0
        old_data["created_epoch"] = old_ts
        old_data["updated_epoch"] = old_ts
        old_p.write_text(json.dumps(old_data), encoding="utf-8")
        os.utime(old_p, (old_ts, old_ts))
        pruned = rescue.prune_stale_rescues(self.cfg)
        self.assertGreaterEqual(pruned, 1)
        self.assertFalse(old_p.exists())

    def test_trigger_cadence_and_cooldown(self) -> None:
        now = 1_800_000_000.0
        st0 = {"last_step_back_epoch": now - 3000.0, "last_step_back_bundles": 100, "last_step_back_rescues": 50}
        self.assertFalse(step_back_critic.evaluate_critic_trigger(self.cfg, state=st0, now=now, total_bundles=149, total_rescues_created=149)["due"])
        self.assertTrue(step_back_critic.evaluate_critic_trigger(self.cfg, state=st0, now=now, total_bundles=150, total_rescues_created=50)["due"])
        self.assertTrue(step_back_critic.evaluate_critic_trigger(self.cfg, state=st0, now=now, total_bundles=100, total_rescues_created=150)["due"])
        self.assertTrue(step_back_critic.evaluate_critic_trigger(self.cfg, state=st0, now=now, total_bundles=101, total_rescues_created=50, active_since_last_sec=7200.0)["due"])
        # 30-min cooldown blocks trigger even when >= 50 bundles landed
        st_cd = {"last_step_back_epoch": now - 600.0, "last_step_back_bundles": 100, "last_step_back_rescues": 50}
        self.assertEqual(
            step_back_critic.evaluate_critic_trigger(self.cfg, state=st_cd, now=now, total_bundles=200, total_rescues_created=200)["reason"],
            "cooldown",
        )

    def test_blind_packet_strips_identity_and_python_weights_verdict_deterministically(self) -> None:
        # Write 10 done bundles: 2 closed + 8 unclosed; include leaky words in rescue notes
        for i in range(2):
            pid = f"ClosedRoot{i}"
            (self.cfg.paths.oma_root / "statements" / f"{pid}.lean").write_text(f"theorem {pid} : True\n", encoding="utf-8")
            (self.cfg.paths.oma_root / "proofs" / f"{pid}.lean").write_text(f"theorem {pid} : True := trivial\n", encoding="utf-8")
            (self.cfg.paths.handoff_done / f"cl_{i}.json").write_text(
                json.dumps({"worker": "solver-a", "problem": pid, "items": [{"problem": pid, "kind": "proof"}]}),
                encoding="utf-8",
            )
        for i in range(8):
            rid = f"Farm{i}.R1"
            (self.cfg.paths.oma_root / "statements" / f"Farm{i}.lean").write_text(f"theorem Farm{i} : Nat.Prime 2\n", encoding="utf-8")
            (self.cfg.paths.oma_root / "reductions" / f"{rid}.lean").write_text("def H1 : Prop := True\ndef H2 : Prop := True\n", encoding="utf-8")
            (self.cfg.paths.handoff_done / f"un_{i}.json").write_text(
                json.dumps({
                    "worker": "solver-a",
                    "problem": rid,
                    "is_unclosed_partial": True,
                    "unclosed_hyps": {rid: ["H2"]},
                    "items": [{"problem": rid, "kind": "reduction"}, {"problem": f"{rid}.H1", "kind": "proof"}],
                }),
                encoding="utf-8",
            )
        draft = self.root / "r_draft.lean"
        draft.write_text("lemma helper1 : 1 = 1 := rfl\ntheorem OMA.solution : 2 = 2 := by sorry\n", encoding="utf-8")
        rescue.create_rescue_bundle(
            self.cfg,
            "a",
            "Farm0.R1.H2",
            draft,
            attempted_notes="solver-a on codex gpt-6.3-astra hit 42 pts/hr and stopped",
        )

        pkt = step_back_critic.build_blind_evidence_packet(self.cfg, since_epoch=0.0, max_bundles=6, max_rescues=2, rng_seed=7)
        prompt_low = pkt["prompt"].lower()
        for forbidden in ("solver-a", "codex", "claude", "opus", "fable", "astra", "pts/hr"):
            self.assertNotIn(forbidden, prompt_low)
        self.assertIn('"closed_roots": 2', pkt["prompt"])
        self.assertIn('"unclosed_reductions": 8', pkt["prompt"])
        self.assertEqual(pkt["majority_harness"], "codex")

        # Tight max_bytes must never truncate the Output Format JSON schema footer
        pkt_tight = step_back_critic.build_blind_evidence_packet(
            self.cfg, since_epoch=0.0, max_bundles=6, max_rescues=2, max_bytes=2500, rng_seed=7
        )
        self.assertIn("## Output Format (STRICT JSON ONLY, no prose outside JSON)", pkt_tight["prompt"])
        self.assertIn('"recommended_adjustments"', pkt_tight["prompt"])
        self.assertIn("[evidence body capped]", pkt_tight["prompt"])

        # Deterministic weighting (Trap #1): same 50/50 bad labels -> RED on 90%-unclosed window, GREEN on 95%-closed window
        same_raw = {
            "bundles": [
                {"id": "B1", "label": "CLOSED_PROGRESS", "reason": "ok"},
                {"id": "B2", "label": "CLOSED_PROGRESS", "reason": "ok"},
                {"id": "B3", "label": "LATERAL_SETUP", "reason": "setup"},
                {"id": "B4", "label": "DEAD_END_OR_SUSPECT_H", "reason": "suspect"},
            ],
            "rescues": [{"id": "R1", "label": "STALE_SETUP_NOISE", "reason": "noise"}],
            "pathology": "open_tail_spray",
            "summary": "Unclosed setup dominates.",
            "recommended_adjustments": ["Close roots first."],
        }
        meta_90_unclosed = {
            "window_mix": {"closed_roots": 10, "closed_leaves_and_subtrees": 0, "unclosed_reductions": 90, "rescues_created": 60, "rescues_closed": 0, "open_rescues_total": 60},
            "bundle_meta": {
                "B1": {"stratum": "closed", "problem": "c1", "depth": 0},
                "B2": {"stratum": "closed", "problem": "c2", "depth": 0},
                "B3": {"stratum": "unclosed", "problem": "u1", "depth": 1},
                "B4": {"stratum": "unclosed", "problem": "u2", "depth": 1},
            },
            "rescue_meta": {"R1": {"problem": "u1.H2", "depth": 1}},
        }
        meta_95_closed = dict(meta_90_unclosed, window_mix={"closed_roots": 95, "closed_leaves_and_subtrees": 0, "unclosed_reductions": 5, "rescues_created": 1, "rescues_closed": 1, "open_rescues_total": 1})
        scored_single_rescue = step_back_critic.score_critic_verdict(same_raw, meta_90_unclosed)
        self.assertEqual(scored_single_rescue["health"], "RED")
        # A single STALE_SETUP_NOISE rescue must NOT trigger rescue_bloat
        self.assertFalse(scored_single_rescue["rescue_bloat"])
        two_rescues_raw = dict(
            same_raw,
            rescues=[
                {"id": "R1", "label": "STALE_SETUP_NOISE", "reason": "noise"},
                {"id": "R2", "label": "STALE_SETUP_NOISE", "reason": "noise"},
            ],
        )
        meta_90_two_rescues = dict(
            meta_90_unclosed,
            rescue_meta={
                "R1": {"problem": "u1.H2", "depth": 1},
                "R2": {"problem": "u2.H2", "depth": 1},
            },
        )
        scored_two_rescues = step_back_critic.score_critic_verdict(two_rescues_raw, meta_90_two_rescues)
        self.assertEqual(scored_two_rescues["health"], "RED")
        self.assertTrue(scored_two_rescues["rescue_bloat"])
        self.assertGreaterEqual(scored_two_rescues["metrics"]["sampled_rescues"], 2)
        self.assertEqual(step_back_critic.score_critic_verdict(same_raw, meta_95_closed)["health"], "GREEN")

        # Cross-harness runner selection prefers claude-code (claude-fable-5-2) for codex-majority window
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake-bin"):
            runner = step_back_critic.choose_critic_runner(self.cfg, "codex")
        self.assertEqual(runner["harness"], "claude-code")
        self.assertEqual(runner["model"], "claude-fable-5-2")
        self.assertEqual(runner["effort"], "high")

        # Independent critic_models/critic_efforts override solver pool defaults cleanly
        self.cfg.data["overseer"]["critic_models"] = {"claude-code": "claude-fable-5-2", "codex": "gpt-critic"}
        self.cfg.data["overseer"]["critic_efforts"] = {"claude-code": "xhigh", "codex": "medium"}
        self.cfg.pools[0]["model"] = "solver-only-model"
        self.cfg.pools[0]["effort"] = "low"
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake-bin"):
            r_cl = step_back_critic.choose_critic_runner(self.cfg, "codex")
            r_cx = step_back_critic.choose_critic_runner(self.cfg, "claude-code")
        self.assertEqual((r_cl["harness"], r_cl["model"], r_cl["effort"]), ("claude-code", "claude-fable-5-2", "xhigh"))
        self.assertEqual((r_cx["harness"], r_cx["model"], r_cx["effort"]), ("codex", "gpt-critic", "medium"))
        # Also verify codex fallback never copies solver pool model when critic_models is unset
        self.cfg.data["overseer"]["critic_models"] = {}
        self.cfg.data["overseer"]["critic_efforts"] = {}
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake-bin"):
            r_cx_def = step_back_critic.choose_critic_runner(self.cfg, "claude-code")
        self.assertEqual((r_cx_def["harness"], r_cx_def["model"], r_cx_def["effort"]), ("codex", "default", "high"))

        # End-to-end mocked run writes verdict, history (with majority_harness), bus event, acks state, and surfaces flags in run_audit
        def _fake_invoke(_cfg, _prompt, **_kw):
            return {
                "bundles": [
                    {"id": bid, "label": ("CLOSED_PROGRESS" if meta["stratum"] == "closed" else "LATERAL_SETUP"), "reason": "checked"}
                    for bid, meta in pkt["bundle_meta"].items()
                ],
                "rescues": [
                    {"id": rid, "label": "STALE_SETUP_NOISE", "reason": "noise"}
                    for rid in pkt["rescue_meta"]
                ],
                "pathology": "open_tail_spray",
                "summary": "Mostly lateral unclosed setup.",
                "recommended_adjustments": ["Ship closed work only."],
            }

        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake-bin"):
            res = step_back_critic.run_step_back_critic(self.cfg, force=True, invoke_fn=_fake_invoke)
        self.assertTrue(res["ok"])
        self.assertEqual(res["verdict"]["health"], "RED")
        self.assertIn("majority_harness", res["verdict"])
        self.assertIn("harness_counts", res["verdict"])
        self.assertTrue((self.cfg.paths.claims_dir / "step_back_verdict.json").is_file())
        self.assertTrue((self.cfg.paths.claims_dir / "step_back_history.jsonl").is_file())
        self.assertIn("STEP_BACK_CRITIC", self.cfg.paths.armada_bus_file.read_text(encoding="utf-8"))
        st_after = overseer._load_overseer_state(self.cfg)
        self.assertGreater(st_after["last_step_back_epoch"], 0.0)
        self.assertEqual(st_after["last_step_back_bundles"], 10)
        aud = overseer.run_audit(self.cfg, read_only=True)
        self.assertTrue(any(f.startswith("CRITIC_VERDICT_RED") for f in aud["fleet_flags"]), aud["fleet_flags"])

    def test_apply_critic_feedback_prunes_unclaimed_annotates_and_logs_rule_of_two(self) -> None:
        from lts_fleet import claims, rescue, systematize

        # Create 3 rescue bundles: unclaimed stale noise, claimed stale noise, useful stepping stone
        for pid in ("noise-open.R1.H1", "noise-claimed.R1.H1", "useful-keep.R1.H1"):
            pf = self.cfg.paths.worker_base("a") / f"{pid}.lean"
            pf.parent.mkdir(parents=True, exist_ok=True)
            pf.write_text("theorem t : True := by trivial\n", encoding="utf-8")
            rescue.create_rescue_bundle(self.cfg, "a", pid, pf, force=True)
        claimed_res = rescue.claim_rescue_bundle(self.cfg, "a", "noise-claimed.R1.H1")
        self.assertIsNotNone(claimed_res)

        verdict = {
            "health": "RED",
            "rescue_bloat": True,
            "pathology": "Open-core parking",
            "summary": "Unclosed setup parked at open walls.",
            "metrics": {"weighted_bad_submit_rate": 0.65, "rescue_noise_rate": 0.75},
            "bundles": [
                {
                    "id": "B1",
                    "problem": "oeis-a999999.R1",
                    "label": "DEAD_END_OR_SUSPECT_H",
                    "reason": "H2 demands prime gaps beyond known bounds.",
                }
            ],
            "rescues": [
                {"id": "R1", "problem": "noise-open.R1.H1", "label": "STALE_SETUP_NOISE"},
                {"id": "R2", "problem": "noise-claimed.R1.H1", "label": "STALE_SETUP_NOISE"},
                {"id": "R3", "problem": "useful-keep.R1.H1", "label": "USEFUL_STEPPING_STONE"},
            ],
        }
        fb1 = step_back_critic.apply_critic_feedback(self.cfg, verdict)
        self.assertEqual(fb1["pruned_rescues"], [])
        self.assertIn("noise-open.R1.H1", fb1["annotated_noise_rescues"])
        self.assertNotIn("useful-keep.R1.H1", fb1["annotated_noise_rescues"])
        self.assertEqual(fb1["annotated_dead_ends"], ["oeis-a999999.R1"])
        self.assertIn("critic_red_open-core_parking", fb1["ledger_categories"])
        self.assertIn("critic_rescue_bloat", fb1["ledger_categories"])

        # Open rescues are NEVER auto-pruned/abandoned; all files remain intact on disk
        self.assertIsNotNone(rescue.get_rescue_bundle(self.cfg, "noise-open.R1.H1"))
        self.assertTrue((self.cfg.paths.claims_dir / "rescue" / "noise-open.R1.H1.lean").is_file())
        self.assertIsNotNone(rescue.get_rescue_bundle(self.cfg, "noise-claimed.R1.H1"))
        self.assertIsNotNone(rescue.get_rescue_bundle(self.cfg, "useful-keep.R1.H1"))

        # STALE_SETUP_NOISE and DEAD_END_OR_SUSPECT_H receive zero-cooldown advisory notes (never hard-skipped)
        noise_notes = claims.get_problem_attempt_notes(self.cfg, "noise-open.R1.H1")
        self.assertTrue(noise_notes)
        self.assertIn("[Blind Critic rescue advisory]", noise_notes[0]["note"])
        self.assertEqual(noise_notes[0]["breaks_at"], "critic_stale_setup_noise")
        self.assertFalse(noise_notes[0]["count_attempt"])
        self.assertEqual(noise_notes[0]["cooldown_sec"], 0.0)

        notes = claims.get_problem_attempt_notes(self.cfg, "oeis-a999999.R1")
        self.assertTrue(notes)
        self.assertIn("[Blind Critic]", notes[0]["note"])
        self.assertEqual(notes[0]["breaks_at"], "critic_dead_end_or_suspect_h")
        self.assertFalse(notes[0]["count_attempt"])
        self.assertEqual(notes[0]["cooldown_sec"], 0.0)
        self.assertIsNone(claims.find_fleet_skip(self.cfg, "oeis-a999999.R1"))

        # Zero-cooldown Critic advisory notes must NOT escalate subsequent solver attempt cooldown tiers
        solver_att_dead = claims.add_attempt_note(
            self.cfg,
            "oeis-a999999.R1",
            "a",
            "Tried local congruence; breaks_at: p=3 obstruction",
        )
        self.assertTrue(solver_att_dead["ok"])
        self.assertEqual(solver_att_dead["attempt"], 1)
        self.assertEqual(solver_att_dead["cooldown_sec"], float(claims.ATTEMPT_COOLDOWN_TIERS_SEC[0]))

        solver_att_noise = claims.add_attempt_note(
            self.cfg,
            "noise-open.R1.H1",
            "a",
            "Tried direct induction; breaks_at: step case",
        )
        self.assertTrue(solver_att_noise["ok"])
        self.assertEqual(solver_att_noise["attempt"], 1)
        self.assertEqual(solver_att_noise["cooldown_sec"], float(claims.ATTEMPT_COOLDOWN_TIERS_SEC[0]))

        # Second RED verdict triggers Rule-of-Two UNSYSTEMATIZED_REPEAT in systematize ledger summary
        step_back_critic.apply_critic_feedback(self.cfg, verdict)
        led_sum = systematize.summarize_ledger(self.cfg)
        repeat_cats = [r["category"] for r in (led_sum.get("unsystematized_repeats") or [])]
        self.assertIn("critic_red_open-core_parking", repeat_cats)
        self.assertIn("critic_rescue_bloat", repeat_cats)

    def test_critic_failure_records_cooldown_event_and_prevents_respawn_loop(self) -> None:
        from unittest import mock

        def _boom(_cfg, _prompt, **_kw):
            raise RuntimeError("cli exited 2: bad flag")

        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake-bin"):
            res = step_back_critic.run_step_back_critic(self.cfg, force=True, invoke_fn=_boom)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "critic_failed")
        self.assertIn("bad flag", res["error"])
        fp = self.cfg.paths.claims_dir / "step_back_failure.json"
        self.assertTrue(fp.is_file())
        fail_obj = json.loads(fp.read_text(encoding="utf-8"))
        self.assertEqual(fail_obj["fail_count"], 1)
        self.assertIn("bad flag", fail_obj["error"])
        ev_text = self.cfg.paths.events_file.read_text(encoding="utf-8")
        self.assertIn("step_back_critic_failed", ev_text)

        # Suppress immediate respawns during failure cooldown
        self.assertFalse(
            step_back_critic.should_spawn_critic(self.cfg, now=float(fail_obj["ts_epoch"]) + 60.0)
        )
        # Non-forced call also refuses during failure cooldown
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake-bin"):
            res_cd = step_back_critic.run_step_back_critic(self.cfg, force=False, invoke_fn=_boom)
        self.assertFalse(res_cd["ok"])
        self.assertEqual(res_cd["reason"], "failure_cooldown")

        # Successful forced run clears the failure state
        def _ok(_cfg, _prompt, **_kw):
            return {
                "bundles": [],
                "rescues": [],
                "pathology": "none",
                "summary": "Clean.",
                "recommended_adjustments": [],
            }

        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake-bin"):
            res_ok = step_back_critic.run_step_back_critic(self.cfg, force=True, invoke_fn=_ok)
        self.assertTrue(res_ok["ok"])
        self.assertFalse(fp.exists())

    def test_invoke_blind_critic_cli_codex_uses_ignore_user_config_and_no_broken_mcp_keys(self) -> None:
        from unittest import mock
        from pathlib import Path
        from lts_fleet.harnesses import dispatch

        valid_out = json.dumps(
            {
                "bundles": [],
                "rescues": [],
                "pathology": "none",
                "summary": "ok",
                "recommended_adjustments": [],
            }
        )
        seen_cmds: list[list[str]] = []
        schema_exists_at_call: list[bool] = []

        def _fake_run(cmd, **_kw):
            seen_cmds.append(list(cmd))
            if "--output-schema" in cmd:
                sp = Path(cmd[cmd.index("--output-schema") + 1])
                schema_exists_at_call.append(sp.is_file())
            return mock.Mock(returncode=0, stdout=valid_out, stderr="")

        with mock.patch.object(dispatch, "_resolve_win_cmd_wrapper", return_value=["codex.exe"]), \
             mock.patch.object(dispatch, "_codex_supports_flag", return_value=True), \
             mock.patch.object(
                 step_back_critic,
                 "_codex_windows_sandbox_overrides",
                 return_value=["-c", "features.prefer_mxc=false", "-c", "windows.sandbox=elevated"],
             ), \
             mock.patch("lts_fleet.step_back_critic.subprocess.run", side_effect=_fake_run):
            out = step_back_critic.invoke_blind_critic_cli(
                self.cfg, "prompt", harness="codex", binary="codex.exe", model="default", effort="xhigh"
            )
        self.assertEqual(out["pathology"], "none")
        cmd1 = seen_cmds[0]
        for flag in ("--ephemeral", "--no-read-memories", "--ignore-user-config", "--effort", "--output-schema"):
            self.assertIn(flag, cmd1)
        self.assertEqual(cmd1[cmd1.index("--effort") + 1], "xhigh")
        self.assertEqual(schema_exists_at_call, [True])
        joined1 = " ".join(cmd1)
        self.assertIn("features.prefer_mxc=false", joined1)
        self.assertIn("windows.sandbox=elevated", joined1)
        self.assertNotIn("mcp_servers.lefttosolve-fleet", joined1)
        self.assertNotIn("model_reasoning_effort", joined1)

        with mock.patch.object(dispatch, "_resolve_win_cmd_wrapper", return_value=["codex.exe"]), \
             mock.patch.object(dispatch, "_codex_supports_flag", return_value=False), \
             mock.patch("lts_fleet.step_back_critic.subprocess.run", side_effect=_fake_run):
            step_back_critic.invoke_blind_critic_cli(
                self.cfg, "prompt", harness="codex", binary="codex.exe", model="gpt-6.3-astra", effort="high"
            )
        cmd2 = seen_cmds[1]
        joined2 = " ".join(cmd2)
        self.assertIn("mcp_servers={}", joined2)
        self.assertIn("model_reasoning_effort=high", joined2)
        self.assertNotIn("mcp_servers.lefttosolve-fleet", joined2)
        self.assertNotIn("--ignore-user-config", cmd2)
        self.assertNotIn("--output-schema", cmd2)
        self.assertIn("-m", cmd2)

    def test_antigravity_critic_runner_selection_and_stream_json_invocation(self) -> None:
        from lts_fleet.harnesses import dispatch

        # Opposite-harness prefers antigravity when codex is majority and claude-code is cooling down
        self.cfg.data["pools"] = [
            {"name": "cx", "harness": "codex", "model": "gpt-6.3-astra", "effort": "high", "workers": 1, "worker_names": ["a"], "tier": "any"},
            {"name": "ag", "harness": "antigravity", "model": "gemini-4-neon", "effort": "xhigh", "workers": 1, "worker_names": ["y"], "tier": "any"},
        ]
        self.cfg.data["overseer"]["critic_models"] = {"antigravity": "gemini-4-neon"}
        self.cfg.data["overseer"]["critic_efforts"] = {"antigravity": "xhigh"}
        self.cfg.save()

        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake-agy.exe"):
            r_ag = step_back_critic.choose_critic_runner(self.cfg, "codex")
        self.assertEqual((r_ag["harness"], r_ag["model"], r_ag["effort"]), ("antigravity", "gemini-4-neon", "xhigh"))

        # Defaults cleanly to "default" model when unset (never copies claude-* critic_model)
        self.cfg.data["overseer"]["critic_models"] = {}
        self.cfg.data["overseer"]["critic_efforts"] = {}
        self.cfg.data["overseer"]["critic_model"] = "claude-fable-5-2"
        self.cfg.save()
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake-agy.exe"):
            r_ag_def = step_back_critic.choose_critic_runner(self.cfg, "codex")
        self.assertEqual((r_ag_def["harness"], r_ag_def["model"], r_ag_def["effort"]), ("antigravity", "default", "high"))

        # invoke_blind_critic_cli uses zero-tool strict settings + stream-json stdin/stdout
        seen: dict[str, object] = {}
        stream_out = "\n".join([
            json.dumps({"event": "init", "conversation_id": "c1", "init": {"model": "gemini-4-neon-xhigh"}}),
            json.dumps({
                "event": "result",
                "result": {
                    "conversation_id": "c1",
                    "status": "SUCCESS",
                    "structured_output": {
                        "bundles": [],
                        "rescues": [],
                        "pathology": "none",
                        "summary": "All clean.",
                        "recommended_adjustments": [],
                    },
                },
            }),
        ]) + "\n"

        def _fake_agy_run(cmd, **kw):
            seen["cmd"] = list(cmd)
            seen["input"] = kw.get("input", "")
            sp = Path(cmd[cmd.index("--settings") + 1])
            seen["settings"] = json.loads(sp.read_text(encoding="utf-8"))
            sch = Path(cmd[cmd.index("--json-schema") + 1])
            seen["schema_exists"] = sch.is_file()
            return mock.Mock(returncode=0, stdout=stream_out, stderr="")

        with mock.patch.object(dispatch, "_resolve_win_cmd_wrapper", return_value=["agy.exe"]), \
             mock.patch.object(dispatch, "_resolve_antigravity_model_effort", return_value=("gemini-4-neon-xhigh", "")), \
             mock.patch("lts_fleet.step_back_critic.subprocess.run", side_effect=_fake_agy_run):
            out = step_back_critic.invoke_blind_critic_cli(
                self.cfg,
                "audit packet",
                harness="antigravity",
                binary="agy.exe",
                model="gemini-4-neon",
                effort="xhigh",
            )
        self.assertEqual(out["pathology"], "none")
        cmd = seen["cmd"]
        for tok in ("--input-format", "stream-json", "--output-format", "--no-server", "--disable-slash-commands", "--json-schema", "--settings", "--model", "gemini-4-neon-xhigh"):
            self.assertIn(tok, cmd)
        self.assertNotIn("--effort", cmd)
        self.assertTrue(seen["schema_exists"])
        self.assertEqual(seen["settings"]["toolPermission"], "strict")
        self.assertIn("command(*)", seen["settings"]["permissions"]["deny"])
        self.assertIn("mcp(*)", seen["settings"]["permissions"]["deny"])
        stdin_obj = json.loads(str(seen["input"]).strip())
        self.assertEqual(stdin_obj["event"], "user")
        self.assertIn("audit packet", stdin_obj["message"]["content"])

    def test_incomplete_labels_on_non_empty_strata_fail_closed(self) -> None:
        (self.cfg.paths.oma_root / "statements" / "C0.lean").write_text("theorem C0 : True\n", encoding="utf-8")
        (self.cfg.paths.oma_root / "proofs" / "C0.lean").write_text("theorem C0 : True := trivial\n", encoding="utf-8")
        (self.cfg.paths.handoff_done / "c0.json").write_text(
            json.dumps({"worker": "a", "problem": "C0", "items": [{"problem": "C0", "kind": "proof"}]}),
            encoding="utf-8",
        )
        (self.cfg.paths.oma_root / "statements" / "U0.lean").write_text("theorem U0 : Nat.Prime 2\n", encoding="utf-8")
        (self.cfg.paths.oma_root / "reductions" / "U0.R1.lean").write_text("def H1 : Prop := True\ndef H2 : Prop := True\n", encoding="utf-8")
        (self.cfg.paths.handoff_done / "u0.json").write_text(
            json.dumps({
                "worker": "a",
                "problem": "U0.R1",
                "is_unclosed_partial": True,
                "unclosed_hyps": {"U0.R1": ["H2"]},
                "items": [{"problem": "U0.R1", "kind": "reduction"}],
            }),
            encoding="utf-8",
        )
        draft = self.root / "inc_draft.lean"
        draft.write_text("lemma h : 1 = 1 := rfl\ntheorem OMA.solution : 2 = 2 := by sorry\n", encoding="utf-8")
        rescue.create_rescue_bundle(self.cfg, "a", "U0.R1.H2", draft, force=True)

        def _empty_labels(_cfg, _prompt, **_kw):
            return {
                "bundles": [],
                "rescues": [],
                "pathology": "none",
                "summary": "Returned nothing.",
                "recommended_adjustments": [],
            }

        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake-bin"):
            res = step_back_critic.run_step_back_critic(self.cfg, force=True, invoke_fn=_empty_labels)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "critic_incomplete_labels")
        self.assertFalse((self.cfg.paths.claims_dir / "step_back_verdict.json").is_file())
        self.assertTrue((self.cfg.paths.claims_dir / "step_back_failure.json").is_file())
        st_after = overseer._load_overseer_state(self.cfg)
        self.assertEqual(st_after["last_step_back_epoch"], 0.0)

    def test_frozen_upstream_c2_prompt_context_and_no_prelabeling(self) -> None:
        (self.cfg.paths.oma_root / "statements" / "erdos-42-c2.lean").write_text(
            "-- corrects: erdos-42\n-- Partial answer: upper bound on finite case\ntheorem erdos_42_c2 : True\n",
            encoding="utf-8",
        )
        (self.cfg.paths.oma_root / "proofs" / "erdos-42-c2.lean").write_text(
            "theorem erdos_42_c2 : True := trivial\n",
            encoding="utf-8",
        )
        (self.cfg.paths.handoff_done / "c2.json").write_text(
            json.dumps({
                "worker": "a",
                "problem": "erdos-42-c2",
                "items": [{"problem": "erdos-42-c2", "kind": "proof"}],
            }),
            encoding="utf-8",
        )
        (self.cfg.paths.oma_root / "statements" / "farm-1.lean").write_text("theorem farm_1 : True\n", encoding="utf-8")
        (self.cfg.paths.oma_root / "reductions" / "farm-1.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\n",
            encoding="utf-8",
        )
        (self.cfg.paths.oma_root / "proofs" / "farm-1.R1.H1.lean").write_text(
            "theorem H1_holds : True := trivial\n",
            encoding="utf-8",
        )
        (self.cfg.paths.handoff_done / "leaf.json").write_text(
            json.dumps({
                "worker": "a",
                "problem": "farm-1.R1.H1",
                "items": [{"problem": "farm-1.R1.H1", "kind": "proof"}],
            }),
            encoding="utf-8",
        )
        (self.cfg.paths.handoff_done / "uncl.json").write_text(
            json.dumps({
                "worker": "a",
                "problem": "farm-1.R1",
                "is_unclosed_partial": True,
                "unclosed_hyps": {"farm-1.R1": ["H2"]},
                "items": [{"problem": "farm-1.R1", "kind": "reduction"}],
            }),
            encoding="utf-8",
        )

        pkt = step_back_critic.build_blind_evidence_packet(
            self.cfg, since_epoch=0.0, max_bundles=6, max_rescues=2, rng_seed=3
        )
        prompt = pkt["prompt"]
        self.assertIn("immutable, maintainer-merged upstream", prompt)
        self.assertIn("Frozen upstream target statement", prompt)
        self.assertIn("-- corrects: erdos-42", prompt)
        self.assertIn("Parent reduction context (from reductions/):", prompt)
        self.assertNotIn("status=CLOSED", prompt)
        self.assertNotIn("UNCLOSED_REDUCTION", prompt)
        self.assertNotIn("status=", prompt)

    def test_utf8_byte_budgeted_interleaving_keeps_intact_blocks_across_strata_and_rescues(self) -> None:
        math_comment = "-- ∀ α β : ℕ, ∑ i ∈ Finset.range n, (α + β) ≤ ∞ → ∃ k, ¬ (k = 0)\n"
        for i in range(3):
            pid = f"UtfClosed{i}"
            (self.cfg.paths.oma_root / "statements" / f"{pid}.lean").write_text(
                math_comment * 4 + f"theorem {pid} : True\n",
                encoding="utf-8",
            )
            (self.cfg.paths.oma_root / "proofs" / f"{pid}.lean").write_text(
                math_comment * 6 + f"theorem {pid} : True := trivial\n",
                encoding="utf-8",
            )
            (self.cfg.paths.handoff_done / f"uc_{i}.json").write_text(
                json.dumps({"worker": "a", "problem": pid, "items": [{"problem": pid, "kind": "proof"}]}),
                encoding="utf-8",
            )
        for i in range(3):
            rid = f"UtfOpen{i}.R1"
            (self.cfg.paths.oma_root / "statements" / f"UtfOpen{i}.lean").write_text(
                math_comment * 4 + f"theorem UtfOpen{i} : True\n",
                encoding="utf-8",
            )
            (self.cfg.paths.oma_root / "reductions" / f"{rid}.lean").write_text(
                math_comment * 6 + "def H1 : Prop := True\ndef H2 : Prop := True\n",
                encoding="utf-8",
            )
            (self.cfg.paths.handoff_done / f"uo_{i}.json").write_text(
                json.dumps({
                    "worker": "a",
                    "problem": rid,
                    "is_unclosed_partial": True,
                    "unclosed_hyps": {rid: ["H2"]},
                    "items": [{"problem": rid, "kind": "reduction"}],
                }),
                encoding="utf-8",
            )
        for i in range(2):
            draft = self.root / f"utf_rescue_{i}.lean"
            draft.write_text(
                math_comment * 5 + "lemma helper_u : 1 = 1 := rfl\ntheorem OMA.solution : True := by sorry\n",
                encoding="utf-8",
            )
            rescue.create_rescue_bundle(
                self.cfg,
                "a",
                f"UtfOpen{i}.R1.H2",
                draft,
                attempted_notes="Tried compactness argument with ∑ and ∀ bounds — stuck at limit step.",
                force=True,
            )

        max_bytes = 3800
        pkt = step_back_critic.build_blind_evidence_packet(
            self.cfg, since_epoch=0.0, max_bundles=6, max_rescues=2, max_bytes=max_bytes, rng_seed=11
        )
        prompt = pkt["prompt"]
        self.assertLessEqual(len(prompt.encode("utf-8")), max_bytes)
        self.assertIn("## Output Format (STRICT JSON ONLY, no prose outside JSON)", prompt)
        # Balanced fenced blocks prove no mid-block slicing occurred
        self.assertEqual(prompt.count("```") % 2, 0)
        strata_present = {m["stratum"] for m in pkt["bundle_meta"].values()}
        self.assertIn("closed", strata_present)
        self.assertIn("unclosed", strata_present)
        self.assertGreaterEqual(len(pkt["rescue_meta"]), 1)
        for bid in pkt["bundle_meta"]:
            self.assertIn(f"### {bid} (", prompt)
        for rid in pkt["rescue_meta"]:
            self.assertIn(f"### {rid} (", prompt)

    def test_rescues_created_uses_created_epoch_and_strict_since_epoch_windowing(self) -> None:
        since_ep = 1_750_000_000.0
        # 4 old bundles (mtime newer than since_ep, but ts_epoch older -> excluded)
        for i in range(4):
            pid = f"OldB{i}"
            fp = self.cfg.paths.handoff_done / f"old_{i}.json"
            fp.write_text(
                json.dumps({
                    "worker": "a",
                    "ts_epoch": since_ep - 3600.0 + i,
                    "problem": pid,
                    "items": [{"problem": pid, "kind": "proof"}],
                }),
                encoding="utf-8",
            )
            os.utime(fp, (since_ep + 500.0, since_ep + 500.0))
        # 2 recent bundles (< 3 -> bundle_sample_small=True)
        for i in range(2):
            pid = f"NewB{i}"
            fp = self.cfg.paths.handoff_done / f"new_{i}.json"
            fp.write_text(
                json.dumps({
                    "worker": "a",
                    "ts_epoch": since_ep + 60.0 + i,
                    "problem": pid,
                    "items": [{"problem": pid, "kind": "proof"}],
                }),
                encoding="utf-8",
            )

        rdir = self.cfg.paths.claims_dir / "rescue"
        cdir = rdir / "closed"
        rdir.mkdir(parents=True, exist_ok=True)
        cdir.mkdir(parents=True, exist_ok=True)
        # Open rescue created BEFORE since_ep but updated AFTER since_ep -> must NOT count as rescues_created
        (rdir / "old-touched.R1.H1.json").write_text(
            json.dumps({
                "problem_id": "old-touched.R1.H1",
                "status": "open",
                "created_epoch": since_ep - 7200.0,
                "updated_epoch": since_ep + 500.0,
                "lean_file": "old-touched.R1.H1.lean",
            }),
            encoding="utf-8",
        )
        # Open rescue created AFTER since_ep -> counts in rescues_created
        (rdir / "new-open.R1.H1.json").write_text(
            json.dumps({
                "problem_id": "new-open.R1.H1",
                "status": "open",
                "created_epoch": since_ep + 120.0,
                "updated_epoch": since_ep + 120.0,
                "lean_file": "new-open.R1.H1.lean",
            }),
            encoding="utf-8",
        )
        # Closed/abandoned rescue -> must NEVER count as rescues_created, counts in rescues_abandoned
        (cdir / "abandoned-item.R1.H1.json").write_text(
            json.dumps({
                "problem_id": "abandoned-item.R1.H1",
                "status": "abandoned",
                "created_epoch": since_ep + 200.0,
                "resolved_epoch": since_ep + 300.0,
            }),
            encoding="utf-8",
        )
        # Closed/solved rescue created & solved in window -> counts in rescues_created and rescues_closed
        (cdir / "solved-in-win.R1.H1.json").write_text(
            json.dumps({
                "problem_id": "solved-in-win.R1.H1",
                "status": "solved",
                "created_epoch": since_ep + 150.0,
                "resolved_epoch": since_ep + 250.0,
            }),
            encoding="utf-8",
        )
        # Closed/solved rescue created BEFORE window, solved IN window -> counts in rescues_closed only
        (cdir / "solved-old-created.R1.H1.json").write_text(
            json.dumps({
                "problem_id": "solved-old-created.R1.H1",
                "status": "solved",
                "created_epoch": since_ep - 5000.0,
                "resolved_epoch": since_ep + 260.0,
            }),
            encoding="utf-8",
        )

        pkt = step_back_critic.build_blind_evidence_packet(
            self.cfg, since_epoch=since_ep, max_bundles=8, max_rescues=4, rng_seed=1
        )
        mix = pkt["window_mix"]
        self.assertEqual(mix["window_bundles_total"], 2)
        self.assertTrue(pkt["bundle_sample_small"])
        self.assertTrue(mix["bundle_sample_small"])
        self.assertEqual(mix["rescues_created"], 2)
        self.assertEqual(mix["rescues_closed"], 2)
        self.assertEqual(mix["rescues_abandoned"], 1)
        self.assertEqual(mix["open_rescues_total"], 2)

        # Adding a 3rd in-window bundle clears bundle_sample_small
        (self.cfg.paths.handoff_done / "new_2.json").write_text(
            json.dumps({
                "worker": "a",
                "ts_epoch": since_ep + 180.0,
                "problem": "NewB2",
                "items": [{"problem": "NewB2", "kind": "proof"}],
            }),
            encoding="utf-8",
        )
        pkt2 = step_back_critic.build_blind_evidence_packet(
            self.cfg, since_epoch=since_ep, max_bundles=8, max_rescues=4, rng_seed=1
        )
        self.assertEqual(pkt2["window_mix"]["window_bundles_total"], 3)
        self.assertFalse(pkt2["bundle_sample_small"])
        self.assertFalse(pkt2["window_mix"]["bundle_sample_small"])

    def test_monotonic_counters_survive_pruning_and_active_seconds_excludes_pause_and_cooldown(self) -> None:
        from datetime import datetime, timezone

        draft = self.root / "mono_draft.lean"
        draft.write_text("lemma h : 1 = 1 := rfl\ntheorem OMA.solution : 2 = 2 := by sorry\n", encoding="utf-8")
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "mono1.R1.H1", draft, force=True)["ok"])
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "mono2.R1.H1", draft, force=True)["ok"])
        overseer.increment_critic_counters(self.cfg, bundles_delta=5)
        self.assertEqual(step_back_critic._count_totals(self.cfg), (5, 2))

        # Prune/remove all live rescue and done files on disk -> monotonic counters must not decrease
        rdir = self.cfg.paths.claims_dir / "rescue"
        for p in list(rdir.glob("*.json")) + list(rdir.glob("*.lean")):
            p.unlink()
        for p in list(self.cfg.paths.handoff_done.glob("*.json")):
            p.unlink()
        self.assertEqual(step_back_critic._count_totals(self.cfg), (5, 2))

        # Subsequent events increment strictly above the preserved monotonic totals
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "mono3.R1.H1", draft, force=True)["ok"])
        overseer.increment_critic_counters(self.cfg, bundles_delta=1)
        self.assertEqual(step_back_critic._count_totals(self.cfg), (6, 3))

        # active_seconds_since excludes fleet pause and all-pool overlapping cooldown intervals
        now = round(time.time(), 2)
        t0 = now - 10_000.0

        def _iso(ep: float) -> str:
            return datetime.fromtimestamp(ep, tz=timezone.utc).isoformat().replace("+00:00", "Z")

        evs = [
            # 3000s fleet pause: [t0+1000, t0+4000]
            {"ts": _iso(t0 + 1000.0), "ts_epoch": t0 + 1000.0, "worker": "overseer", "kind": "pause"},
            {"ts": _iso(t0 + 4000.0), "ts_epoch": t0 + 4000.0, "worker": "overseer", "kind": "resume"},
            # default cooling [t0+5000, t0+8000], claude-code cooling [t0+5500, t0+7000] -> all-pool overlap = 1500s
            {
                "ts": _iso(t0 + 5000.0),
                "ts_epoch": t0 + 5000.0,
                "worker": "hygiene",
                "kind": "pool_cooldown",
                "scope": "pool",
                "pool": "default",
                "until_epoch": t0 + 8000.0,
            },
            {
                "ts": _iso(t0 + 5500.0),
                "ts_epoch": t0 + 5500.0,
                "worker": "hygiene",
                "kind": "pool_cooldown",
                "scope": "pool",
                "pool": "claude-code",
                "until_epoch": t0 + 7000.0,
            },
        ]
        self.cfg.paths.events_file.write_text(
            "\n".join(json.dumps(e) for e in evs) + "\n",
            encoding="utf-8",
        )
        # 10000 - 3000 (pause) - 1500 (all-pool cooldown overlap) = 5500s active
        active_s = overseer.active_seconds_since(self.cfg, t0, now=now)
        self.assertAlmostEqual(active_s, 5500.0, delta=2.0)

        # Trigger uses non-halted active seconds (5500s < 7200s -> not due despite 10000s wall time)
        st_win = {"last_step_back_epoch": t0, "last_step_back_bundles": 0, "last_step_back_rescues": 0}
        trig_not_due = step_back_critic.evaluate_critic_trigger(
            self.cfg, state=st_win, now=now, total_bundles=1, total_rescues_created=0
        )
        self.assertFalse(trig_not_due["due"])
        trig_due = step_back_critic.evaluate_critic_trigger(
            self.cfg, state=st_win, now=now + 2000.0, total_bundles=1, total_rescues_created=0
        )
        self.assertTrue(trig_due["due"])

    def test_verdict_persisted_and_ack_checked_before_feedback_and_ts_epoch_idempotency(self) -> None:
        (self.cfg.paths.oma_root / "statements" / "OrdC.lean").write_text("theorem OrdC : True\n", encoding="utf-8")
        (self.cfg.paths.oma_root / "proofs" / "OrdC.lean").write_text("theorem OrdC : True := trivial\n", encoding="utf-8")
        (self.cfg.paths.handoff_done / "ord_c.json").write_text(
            json.dumps({"worker": "a", "problem": "OrdC", "items": [{"problem": "OrdC", "kind": "proof"}]}),
            encoding="utf-8",
        )
        (self.cfg.paths.oma_root / "statements" / "OrdU.lean").write_text("theorem OrdU : True\n", encoding="utf-8")
        (self.cfg.paths.oma_root / "reductions" / "OrdU.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\n",
            encoding="utf-8",
        )
        (self.cfg.paths.handoff_done / "ord_u.json").write_text(
            json.dumps({
                "worker": "a",
                "problem": "OrdU.R1",
                "is_unclosed_partial": True,
                "unclosed_hyps": {"OrdU.R1": ["H2"]},
                "items": [{"problem": "OrdU.R1", "kind": "reduction"}],
            }),
            encoding="utf-8",
        )
        draft = self.root / "ord_draft.lean"
        draft.write_text("lemma h : 1 = 1 := rfl\ntheorem OMA.solution : True := by sorry\n", encoding="utf-8")
        rescue.create_rescue_bundle(self.cfg, "a", "OrdU.R1.H2", draft, force=True)

        pkt_ref = step_back_critic.build_blind_evidence_packet(self.cfg, since_epoch=0.0)

        def _fake_invoke(_cfg, _prompt, **_kw):
            return {
                "bundles": [
                    {
                        "id": bid,
                        "label": ("CLOSED_PROGRESS" if meta["stratum"] == "closed" else "DEAD_END_OR_SUSPECT_H"),
                        "reason": ("closed proof" if meta["stratum"] == "closed" else "over-strong H2"),
                    }
                    for bid, meta in pkt_ref["bundle_meta"].items()
                ],
                "rescues": [
                    {"id": rid, "label": "STALE_SETUP_NOISE", "reason": "stale draft"}
                    for rid in pkt_ref["rescue_meta"]
                ],
                "pathology": "open_tail_spray",
                "summary": "Unclosed setup needs correction.",
                "recommended_adjustments": ["Close open leaves first."],
            }

        # 1. If ack_step_back fails, verdict & history are already persisted on disk and feedback MUST NOT run
        verdict_existed_at_ack: list[bool] = []
        history_existed_at_ack: list[bool] = []

        def _failing_ack(cfg_arg, **_kw):
            vp = cfg_arg.paths.claims_dir / "step_back_verdict.json"
            hp = cfg_arg.paths.claims_dir / "step_back_history.jsonl"
            verdict_existed_at_ack.append(vp.is_file() and bool(json.loads(vp.read_text(encoding="utf-8")).get("ts_epoch")))
            history_existed_at_ack.append(hp.is_file() and bool(hp.read_text(encoding="utf-8").strip()))
            return {"ok": False, "error": "lock_timeout"}

        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake-bin"), \
             mock.patch.object(overseer, "ack_step_back", side_effect=_failing_ack), \
             mock.patch.object(step_back_critic, "apply_critic_feedback", wraps=step_back_critic.apply_critic_feedback) as m_fb:
            res_ack_fail = step_back_critic.run_step_back_critic(self.cfg, force=True, invoke_fn=_fake_invoke)
        self.assertFalse(res_ack_fail["ok"])
        self.assertEqual(res_ack_fail["reason"], "ack_failed")
        self.assertEqual(verdict_existed_at_ack, [True])
        self.assertEqual(history_existed_at_ack, [True])
        m_fb.assert_not_called()
        self.assertEqual(claims.get_problem_attempt_notes(self.cfg, "OrdU.R1"), [])

        # 2. On successful run: persist verdict -> ack_step_back -> apply_critic_feedback
        call_order: list[str] = []
        orig_ack = overseer.ack_step_back
        orig_fb = step_back_critic.apply_critic_feedback

        def _traced_ack(cfg_arg, **kw):
            vp = cfg_arg.paths.claims_dir / "step_back_verdict.json"
            self.assertTrue(vp.is_file())
            call_order.append("ack")
            return orig_ack(cfg_arg, **kw)

        def _traced_fb(cfg_arg, verdict_arg):
            call_order.append("feedback")
            return orig_fb(cfg_arg, verdict_arg)

        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake-bin"), \
             mock.patch.object(overseer, "ack_step_back", side_effect=_traced_ack), \
             mock.patch.object(step_back_critic, "apply_critic_feedback", side_effect=_traced_fb):
            res_ok = step_back_critic.run_step_back_critic(self.cfg, force=True, invoke_fn=_fake_invoke)
        self.assertTrue(res_ok["ok"], res_ok)
        self.assertEqual(call_order, ["ack", "feedback"])
        v_ok = res_ok["verdict"]
        self.assertGreater(float(v_ok["ts_epoch"]), 0.0)
        notes_before_dup = len(claims.get_problem_attempt_notes(self.cfg, "OrdU.R1"))
        self.assertEqual(notes_before_dup, 1)

        # 3. Replaying apply_critic_feedback with the same ts_epoch is strictly idempotent
        dup_fb = step_back_critic.apply_critic_feedback(self.cfg, v_ok)
        self.assertTrue(dup_fb.get("skipped_duplicate"))
        self.assertEqual(dup_fb["annotated_dead_ends"], [])
        self.assertEqual(dup_fb["annotated_noise_rescues"], [])
        self.assertEqual(dup_fb["ledger_categories"], [])
        self.assertEqual(len(claims.get_problem_attempt_notes(self.cfg, "OrdU.R1")), notes_before_dup)


if __name__ == "__main__":
    unittest.main()
