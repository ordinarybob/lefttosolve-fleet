"""Focused unit tests for calibrated Tier-0 auditor, closed-loop reaper, and parity fixes."""
from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from lts_fleet.auditor import (
    _load_open_review_flagged_map,
    audit_statement_text,
    load_statement_metadata,
)
from lts_fleet.claims import (
    _DEAD_TREE_REASON_RE,
    _PERMANENT_RACED_REASON_RE,
    check_remote_taken,
    is_filtered_target_name,
)
from lts_fleet.cli import main as cli_main
from lts_fleet.config import FleetConfig
from lts_fleet.discover import (
    _fetch_unregistered_rids,
    _load_settled_elsewhere_sets_checked,
    extract_fast_tags,
    next_targets,
    refresh_queues_coordinated,
)
from lts_fleet.http_util import fetch_reported_roots_batch, query_frontier
from lts_fleet.lean_ops import stage_target
from lts_fleet.mcp_server import FleetMcpDispatcher
from lts_fleet.overseer import run_audit
from lts_fleet.reaper import load_family_telemetry_adjustments, reap_fleet_telemetry
from lts_fleet.submitter import (
    _atomic_conflict_rel_paths,
    _recover_orphaned_processing,
    _run_oma_send,
)


def _make_cfg(tmp: Path) -> FleetConfig:
    cfg_path = tmp / "fleet.config.json"
    data = {
        "schema_version": 2,
        "workspace_root": str(tmp),
        "github_handle": "testuser",
        "aggressiveness": "balanced",
        "workers": {"names": ["a", "b"], "submitters": ["submitter"]},
        "paths": {
            "oma_root": str(tmp / "open-math-agents"),
            "fc_root": str(tmp / "formal-conjectures"),
            "workers_dir": str(tmp / "workers"),
            "claims_dir": str(tmp / "claims"),
        },
        "backend": {"provider": "local"},
        "discovery": {"statement_auditor": True},
    }
    cfg_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    cfg = FleetConfig.load(explicit_path=str(cfg_path))
    cfg.paths.ensure_runtime_dirs()
    (cfg.paths.oma_root / "statements").mkdir(parents=True, exist_ok=True)
    (cfg.paths.oma_root / "reductions").mkdir(parents=True, exist_ok=True)
    (cfg.paths.oma_root / "proofs").mkdir(parents=True, exist_ok=True)
    (cfg.paths.oma_root / "data").mkdir(parents=True, exist_ok=True)
    for w in ("a", "b"):
        for sub in ("statements", "reductions", "proofs", "data"):
            (cfg.paths.worker_oma(w) / sub).mkdir(parents=True, exist_ok=True)
        (cfg.paths.worker_scratch(w)).mkdir(parents=True, exist_ok=True)
    return cfg


class TestReaperAndParityFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cfg = _make_cfg(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # --- Step 1: Calibrated Tier-0 auditor & local source_cache ---

    def test_auditor_calibrated_risk_and_source_cache(self) -> None:
        # Short synthetic statement stays unaffected and carries risk_p_flagged
        short = "import Mathlib\ntheorem OMA.statement : ∀ n : Nat, n + 0 = n := by sorry\n"
        r_short = audit_statement_text("mo-12345", short)
        self.assertTrue(r_short["ok"])
        self.assertEqual(r_short["severity"], "pass")
        self.assertEqual(r_short["flags"], [])
        self.assertIsInstance(r_short["risk_p_flagged"], float)

        # >= 120B unreviewed MO statement triggering calibrated high-risk threshold (>= 0.85)
        risky_mo = (
            "import Mathlib\n"
            "/-- Theorem 3.2 in paper: check finite difference identity. -/\n"
            "theorem OMA.statement : ∀ x : Fin 10, (x : Nat) - 1 / 2 = (x : Nat) - 1 / 3 "
            "∧ (x : Nat) + 0 = (x : Nat) - 0 ∧ (x : Nat) ≤ 10 := by sorry\n"
        )
        r_risky = audit_statement_text("mo-99999", risky_mo)
        self.assertGreaterEqual(r_risky["risk_p_flagged"], 0.85)
        self.assertEqual(r_risky["severity"], "block")
        self.assertFalse(r_risky["ok"])
        self.assertIn("calibrated_high_risk", r_risky["flags"])

        # Same statement marked open_review=confirmed does not get calibrated-blocked
        r_conf = audit_statement_text("mo-99999", risky_mo, metadata={"open_review": "confirmed"})
        self.assertTrue(r_conf["ok"])
        self.assertNotIn("calibrated_high_risk", r_conf["flags"])

        # Local source_cache metadata activates mo_closed and oeis_kw_dead_uned offline
        sc_dir = self.root / "source_cache"
        sc_dir.mkdir(parents=True, exist_ok=True)
        (sc_dir / "se_mathoverflow_4242.json").write_text(
            json.dumps({"items": [{"closed_reason": "duplicate", "tags": ["nt.number-theory"]}]}),
            encoding="utf-8",
        )
        (sc_dir / "oeis_A000777.json").write_text(
            json.dumps({"results": [{"keyword": "nonn,uned"}]}),
            encoding="utf-8",
        )
        meta_mo = load_statement_metadata("mo-4242", oma_root=self.cfg.paths.oma_root)
        self.assertEqual(meta_mo.get("closed_reason"), "duplicate")
        self.assertIn("mo_closed", audit_statement_text("mo-4242", short, metadata=meta_mo)["flags"])

        meta_oeis = load_statement_metadata("oeis-a000777", oma_root=self.cfg.paths.oma_root)
        self.assertIn("uned", meta_oeis.get("keywords", []))
        self.assertIn("oeis_kw_dead_uned", audit_statement_text("oeis-a000777", short, metadata=meta_oeis)["flags"])

        # _load_open_review_flagged_map caches by (mtime_ns, size) to avoid re-parsing open_review.json
        or_dir = self.cfg.paths.oma_root / "content"
        or_dir.mkdir(parents=True, exist_ok=True)
        (or_dir / "open_review.json").write_text(json.dumps({"flagged": {"mo-888": True}}), encoding="utf-8")
        with mock.patch("lts_fleet.auditor._read_json_file_safe", return_value={"flagged": {"mo-888": True}}) as m_read:
            f1 = _load_open_review_flagged_map(self.cfg.paths.oma_root)
            f2 = _load_open_review_flagged_map(self.cfg.paths.oma_root)
        self.assertIn("mo-888", f1)
        self.assertEqual(f1, f2)
        self.assertEqual(m_read.call_count, 1)

    # --- Step 2: Closed-loop telemetry reaper ---

    def test_reaper_weights_clusters_scratch_overseer_and_mcp(self) -> None:
        res_path = self.cfg.paths.handoff_results
        res_path.parent.mkdir(parents=True, exist_ok=True)
        res_rows = [
            {"event": "submit_ok", "problem": f"erdos-{i}.R1.H1", "elapsed_s": 40.0 + i}
            for i in range(6)
        ] + [
            {"event": "submit_fail", "problem": "oeis-a100.R1.H1", "tail": "excessive memory"},
            {"event": "send", "rc": 1, "output": "HTTP 429 too many requests"},
        ]
        res_path.write_text("\n".join(json.dumps(r) for r in res_rows) + "\n", encoding="utf-8")

        skip_rows = [
            {"problem": f"oeis-a{200 + i}.R1.H1", "reason": "open_research_core conjecture"}
            for i in range(6)
        ] + [
            {"problem": "tiny-1", "reason": "open conjecture"},
            {"problem": "tiny-2", "reason": "open conjecture"},
        ]
        self.cfg.paths.skip_file.write_text(
            "\n".join(json.dumps(r) for r in skip_rows) + "\n",
            encoding="utf-8",
        )

        # Recurring scratch generators across 2 workers
        for w in ("a", "b"):
            (self.cfg.paths.worker_scratch(w) / "gen_test.py").write_text(
                "def emit_lean(x):\n    return f'proofs/{x}.lean'\n",
                encoding="utf-8",
            )

        rep = reap_fleet_telemetry(self.cfg, write_weights=True)
        self.assertGreater(rep["family_adjustments"]["erdos"], 0.0)
        self.assertLess(rep["family_adjustments"]["oeis"], 0.0)
        self.assertNotIn("tiny", rep["family_adjustments"])  # n < 5 stays unadjusted
        self.assertEqual(rep["family_stats"]["erdos"]["median_verify_s"], 43.0)

        # Failure cluster >= 3 appears as systematization candidate
        sys_cats = {c["category"] for c in rep["systematization_candidates"]}
        self.assertIn("approach_barrier", sys_cats)

        # Scratch harvest detection finds lean_code_generator across 2 workers
        sc_pats = {s["pattern"] for s in rep["scratch_harvest_candidates"]}
        self.assertIn("lean_code_generator", sc_pats)

        # Clamped fail-soft loader (rejects non-finite JSON constants safely)
        adj = load_family_telemetry_adjustments(self.cfg)
        self.assertEqual(adj["erdos"], rep["family_adjustments"]["erdos"])
        w_file = self.cfg.paths.claims_dir / "telemetry_weights.json"
        w_file.write_text(json.dumps({"family_adjustments": {"erdos": 999.0, "oeis": -999.0}}), encoding="utf-8")
        self.assertEqual(load_family_telemetry_adjustments(self.cfg), {"erdos": 10.0, "oeis": -12.0})
        w_file.write_text('{"family_adjustments": {"erdos": NaN}}', encoding="utf-8")
        self.assertEqual(load_family_telemetry_adjustments(self.cfg), {})

        # MCP tool returns insights read-only
        disp = FleetMcpDispatcher(self.cfg)
        r_mcp = disp.handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fleet_reap_insights", "arguments": {}}}
        )
        self.assertFalse(r_mcp["result"]["isError"])
        self.assertIn("failure_clusters", json.loads(r_mcp["result"]["content"][0]["text"]))

        # Overseer audit attaches reap_insights
        w_file.unlink(missing_ok=True)
        audit = run_audit(self.cfg, read_only=True)
        self.assertIn("reap_insights", audit)
        self.assertIn("totals", audit["reap_insights"])

    # --- Step 3: Discovery & HTTP parity ---

    def test_discover_fast_tags_settled_filter_frontier_and_shard_fallback(self) -> None:
        # extract_fast_tags detects SELF_PROVED, NOT_NONEMPTY, VACUOUS, FINITE
        txt = (
            "def H1 : Prop := ¬ Nonempty (Fin 5)\n"
            "def H2 : Prop := ∀ n : Nat, n < 20 → n = n\n"
            "def H3 : Prop := True\n"
            "private theorem h3_ok : H3 := trivial\n"
        )
        tags = extract_fast_tags(txt, ["H1", "H2", "H3", "H4", "H5", "H6", "H7", "H8", "H9", "H10", "H11"], {
            "H1": "¬ Nonempty (Fin 5)",
            "H2": "∀ n : Nat, n < 20 → n = n",
            "H3": "True",
            "H4": "∀ c : ℂ, ‖c‖ ≤ 2 → 0 ≤ c.im → True",
            "H5": "∀ q δ : ℚ, q ≤ 3 / 4 → True",
            "H6": "∀ K : Set ℝ, K.Nonempty → ¬ IsEllipse K → True",
            "H7": "∀ S : Set ℕ, ¬ S.Nonempty → False",
            "H8": "¬ Function.Injective f",
            "H9": "∀ a : ℕ → ℕ, a 0 ≤ 300 → IsA235598 a → True",
            "H10": "∀ (n : ℕ), n ≤ 300 → ∀ (H : Subgroup (Equiv.Perm (Fin n))), 3 ≤ n → True",
            "H11": "∀ k : ℕ, k ≤ 300 → k < 9 → True",
        })
        self.assertIn("NOT_NONEMPTY", tags["H1"])
        self.assertIn("FINITE", tags["H2"])
        self.assertIn("SELF_PROVED", tags["H3"])
        self.assertNotIn("FINITE", tags.get("H4", []))
        self.assertNotIn("FINITE", tags.get("H5", []))
        self.assertNotIn("VACUOUS", tags.get("H6", []))
        self.assertIn("VACUOUS", tags["H7"])
        self.assertIn("VACUOUS", tags["H8"])
        self.assertNotIn("FINITE", tags.get("H9", []))
        self.assertNotIn("FINITE", tags.get("H10", []))
        self.assertIn("FINITE", tags["H11"])

        # settled_elsewhere skips not_open.json, community_reports.json, oeis.json
        se_dir = self.cfg.paths.oma_root / "data" / "settled_elsewhere"
        se_dir.mkdir(parents=True, exist_ok=True)
        (se_dir / "libraries.json").write_text(json.dumps({"entries": ["mo-keep"]}), encoding="utf-8")
        (se_dir / "not_open.json").write_text(json.dumps({"entries": ["mo-drop1"]}), encoding="utf-8")
        (se_dir / "community_reports.json").write_text(json.dumps({"entries": ["mo-drop2"]}), encoding="utf-8")
        (se_dir / "oeis.json").write_text(json.dumps({"entries": ["oeis-drop3"]}), encoding="utf-8")
        known, _, errs = _load_settled_elsewhere_sets_checked(self.cfg.paths.oma_root)
        self.assertEqual(errs, [])
        self.assertEqual(known, {"mo-keep"})

        # query_frontier targets wiki.lefttosolve.com and discover extracts leaves[*].node
        with mock.patch(
            "lts_fleet.http_util.http_get_json",
            return_value=(200, [{"leaves": [{"node": "mo-77.R1.H2"}]}]),
        ) as m_get:
            fr = query_frontier(self.cfg, max_open=2, limit=25)
        self.assertTrue(m_get.call_args.args[0].startswith("https://wiki.lefttosolve.com/api/frontier"))
        self.assertEqual(fr[0]["leaves"][0]["node"], "mo-77.R1.H2")

        # fetch_reported_roots_batch caches bad states and filters flagged/reported
        with mock.patch(
            "lts_fleet.http_util.http_get_json",
            side_effect=lambda url, **kw: (
                (200, {"problems": [{"id": "mo-rep", "state": "reported"}]})
                if "mo-rep" in url
                else (200, {"problems": [{"id": "mo-ok", "state": "open"}]})
            ),
        ):
            bad = fetch_reported_roots_batch(self.cfg, ["mo-rep", "mo-ok"], max_workers=2)
        self.assertEqual(bad, {"mo-rep"})
        bad_allow = fetch_reported_roots_batch(
            self.cfg, ["mo-rep", "mo-ok"], max_probe=0, allow_reported_solved_elsewhere=True
        )
        self.assertEqual(bad_allow, set())

        # _fetch_unregistered_rids queries leaf `<rid>.<first_h>` instead of bare `rid`
        queried: list[str] = []

        def _fake_meta(pid: str, **kw):
            queried.append(pid)
            return {"unregistered": {"reduction": "R4"}}

        with mock.patch("lts_fleet.http_util.fetch_problem_meta", side_effect=_fake_meta):
            unreg = _fetch_unregistered_rids(
                self.cfg,
                [{"rid": "mo-55.R4", "open_hs": ["H1", "H2"]}],
                max_probe=5,
            )
        self.assertEqual(queried, ["mo-55.R4.H1"])
        self.assertEqual(unreg, {"mo-55.R4"})

        # End-to-end refresh: FAMOUS_BODY_KW excluded, vetted FC gets urgent fast-win, unvetted community does not
        cat_p = self.cfg.paths.oma_root / "data" / "catalog.json"
        cat_p.parent.mkdir(parents=True, exist_ok=True)
        cat_data = json.loads(cat_p.read_text(encoding="utf-8")) if cat_p.is_file() else {"problems": []}
        probs_obj = cat_data.get("problems")
        if isinstance(probs_obj, dict):
            probs_obj["fc-urg"] = {"id": "fc-urg", "kind": "known", "difficulty": 10}
        else:
            cat_data.setdefault("problems", []).append({"id": "fc-urg", "kind": "known", "difficulty": 10})
        cat_p.write_text(json.dumps(cat_data), encoding="utf-8")

        (self.cfg.paths.oma_root / "reductions" / "mo-bad.R1.lean").write_text(
            "def H1 : Prop := RiemannHypothesis\ndef H2 : Prop := True\n",
            encoding="utf-8",
        )
        (self.cfg.paths.oma_root / "reductions" / "fc-urg.R1.lean").write_text(
            "def H1 : Prop := ¬ Nonempty (Fin 3)\ndef H2 : Prop := ∀ n : Nat, n = n\n",
            encoding="utf-8",
        )
        (self.cfg.paths.oma_root / "reductions" / "mo-comm-vac.R1.lean").write_text(
            "def H1 : Prop := ¬ Nonempty (Fin 3)\ndef H2 : Prop := ∀ n : Nat, n = n\n",
            encoding="utf-8",
        )
        refresh_queues_coordinated(self.cfg, kinds=("tree",), fetch_upstream=False)
        t_data = json.loads(self.cfg.paths.tree_queue.read_text(encoding="utf-8"))
        rids = [it["rid"] for it in t_data["items"]]
        # Math conjecture bodies are no longer subjectively excluded from discovery
        self.assertIn("mo-bad.R1", rids)
        self.assertIn("fc-urg.R1", rids)
        urg_it = next(it for it in t_data["items"] if it["rid"] == "fc-urg.R1")
        self.assertTrue(urg_it["has_urgent_fast_win"])
        self.assertIn("NOT_NONEMPTY", urg_it["fast_tags"])
        if "mo-comm-vac.R1" in rids:
            comm_it = next(it for it in t_data["items"] if it["rid"] == "mo-comm-vac.R1")
            self.assertFalse(comm_it["has_urgent_fast_win"])

        # Single-item/vetted queue still returned to both workers via mine+others shard fallback
        for w in ("a", "b"):
            picks = next_targets(self.cfg, worker=w, mode="tree", top=5, live_pending_check=False)
            self.assertTrue(any(p["target"].startswith("fc-urg.R1.") for p in picks), w)

    # --- Step 4: Claims parity & claim skip lease/lock release ---

    def test_claims_parallel_closure_tier3_regex_and_skip_releases_lock(self) -> None:
        # Math, physics, and CS targets are NOT subjectively filtered; NON_MATH_KEYWORDS is retired and blocking is strictly scoped
        from lts_fleet.safety_triggers import record_safety_trigger_incident

        self.assertFalse(is_filtered_target_name("wp-riemann-hypothesis"))
        self.assertFalse(is_filtered_target_name("mo-twin-prime-conjecture"))
        self.assertFalse(is_filtered_target_name("phys-fluid-sim"))
        self.assertFalse(is_filtered_target_name("wpc-one-way-functions.R1.H2.R1.H1"))
        self.assertFalse(is_filtered_target_name("mo-104444"))
        self.assertFalse(is_filtered_target_name("mo-104444.R1.H1"))
        record_safety_trigger_incident(self.cfg, target_id="mo-104444", harness="codex", model="default", trigger_type="cyber", worker="a", session_id="rp-s1")
        record_safety_trigger_incident(self.cfg, target_id="mo-104444", harness="codex", model="default", trigger_type="cyber", worker="b", session_id="rp-s2")
        self.assertTrue(is_filtered_target_name("mo-104444", cfg=self.cfg, harness="codex", model="default"))
        self.assertTrue(is_filtered_target_name("mo-104444", cfg=self.cfg, harness="claude-code", model="default"))
        self.assertFalse(is_filtered_target_name("mo-104444", cfg=self.cfg, harness="gemini-cli", model="default"))
        self.assertFalse(is_filtered_target_name("mo-104444.R1.H1", cfg=self.cfg, harness="codex", model="default"))
        self.assertFalse(is_filtered_target_name("mo-104444", cfg=self.cfg, harness="codex", model="gpt-5-codex"))
        self.assertFalse(is_filtered_target_name("wp-hodge-conjecture.R1.H3.R1.H2"))
        self.assertFalse(is_filtered_target_name("wp-density-hypothesis-for-zeroes-of-the-riemann-zeta-function.R1.H1"))
        self.assertFalse(is_filtered_target_name("wp-fatou-conjecture.R1.H2.R1.H2"))
        self.assertFalse(is_filtered_target_name("wp-reinhardt-s-conjecture.R2.H2"))
        self.assertFalse(is_filtered_target_name("oeis-a284815.R1.H2"))
        self.assertFalse(is_filtered_target_name("wp-erdos-conjecture-on-arithmetic-progressions.R1.H1.R1.H1"))
        self.assertTrue(_DEAD_TREE_REASON_RE.search("dead tree: sibling H2 is false counterexample n=2"))
        self.assertFalse(_DEAD_TREE_REASON_RE.search("sibling_open_core"))
        self.assertFalse(_DEAD_TREE_REASON_RE.search("core of Foo conjecture"))
        self.assertTrue(_PERMANENT_RACED_REASON_RE.search("unregistered 4th+ split"))

        # Transitive parallel reduction closure: P.R2 is closed by P.R2.H1 + P.R2.H2 -> claiming P.R1.H1 blocked
        (self.cfg.paths.oma_root / "reductions" / "par.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\n", encoding="utf-8"
        )
        (self.cfg.paths.oma_root / "reductions" / "par.R2.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\n", encoding="utf-8"
        )
        (self.cfg.paths.oma_root / "proofs" / "par.R2.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        (self.cfg.paths.oma_root / "proofs" / "par.R2.H2.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        hit = check_remote_taken(self.cfg, "par.R1.H1")
        self.assertIsNotNone(hit)
        self.assertIn("transitively solved", hit)

        # claim skip releases lock and desk lease
        lk = self.cfg.paths.claims_dir / "mo-skipme.lock"
        lk.write_text("solver=a\nproblem=mo-skipme\n", encoding="utf-8")
        lease_file = self.cfg.paths.worker_oma("a") / ".oma" / "leases" / "mo-skipme"
        lease_file.parent.mkdir(parents=True, exist_ok=True)
        lease_file.write_text("tok123", encoding="utf-8")
        with mock.patch("lts_fleet.claims.release_desk_lease", return_value=True) as m_rel:
            rc = cli_main(
                [
                    "--config",
                    str(self.cfg.config_path),
                    "claim",
                    "skip",
                    "--worker",
                    "a",
                    "--problem",
                    "mo-skipme",
                    "--reason",
                    "open conjecture core",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertFalse(lk.exists())
        m_rel.assert_called_once()

    # --- Step 5: Staging & submitter parity ---

    def test_remote_stage_defers_oleans_and_submitter_parity(self) -> None:
        # Pure remote backend skips remote .olean compile RPCs during stage_target
        (self.cfg.paths.worker_oma("a") / "statements" / "rem1.lean").write_text(
            "import Mathlib\ntheorem OMA.statement : True := trivial\n", encoding="utf-8"
        )
        remote_data = dict(self.cfg.data)
        remote_data["backend"] = {"provider": "ssh", "options": {"host": "example.invalid", "remote_fc_dir": "/opt/fc"}}
        self.cfg.data = remote_data
        fake_backend = mock.Mock(name="ssh")
        fake_backend.name = "ssh"
        with (
            mock.patch("lts_fleet.lean_ops.load_backend", return_value=fake_backend),
            mock.patch("lts_fleet.lean_ops.backend_uses_local_compute", return_value=False),
            mock.patch("lts_fleet.lean_ops.index_track_upstream_statement", return_value=True),
        ):
            rc = stage_target(self.cfg, "a", "rem1", compile_oleans=True, fetch_brief=False)
        self.assertEqual(rc, 0)
        fake_backend.compile.assert_not_called()

        # _atomic_conflict_rel_paths supports statement items
        self.assertEqual(
            _atomic_conflict_rel_paths([("newprob", "statement"), ("newprob", "proof")]),
            ["statements/newprob.lean", "proofs/newprob.lean"],
        )

        # _recover_orphaned_processing cleans leftover OMASubmission_* files
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        sub_fc = self.cfg.paths.submitter_fc("submitter")
        (sub_oma / ".oma" / "batch").mkdir(parents=True, exist_ok=True)
        sub_fc.mkdir(parents=True, exist_ok=True)
        orphan = sub_fc / "OMASubmission_abc.lean"
        orphan.write_text("-- stale", encoding="utf-8")
        _recover_orphaned_processing(self.cfg, "submitter", sub_oma)
        self.assertFalse(orphan.exists())

        # _run_oma_send fetches both refs/remotes/upstream/main & refs/oma/upstream/... and writes stamp
        oma_sh = sub_oma / "tools" / "oma.sh"
        oma_sh.parent.mkdir(parents=True, exist_ok=True)
        oma_sh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (sub_oma / ".git").mkdir(parents=True, exist_ok=True)
        sha = "a" * 40
        calls: list[list[str]] = []

        def _fake_run(cmd, **kw):
            calls.append(list(cmd))
            if "rev-parse" in cmd:
                return mock.Mock(returncode=0, stdout=sha + "\n", stderr="", timed_out=False)
            return mock.Mock(returncode=0, stdout="ok", stderr="", timed_out=False)

        self.cfg.data["backend"] = {"provider": "local"}
        with (
            mock.patch.object(self.cfg, "resolve_bash", return_value=sys.executable),
            mock.patch.object(self.cfg, "tool_bin", return_value="git"),
            mock.patch("lts_fleet.submitter._repo_is_shallow", return_value=True),
            mock.patch("lts_fleet.submitter._should_skip_coalesced_fetch", return_value=False),
            mock.patch("lts_fleet.submitter.run_managed_subprocess", side_effect=_fake_run),
            mock.patch("lts_fleet.submitter._cleanup_dead_batch_locks", return_value=[]),
        ):
            rc_s, _ = _run_oma_send(self.cfg, sub_oma, sub_fc, 10)
        self.assertEqual(rc_s, 0)
        fetch_calls = [c for c in calls if "fetch" in c]
        self.assertTrue(fetch_calls)
        self.assertIn("+refs/heads/main:refs/oma/upstream/lefttosolve2/open-math-agents", fetch_calls[0])
        stamp = sub_oma / ".oma" / "upstream.lefttosolve2.open-math-agents"
        self.assertTrue(stamp.is_file())
        self.assertTrue(stamp.read_text(encoding="utf-8").strip().endswith(sha))

    def test_conversion_telemetry_reaper_kind_profile_sync_and_submitter_proof_counts(self) -> None:
        from lts_fleet.overseer import _compute_conversion_telemetry, _submitter_summary
        from lts_fleet.profile_sync import collect_local_verified_proofs

        now = time.time()
        # 1) _compute_conversion_telemetry expands atomic_handoff items, skips bare reductions & dropped handoffs
        events = [
            {"ts_epoch": now - 600, "kind": "claim", "problem": "oeis-a194696.R2.H1"},
            {"ts_epoch": now - 590, "kind": "claim", "problem": "oeis-a194696.R2.H2"},
            {"ts_epoch": now - 580, "kind": "claim", "problem": "oeis-a283645-c2"},
            {
                "ts_epoch": now - 500,
                "kind": "atomic_handoff",
                "items": ["oeis-a194696.R2", "oeis-a194696.R2.H1", "oeis-a194696.R2.H2"],
            },
            {"ts_epoch": now - 400, "kind": "handoff", "problem": "oeis-a283645-c2"},
            {
                "ts_epoch": now - 300,
                "kind": "pre_send_upstream_conflict",
                "dropped_ids": ["oeis-a283645-c2"],
                "dropped_rels": ["proofs/oeis-a283645-c2.lean"],
            },
        ]
        conv = _compute_conversion_telemetry(events, now)
        self.assertEqual(conv["6h"]["solves"], 2)
        self.assertEqual(conv["6h"]["by_depth"]["1"]["solves"], 2)
        self.assertNotIn("0", {k for k, v in conv["6h"]["by_depth"].items() if v["solves"] > 0})

        # Passing verified_solves uses exact accepted solves
        conv_vs = _compute_conversion_telemetry(
            events,
            now,
            verified_solves=[
                {"id": "oeis-a194696.R2.H1", "ts_epoch": now - 100},
                {"id": "oeis-a194696.R2", "ts_epoch": now - 100},
            ],
        )
        self.assertEqual(conv_vs["6h"]["solves"], 1)
        self.assertEqual(conv_vs["6h"]["by_depth"]["1"]["solves"], 1)

        # 2) reaper.py mines events.jsonl rows using "kind" (compile rc!=0, raced_mid_flight, pre_send_upstream_conflict)
        (self.cfg.paths.claims_dir / "events.jsonl").write_text(
            "\n".join(
                json.dumps(r)
                for r in [
                    {"ts_epoch": now - 200, "kind": "compile", "problem": "mo-1", "rc": 1, "diagnostics": "excessive memory"},
                    {"ts_epoch": now - 150, "kind": "raced_mid_flight", "problem": "oeis-a555"},
                    {"ts_epoch": now - 100, "kind": "pre_send_upstream_conflict", "dropped_ids": ["erdos-77"]},
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        rep = reap_fleet_telemetry(self.cfg, write_weights=False)
        cats = {c["category"] for c in rep["failure_clusters"]}
        self.assertIn("oom_or_memory", cats)
        self.assertEqual(rep["family_stats"]["oeis"]["raced"], 1)
        self.assertEqual(rep["family_stats"]["erdos"]["raced"], 1)

        # 3) collect_local_verified_proofs excludes dropped handoff/done proof not in site.tsv
        ho_done = self.cfg.paths.handoff_done
        ho_done.mkdir(parents=True, exist_ok=True)
        (ho_done / "100_1_aa_solver-c_oeis-a283645-c2.json").write_text(
            json.dumps({"problem": "oeis-a283645-c2", "worker": "solver-c", "ts_epoch": now - 400}),
            encoding="utf-8",
        )
        (ho_done / "101_1_bb_solver-f_oeis-a194696__atomic.json").write_text(
            json.dumps(
                {
                    "problem": "oeis-a194696.R2",
                    "worker": "solver-f",
                    "ts_epoch": now - 400,
                    "items": [
                        {"problem": "oeis-a194696.R2", "kind": "reduction", "rel_path": "reductions/oeis-a194696.R2.lean"},
                        {"problem": "oeis-a194696.R2.H1", "kind": "proof", "rel_path": "proofs/oeis-a194696.R2.H1.lean"},
                        {"problem": "oeis-a194696.R2.H2", "kind": "proof", "rel_path": "proofs/oeis-a194696.R2.H2.lean"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.cfg.paths.handoff_results.parent.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.handoff_results.write_text(
            json.dumps(
                {
                    "ts_epoch": now - 300,
                    "event": "pre_send_upstream_conflict",
                    "dropped_ids": ["oeis-a283645-c2"],
                    "dropped_rels": ["proofs/oeis-a283645-c2.lean"],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        proofs = collect_local_verified_proofs(
            self.cfg,
            events=[],
            _verified_solves=[
                {"id": "oeis-a194696.R2.H1", "ts_epoch": now - 350, "worker": "f"},
                {"id": "oeis-a194696.R2.H2", "ts_epoch": now - 350, "worker": "f"},
            ],
        )
        pids = {p["problem_id"] for p in proofs}
        self.assertEqual(pids, {"oeis-a194696.R2.H1", "oeis-a194696.R2.H2"})

        # 4) _submitter_summary exposes done_proofs, site_proof_receipts, and site_reduction_receipts
        sub_batch = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch"
        sub_batch.mkdir(parents=True, exist_ok=True)
        (sub_batch / "site.tsv").write_text(
            f"{int(now - 300)}\tabc\tproofs/oeis-a194696.R2.H1.lean\treceipt 1\n"
            f"{int(now - 300)}\tabc\tproofs/oeis-a194696.R2.H2.lean\treceipt 2\n"
            f"{int(now - 300)}\tabc\treductions/oeis-a194696.R2.lean\treceipt 3\n",
            encoding="utf-8",
        )
        ss = _submitter_summary(self.cfg)
        self.assertEqual(ss["handoff"]["done"], 2)
        self.assertEqual(ss["handoff"]["done_proofs"], 3)
        self.assertEqual(ss["batch"]["site_receipts"], 3)
        self.assertEqual(ss["batch"]["site_proof_receipts"], 2)
        self.assertEqual(ss["batch"]["site_reduction_receipts"], 1)

    def test_remote_compile_slot_tracking_and_service_overview(self) -> None:
        from unittest import mock

        from lts_fleet.resources import (
            REMOTE_COMPILE_SLOTS_DIRNAME,
            host_boot_id,
            snapshot_remote_compile_slots,
            track_remote_compile,
        )
        from lts_fleet.service import FleetService

        # Live entry exists inside context and vanishes on exit
        with track_remote_compile(
            self.cfg,
            worker="c",
            file_path=Path("workers/solver-c/scratch/PaleyFrame.lean"),
            backend_name="remote_stub",
        ):
            live = snapshot_remote_compile_slots(self.cfg, reap=False)
            self.assertEqual(len(live), 1)
            self.assertEqual(live[0]["worker"], "c")
            self.assertEqual(live[0]["target"], "PaleyFrame.lean")
            self.assertEqual(live[0]["label"], "solver-c: PaleyFrame.lean")
            self.assertEqual(live[0]["backend"], "remote_stub")

            # Verify service.get_overview() surfaces remote active slots & adjusts static free_slots
            fake_bh = {
                "ok": True,
                "backend": "remote_stub",
                "total_slots": 10,
                "free_slots": 10,
                "nodes": [{"id": "remote_stub", "transport": "remote_stub", "ok": True, "max_slots": 10, "free_slots": 10}],
            }
            svc = FleetService(config_path=self.cfg.config_path, run_recovery=False)
            with (
                mock.patch.object(svc, "_get_backend_health_for_cfg", return_value=fake_bh),
                mock.patch("lts_fleet.service.run_audit", return_value={
                    "backend": "remote_stub",
                    "host": {"compile_slots_active": 0, "compile_slots_max": 10, "compile_slots_from_backend": False},
                    "verified_solves_per_hour": {"fleet": {"1h": 0.0, "4h": 0.0, "24h": 0.0, "total_verified": 0, "total_reductions": 0}, "by_worker": {}},
                    "checks_1h": 0,
                    "checks_pass_1h": 0,
                    "workers": [],
                }),
            ):
                ov = svc.get_overview()
            self.assertEqual(ov["compile_gate"]["source"], "remote")
            self.assertEqual(ov["compile_gate"]["active_count"], 1)
            self.assertEqual(ov["compile_gate"]["max_slots"], 10)
            self.assertEqual(ov["compile_gate"]["active_slots"][0]["target"], "PaleyFrame.lean")
            self.assertEqual(ov["backend_health"]["free_slots"], 9)
            self.assertEqual(ov["backend_health"]["nodes"][0]["free_slots"], 9)

        self.assertEqual(snapshot_remote_compile_slots(self.cfg, reap=False), [])

        # Dead/expired slot is ignored on read-only snapshot and deleted when reap=True
        slots_dir = self.cfg.paths.claims_dir / REMOTE_COMPILE_SLOTS_DIRNAME
        slots_dir.mkdir(parents=True, exist_ok=True)
        stale_fp = slots_dir / "999999_z_dead.json"
        stale_fp.write_text(
            json.dumps({
                "worker": "z",
                "target": "Dead.lean",
                "pid": 999999,
                "boot_id": host_boot_id(),
                "started_epoch": time.time() - 7200,
            }),
            encoding="utf-8",
        )
        self.assertEqual(snapshot_remote_compile_slots(self.cfg, reap=False), [])
        self.assertTrue(stale_fp.exists())
        self.assertEqual(snapshot_remote_compile_slots(self.cfg, reap=True), [])
        self.assertFalse(stale_fp.exists())

    def test_verified_reductions_attribution_and_checks_1h(self) -> None:
        from lts_fleet.overseer import _collect_verified_reductions, compute_verified_solves_per_hour, run_audit

        now = time.time()
        sub_batch = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch"
        sub_batch.mkdir(parents=True, exist_ok=True)
        (sub_batch / "site.tsv").write_text(
            f"{int(now - 300)}\tabc\tproofs/oeis-a194696.R2.H1.lean\treceipt 1\n"
            f"{int(now - 300)}\tabc\treductions/oeis-a194696.R2.lean\treceipt 2\n",
            encoding="utf-8",
        )
        events = [
            {
                "ts_epoch": now - 600,
                "worker": "f",
                "kind": "atomic_submit_ok",
                "items": ["oeis-a194696.R2", "oeis-a194696.R2.H1"],
            },
            {"ts_epoch": now - 120, "worker": "c", "kind": "compile", "rc": 0},
            {"ts_epoch": now - 90, "worker": "c", "kind": "compile", "rc": 1},
            {"ts_epoch": now - 60, "worker": "c", "kind": "compile", "rc": 0},
        ]
        reds = _collect_verified_reductions(self.cfg, events)
        self.assertEqual(len(reds), 1)
        self.assertEqual(reds[0]["id"], "oeis-a194696.R2")
        self.assertEqual(reds[0]["worker"], "f")

        vel = compute_verified_solves_per_hour(self.cfg, _events=events, _now=now)
        self.assertEqual(vel["fleet"]["total_verified"], 1)
        self.assertEqual(vel["fleet"]["total_reductions"], 1)
        self.assertEqual(vel["fleet"]["reductions_1h"], 1)
        self.assertEqual(vel["by_worker"]["f"]["reductions_total"], 1)
        self.assertEqual(vel["by_worker"]["f"]["total"], 1)

        (self.cfg.paths.claims_dir / "events.jsonl").write_text(
            "\n".join(json.dumps(e) for e in events) + "\n",
            encoding="utf-8",
        )
        audit = run_audit(self.cfg, read_only=True)
        self.assertEqual(audit["checks_1h"], 3)
        self.assertEqual(audit["checks_pass_1h"], 2)
        wc = next(w for w in audit["workers"] if w["worker"] == "c")
        self.assertEqual(wc["window_stats"]["checks_1h"], 3)
        self.assertEqual(wc["window_stats"]["checks_pass_1h"], 2)


if __name__ == "__main__":
    unittest.main()
