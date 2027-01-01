"""Tests for objective T1/T2/T3 tier grading, soft-preference routing, and Hygiene auto-tier controller."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from lts_fleet import discover, hygiene
from lts_fleet.config import FleetConfig


class AutoTierRoutingTests(unittest.TestCase):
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
                        "workers": 3,
                        "tier": "any",
                        "worker_names": ["a", "b", "c"],
                    },
                    {
                        "name": "claude-code",
                        "harness": "claude-code",
                        "model": "claude-opus-5-6",
                        "effort": "xhigh",
                        "workers": 3,
                        "tier": "any",
                        "worker_names": ["m", "n", "o"],
                    },
                ],
                "discovery": {"statement_auditor": False, "max_depth": 5, "block_depth_gte": 6},
            },
            cfg_path,
        )
        cfg_path.write_text(json.dumps(self.cfg.data, indent=2), encoding="utf-8")
        self.cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.oma_root.mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "data").mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_grade_candidate_tier_rules(self) -> None:
        self.assertEqual(
            discover.grade_candidate_tier({"source": "rescue", "proven_helpers": 2, "depth": 4}),
            "T1",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "tree", "tier": "P0_own_partial", "open_leaves": 2, "depth": 2}
            ),
            "T1",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "tree", "tier": "P0a_known_closers", "open_leaves": 1, "depth": 2}
            ),
            "T1",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "tree", "tier": "P2_fresh_sweep", "true_last_leaf": True, "depth": 3}
            ),
            "T1",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "tree", "tier": "P2_fresh_sweep", "has_urgent_fast_win": True, "depth": 3}
            ),
            "T1",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "root", "kind": "warmup", "difficulty": 30, "file_size": 4000}
            ),
            "T1",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "root", "kind": "community", "difficulty": 20, "file_size": 8000}
            ),
            "T1",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "root", "kind": "community", "difficulty": 45, "file_size": 8000}
            ),
            "T2",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "tree", "tier": "P2_fresh_sweep", "open_leaves": 3, "depth": 2}
            ),
            "T2",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "rescue", "proven_helpers": 0, "depth": 2}
            ),
            "T2",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "tree", "tier": "P2_fresh_sweep", "open_leaves": 2, "depth": 4}
            ),
            "T3",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "root", "kind": "community", "difficulty": 65, "file_size": 4000}
            ),
            "T3",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "root", "kind": "open", "difficulty": 40, "file_size": 4000, "has_reductions": False}
            ),
            "T3",
        )
        self.assertEqual(
            discover.grade_candidate_tier(
                {"source": "root", "kind": "community", "difficulty": 40, "file_size": 40000}
            ),
            "T3",
        )

    def test_strategy_validation_and_next_targets_soft_preference(self) -> None:
        saved = discover.save_fleet_strategy(
            self.cfg,
            {
                "primary_mode": "both",
                "worker_overrides": {
                    "m": {
                        "prefer_tiers": ["t1", "T1"],
                        "mode": "tree",
                        "include_rescues": True,
                        "source": "auto",
                        "auto_reason": "test step-down",
                        "auto_updated_epoch": 1234.5,
                    },
                    "a": {
                        "prefer_tiers": ["T2", "T3"],
                        "source": "auto",
                    },
                },
            },
            updated_by="hygiene_auto_tier",
        )
        self.assertEqual(saved["worker_overrides"]["m"]["prefer_tiers"], ["T1"])
        self.assertEqual(saved["worker_overrides"]["m"]["source"], "auto")
        self.assertEqual(saved["worker_overrides"]["m"]["auto_reason"], "test step-down")
        with self.assertRaises(ValueError):
            discover.save_fleet_strategy(self.cfg, {"worker_overrides": {"m": {"prefer_tiers": ["T9"]}}})
        with self.assertRaises(ValueError):
            discover.save_fleet_strategy(self.cfg, {"worker_overrides": {"m": {"source": "bogus"}}})

        # Seed queue snapshots with T1, T2, and T3 candidates
        catalog = {
            "p-t1": {"difficulty": 15, "kind": "known"},
            "p-t2": {"difficulty": 45, "kind": "community"},
            "p-t3": {"difficulty": 80, "kind": "open"},
        }
        (self.cfg.paths.oma_root / "data" / "catalog.json").write_text(
            json.dumps(catalog), encoding="utf-8"
        )
        tree_q = {
            "refreshed_epoch": 9_999_999_999.0,
            "items": [
                {
                    "tier": "P2_fresh_sweep",
                    "rid": "p-t3.R1.H1.R1.H1.R1",
                    "root": "p-t3",
                    "kind": "open",
                    "depth": 4,
                    "open_hs": ["H1", "H2", "H3"],
                    "targets": ["p-t3.R1.H1.R1.H1.R1.H1"],
                    "tractability_score": 90.0,
                    "file_size": 2000,
                },
                {
                    "tier": "P2_fresh_sweep",
                    "rid": "p-t2.R1",
                    "root": "p-t2",
                    "kind": "community",
                    "depth": 2,
                    "open_hs": ["H1", "H2", "H3"],
                    "targets": ["p-t2.R1.H1"],
                    "tractability_score": 70.0,
                    "file_size": 2000,
                },
                {
                    "tier": "P0_own_partial",
                    "rid": "p-t1.R1",
                    "root": "p-t1",
                    "kind": "known",
                    "depth": 1,
                    "open_hs": ["H1"],
                    "targets": ["p-t1.R1.H1"],
                    "tractability_score": 60.0,
                    "file_size": 1000,
                },
            ],
        }
        root_q = {
            "refreshed_epoch": 9_999_999_999.0,
            "items": [
                {
                    "id": "r-t3",
                    "pool": "fc_open",
                    "kind": "open",
                    "difficulty": 85,
                    "file_size": 20000,
                    "has_reductions": False,
                    "tractability_score": 50.0,
                }
            ],
        }
        self.cfg.paths.tree_queue.parent.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.tree_queue.write_text(json.dumps(tree_q), encoding="utf-8")
        self.cfg.paths.root_queue.write_text(json.dumps(root_q), encoding="utf-8")

        with mock.patch.object(discover, "_fetch_unregistered_rids", return_value=set()):
            m_res = discover.next_targets(
                self.cfg, worker="m", mode="both", top=10, live_pending_check=False, unsharded=True
            )
            a_res = discover.next_targets(
                self.cfg, worker="a", mode="tree", top=10, live_pending_check=False, unsharded=True
            )

        # Worker m has mode="tree" override (so root r-t3 is excluded) and prefer_tiers=["T1"] -> T1, T2, T3
        self.assertEqual([c["target"] for c in m_res], ["p-t1.R1.H1", "p-t2.R1.H1", "p-t3.R1.H1.R1.H1.R1.H1"])
        self.assertEqual([c["difficulty_tier"] for c in m_res], ["T1", "T2", "T3"])

        # Worker a has prefer_tiers=["T2", "T3"] -> T2 & T3 stay ahead of T1 without dropping T1
        self.assertEqual(a_res[-1]["difficulty_tier"], "T1")
        self.assertEqual({a_res[0]["difficulty_tier"], a_res[1]["difficulty_tier"]}, {"T2", "T3"})

        # No starvation when T1 is absent: worker m still receives T2 and T3
        tree_no_t1 = {**tree_q, "items": tree_q["items"][:2]}
        self.cfg.paths.tree_queue.write_text(json.dumps(tree_no_t1), encoding="utf-8")
        with mock.patch.object(discover, "_fetch_unregistered_rids", return_value=set()):
            m_fallback = discover.next_targets(
                self.cfg, worker="m", mode="tree", top=10, live_pending_check=False, unsharded=True
            )
        self.assertEqual([c["difficulty_tier"] for c in m_fallback], ["T2", "T3"])

    def test_reconcile_auto_tier_routing_and_precedence(self) -> None:
        # Manual/Overseer override on "b" must never be touched
        discover.save_fleet_strategy(
            self.cfg,
            {"worker_overrides": {"b": {"mode": "tree", "include_rescues": True}}},
            updated_by="overseer",
        )
        now = 100_000.0
        state: dict[str, object] = {}
        # Qualified rates: a=18, b=10, c=11, m=2, n=5 (with red churn). Median of [18,10,11,2,5] = 10.0
        # Worker o is newly started (0.5h < 1.5h) -> inherits claude-code pool median (3.5/hr < 0.40*10)
        audit = {
            "verified_solves_per_hour": {
                "by_worker": {
                    "a": {"4h": 18.0, "counts": {"4h": 72}, "reductions_counts": {"4h": 5}, "total": 100, "reductions_total": 10, "active_hours": {"4h": 4.0}},
                    "b": {"4h": 10.0, "counts": {"4h": 40}, "reductions_counts": {"4h": 2}, "total": 60, "reductions_total": 6, "active_hours": {"4h": 4.0}},
                    "c": {"4h": 11.0, "counts": {"4h": 44}, "reductions_counts": {"4h": 4}, "total": 65, "reductions_total": 8, "active_hours": {"4h": 4.0}},
                    "m": {"4h": 2.0, "counts": {"4h": 8}, "reductions_counts": {"4h": 1}, "total": 20, "reductions_total": 4, "active_hours": {"4h": 4.0}},
                    "n": {"4h": 5.0, "counts": {"4h": 20}, "reductions_counts": {"4h": 19}, "total": 80, "reductions_total": 75, "active_hours": {"4h": 4.0}},
                    "o": {"4h": 0.0, "counts": {"4h": 0}, "reductions_counts": {"4h": 0}, "total": 0, "reductions_total": 0, "active_hours": {"4h": 0.5}},
                }
            }
        }
        res = hygiene._reconcile_auto_tier_routing(
            self.cfg, now=now, halt={}, audit_report=audit, state=state
        )
        self.assertEqual(res["fleet_median_4h"], 10.0)
        self.assertEqual(set(res["t1_workers"]), {"m", "n", "o"})
        self.assertEqual(res["top_workers"], ["a"])

        strat = discover.load_fleet_strategy(self.cfg)
        wov = strat["worker_overrides"]
        # Overseer override preserved verbatim
        self.assertEqual(wov["b"], {"mode": "tree", "include_rescues": True})
        # Low-rate worker m -> T1 + rescues
        self.assertEqual(wov["m"]["prefer_tiers"], ["T1"])
        self.assertEqual(wov["m"]["source"], "auto")
        self.assertTrue(wov["m"]["include_rescues"])
        self.assertNotIn("mode", wov["m"])
        # Reduction-churn worker n -> T1 + mode="tree" + rescues
        self.assertEqual(wov["n"]["prefer_tiers"], ["T1"])
        self.assertEqual(wov["n"]["mode"], "tree")
        # Newly started worker o inherited claude-code pool fallback -> T1 + mode="tree"
        self.assertEqual(wov["o"]["prefer_tiers"], ["T1"])
        self.assertIn("pool", wov["o"]["auto_reason"])
        # Top performer a -> T2/T3
        self.assertEqual(wov["a"]["prefer_tiers"], ["T2", "T3"])
        self.assertNotIn("c", wov)

        # Interval gate prevents re-evaluating before 900s
        res_skip = hygiene._reconcile_auto_tier_routing(
            self.cfg, now=now + 300.0, halt={}, audit_report=audit, state=state
        )
        self.assertEqual(res_skip, {})

    def test_reconcile_auto_tier_routing_graduation_and_hysteresis(self) -> None:
        now = 200_000.0
        discover.save_fleet_strategy(
            self.cfg,
            {
                "worker_overrides": {
                    "m": {"prefer_tiers": ["T1"], "include_rescues": True, "source": "auto", "auto_updated_epoch": now},
                    "a": {"prefer_tiers": ["T2", "T3"], "source": "auto", "auto_updated_epoch": now},
                }
            },
            updated_by="hygiene_auto_tier",
        )
        audit_recover = {
            "verified_solves_per_hour": {
                "by_worker": {
                    "a": {"4h": 14.0, "counts": {"4h": 56}, "reductions_counts": {"4h": 2}, "total": 90, "reductions_total": 5, "active_hours": {"4h": 4.0}},
                    "b": {"4h": 10.0, "counts": {"4h": 40}, "reductions_counts": {"4h": 2}, "total": 60, "reductions_total": 5, "active_hours": {"4h": 4.0}},
                    "c": {"4h": 10.0, "counts": {"4h": 40}, "reductions_counts": {"4h": 2}, "total": 60, "reductions_total": 5, "active_hours": {"4h": 4.0}},
                    "m": {"4h": 6.0, "counts": {"4h": 24}, "reductions_counts": {"4h": 2}, "total": 40, "reductions_total": 5, "active_hours": {"4h": 4.0}},
                    "n": {"4h": 10.0, "counts": {"4h": 40}, "reductions_counts": {"4h": 2}, "total": 60, "reductions_total": 5, "active_hours": {"4h": 4.0}},
                    "o": {"4h": 10.0, "counts": {"4h": 40}, "reductions_counts": {"4h": 2}, "total": 60, "reductions_total": 5, "active_hours": {"4h": 4.0}},
                }
            }
        }
        state: dict[str, object] = {}
        # Before 90m hysteresis expires -> stays T1 (and a stays T2/T3)
        hygiene._reconcile_auto_tier_routing(
            self.cfg, now=now + 1800.0, halt={}, audit_report=audit_recover, state=state
        )
        wov = discover.load_fleet_strategy(self.cfg)["worker_overrides"]
        self.assertEqual(wov["m"]["prefer_tiers"], ["T1"])
        self.assertEqual(wov["a"]["prefer_tiers"], ["T2", "T3"])

        # After 90m hysteresis -> m graduates T1 -> T1/T2, and a clears T2/T3 (no T1 worker left)
        hygiene._reconcile_auto_tier_routing(
            self.cfg, now=now + 5500.0, halt={}, audit_report=audit_recover, state=state
        )
        wov = discover.load_fleet_strategy(self.cfg)["worker_overrides"]
        self.assertEqual(wov["m"]["prefer_tiers"], ["T1", "T2"])
        self.assertNotIn("a", wov)

        # After another 90m with m at 8.0/hr (>= 0.70 * 10.0) -> m clears back to all
        audit_recover["verified_solves_per_hour"]["by_worker"]["m"]["4h"] = 8.0
        hygiene._reconcile_auto_tier_routing(
            self.cfg, now=now + 11_000.0, halt={}, audit_report=audit_recover, state=state
        )
        wov = discover.load_fleet_strategy(self.cfg)["worker_overrides"]
        self.assertNotIn("m", wov)


if __name__ == "__main__":
    unittest.main()
