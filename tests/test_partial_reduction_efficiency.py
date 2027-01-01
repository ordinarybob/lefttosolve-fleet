"""Regression tests for deep unclosed partial-reduction gating and closure-accurate telemetry."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from lts_fleet import hygiene, overseer, profile_sync, submitter
from lts_fleet.backend import VerifyResult
from lts_fleet.config import FleetConfig


class _FakeBackend:
    name = "local"

    def verify(self, req):  # type: ignore[no-untyped-def]
        return VerifyResult(exit_code=0, elapsed_sec=0.1, output="ok")


class PartialReductionEfficiencyTests(unittest.TestCase):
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
                        "effort": "high",
                        "workers": 3,
                        "tier": "any",
                        "worker_names": ["a", "b", "c"],
                    },
                    {
                        "name": "claude-code",
                        "harness": "claude-code",
                        "model": "claude-fable-5-2",
                        "effort": "high",
                        "workers": 3,
                        "tier": "any",
                        "worker_names": ["m", "n", "o"],
                    },
                ],
                "discovery": {"statement_auditor": False, "max_depth": 3, "block_depth_gte": 4},
            },
            cfg_path,
        )
        cfg_path.write_text(json.dumps(self.cfg.data, indent=2), encoding="utf-8")
        self.cfg.paths.ensure_runtime_dirs()
        self.w_oma = self.cfg.paths.worker_oma("a")
        self.w_fc = self.cfg.paths.worker_fc("a")
        (self.w_oma / "reductions").mkdir(parents=True, exist_ok=True)
        (self.w_oma / "proofs").mkdir(parents=True, exist_ok=True)
        self.w_fc.mkdir(parents=True, exist_ok=True)
        self.sub_oma = self.cfg.paths.submitter_oma("submitter")
        self.sub_fc = self.cfg.paths.submitter_fc("submitter")
        (self.sub_oma / "reductions").mkdir(parents=True, exist_ok=True)
        (self.sub_oma / "proofs").mkdir(parents=True, exist_ok=True)
        self.sub_fc.mkdir(parents=True, exist_ok=True)
        profile_sync._OWN_REDS_CACHE.clear()

    def tearDown(self) -> None:
        profile_sync._OWN_REDS_CACHE.clear()
        self._tmp.cleanup()

    def _write_item(self, pid: str, kind: str, body: str) -> Path:
        folder = "reductions" if kind == "reduction" else "proofs"
        p = self.w_oma / folder / f"{pid}.lean"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
        return p

    def test_submitter_depth_gate_and_metadata(self) -> None:
        # Depth-1 unclosed split (R1 + H1 leaving H2) is now refused (closed work only to LeftToSolve)
        r1_body = (
            "def H1 : Prop := ∀ p : Nat, Nat.Prime p → p ≥ 2\n"
            "def H2 : Prop := ∀ a b : Nat, a + b = b + a\n"
        )
        p_body = "theorem OMA.solution : ∀ p : Nat, Nat.Prime p → p ≥ 2 := fun _ hp => hp.two_le\n"
        self._write_item("d1.R1", "reduction", r1_body)
        self._write_item("d1.R1.H1", "proof", p_body)

        # Depth-2 unclosed split (R1.H2.R1 + H1 + H2 leaving H3) is refused
        r2_body = (
            "def H1 : Prop := ∀ p : Nat, Nat.Prime p → p ≥ 2\n"
            "def H2 : Prop := ∀ a b : Nat, a + b = b + a\n"
            "def H3 : Prop := ∀ x y : Nat, x * y = y * x\n"
        )
        self._write_item("d2.R1.H2.R1", "reduction", r2_body)
        self._write_item("d2.R1.H2.R1.H1", "proof", p_body)
        self._write_item("d2.R1.H2.R1.H2", "proof", p_body)

        stub = _FakeBackend()
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter._call_run_upstream_lint", return_value=(0, "")), \
             mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
             mock.patch("lts_fleet.submitter._sync_prereqs_to_submitters", return_value=True):
            # Depth-2 unclosed refused in verify_only and live mode
            for vo in (True, False):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = submitter.run_atomic_submit(
                        self.cfg,
                        "a",
                        ["d2.R1.H2.R1", "d2.R1.H2.R1.H1", "d2.R1.H2.R1.H2"],
                        verify_only=vo,
                    )
                self.assertEqual(rc, 2, (vo, err.getvalue()))
                self.assertIn("UNCLOSED_REDUCTION_REFUSED", err.getvalue())

            # Depth-1 unclosed also refused when _MAX_UNCLOSED_REDUCTION_DEPTH == 0
            err_d1 = io.StringIO()
            with contextlib.redirect_stderr(err_d1):
                rc_d1 = submitter.run_atomic_submit(
                    self.cfg,
                    "a",
                    ["d1.R1", "d1.R1.H1"],
                    verify_only=False,
                )
            self.assertEqual(rc_d1, 2, err_d1.getvalue())
            self.assertIn("UNCLOSED_REDUCTION_REFUSED", err_d1.getvalue())

            # Depth-2 fully closed (H1, H2, H3 all proved) is allowed
            self._write_item("d2.R1.H2.R1.H3", "proof", p_body)
            out_closed = io.StringIO()
            with contextlib.redirect_stdout(out_closed):
                rc_closed = submitter.run_atomic_submit(
                    self.cfg,
                    "a",
                    ["d2.R1.H2.R1", "d2.R1.H2.R1.H1", "d2.R1.H2.R1.H2", "d2.R1.H2.R1.H3"],
                    verify_only=False,
                )
            self.assertEqual(rc_closed, 0, out_closed.getvalue())

            # Depth-1 fully closed (H1, H2 both proved) is allowed
            self._write_item("d1.R1.H2", "proof", p_body)
            out_d1c = io.StringIO()
            with contextlib.redirect_stdout(out_d1c):
                rc_d1c = submitter.run_atomic_submit(
                    self.cfg,
                    "a",
                    ["d1.R1", "d1.R1.H1", "d1.R1.H2"],
                    verify_only=False,
                )
            self.assertEqual(rc_d1c, 0, out_d1c.getvalue())

        pending_jsons = sorted(self.cfg.paths.handoff_pending.glob("*.json"))
        self.assertEqual(len(pending_jsons), 2)
        metas = {
            json.loads(p.read_text(encoding="utf-8"))["problem"]: json.loads(p.read_text(encoding="utf-8"))
            for p in pending_jsons
        }
        self.assertEqual(metas["d2.R1.H2.R1"]["declared_hyps"], {"d2.R1.H2.R1": ["H1", "H2", "H3"]})
        self.assertFalse(metas["d2.R1.H2.R1"]["is_unclosed_partial"])
        self.assertNotIn("unclosed_hyps", metas["d2.R1.H2.R1"])
        self.assertEqual(metas["d1.R1"]["declared_hyps"], {"d1.R1": ["H1", "H2"]})
        self.assertFalse(metas["d1.R1"]["is_unclosed_partial"])

        # Events carry is_unclosed_partial=False for closed bundles
        evs = [
            json.loads(line)
            for line in self.cfg.paths.events_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        ho_by_first = {e["items"][0]: e for e in evs if e.get("kind") == "atomic_handoff"}
        self.assertFalse(ho_by_first["d2.R1.H2.R1"]["is_unclosed_partial"])
        self.assertFalse(ho_by_first["d1.R1"]["is_unclosed_partial"])

        # Daemon _process_atomic_multi_bundle ALSO rejects a pre-queued depth-2 unclosed split
        rb = r2_body.encode("utf-8")
        pb = p_body.encode("utf-8")
        tag = "1799200001_1234_def456_solver-a_d2__atomic"
        sr = self.cfg.paths.handoff_pending / f"{tag}_00_d2.R1.H2.R1.lean"
        sp1 = self.cfg.paths.handoff_pending / f"{tag}_01_d2.R1.H2.R1.H1.lean"
        sp2 = self.cfg.paths.handoff_pending / f"{tag}_02_d2.R1.H2.R1.H2.lean"
        sr.write_bytes(rb)
        sp1.write_bytes(pb)
        sp2.write_bytes(pb)
        cj = self.cfg.paths.handoff_processing / f"{tag}.json"
        meta_bad = {
            "bundle_type": "atomic_multi",
            "problem": "d2.R1.H2.R1",
            "root": "d2",
            "worker": "solver-a",
            "solver": "a",
            "items": [
                {"problem": "d2.R1.H2.R1", "kind": "reduction", "stage_file": sr.name, "sha256": hashlib.sha256(rb).hexdigest(), "bytes": len(rb), "lease": ""},
                {"problem": "d2.R1.H2.R1.H1", "kind": "proof", "stage_file": sp1.name, "sha256": hashlib.sha256(pb).hexdigest(), "bytes": len(pb), "lease": ""},
                {"problem": "d2.R1.H2.R1.H2", "kind": "proof", "stage_file": sp2.name, "sha256": hashlib.sha256(pb).hexdigest(), "bytes": len(pb), "lease": ""},
            ],
        }
        cj.write_text(json.dumps(meta_bad), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            res = submitter._process_atomic_multi_bundle(
                self.cfg, stub, "submitter", self.sub_oma, self.sub_fc, cj, f"{tag}.json", meta_bad
            )
        self.assertEqual(res, (False, False))
        self.assertIn(
            "UNCLOSED_REDUCTION_REFUSED",
            (self.cfg.paths.handoff_failed / f"{tag}.log").read_text(encoding="utf-8"),
        )

    def test_stranded_detects_2_of_3_and_3_of_4_and_clears_when_closed(self) -> None:
        done_dir = self.cfg.paths.handoff_dir / "done"
        done_dir.mkdir(parents=True, exist_ok=True)
        oma_red = self.cfg.paths.oma_root / "reductions"
        oma_red.mkdir(parents=True, exist_ok=True)

        # Unclosed 3/4 own reduction
        (oma_red / "u34.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\ndef H3 : Prop := True\ndef H4 : Prop := True\n",
            encoding="utf-8",
        )
        (done_dir / "u34.json").write_text(
            json.dumps({"worker": "a", "items": [{"problem": "u34.R1", "kind": "reduction"}]}),
            encoding="utf-8",
        )
        # Unclosed 2/3 own reduction
        (oma_red / "u23.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\ndef H3 : Prop := True\n",
            encoding="utf-8",
        )
        (done_dir / "u23.json").write_text(
            json.dumps({"worker": "a", "items": [{"problem": "u23.R1", "kind": "reduction"}]}),
            encoding="utf-8",
        )
        # Closed 3/3 own reduction via declared_hyps metadata
        (done_dir / "c33.json").write_text(
            json.dumps({
                "worker": "a",
                "declared_hyps": {"c33.R1": ["H1", "H2", "H3"]},
                "items": [{"problem": "c33.R1", "kind": "reduction"}],
            }),
            encoding="utf-8",
        )
        # Recursively closed 2/2 where H2 is closed by child c_rec.R1.H2.R1
        (done_dir / "crec.json").write_text(
            json.dumps({
                "worker": "a",
                "declared_hyps": {
                    "crec.R1": ["H1", "H2"],
                    "crec.R1.H2.R1": ["H1", "H2"],
                },
                "items": [
                    {"problem": "crec.R1", "kind": "reduction"},
                    {"problem": "crec.R1.H2.R1", "kind": "reduction"},
                ],
            }),
            encoding="utf-8",
        )
        proofs = [
            {"problem_id": "u34.R1.H1", "is_step": True},
            {"problem_id": "u34.R1.H2", "is_step": True},
            {"problem_id": "u34.R1.H3", "is_step": True},
            {"problem_id": "u23.R1.H1", "is_step": True},
            {"problem_id": "u23.R1.H2", "is_step": True},
            {"problem_id": "c33.R1.H1", "is_step": True},
            {"problem_id": "c33.R1.H2", "is_step": True},
            {"problem_id": "c33.R1.H3", "is_step": True},
            {"problem_id": "crec.R1.H1", "is_step": True},
            {"problem_id": "crec.R1.H2.R1.H1", "is_step": True},
            {"problem_id": "crec.R1.H2.R1.H2", "is_step": True},
        ]
        profile_sync._OWN_REDS_CACHE.clear()
        stranded = profile_sync._find_stranded_step_ids(self.cfg, proofs, credited_ids=set())
        self.assertEqual(
            stranded,
            {"u34.R1.H1", "u34.R1.H2", "u34.R1.H3", "u23.R1.H1", "u23.R1.H2"},
        )

    def test_overseer_detects_multi_leaf_unclosed_and_excludes_from_closing_velocity_and_asymmetry(self) -> None:
        now = time.time()
        done_dir = self.cfg.paths.handoff_dir / "done"
        done_dir.mkdir(parents=True, exist_ok=True)
        oma_red = self.cfg.paths.oma_root / "reductions"
        oma_red.mkdir(parents=True, exist_ok=True)

        evs = []
        site_lines = []
        # Worker a sprays 6 unclosed 3/4 splits at depth 2 (no declared_hyps metadata, resolved from .lean!)
        for idx in range(6):
            rid = f"farm{idx}.R1.H1.R1"
            (oma_red / f"{rid}.lean").write_text(
                "def H1 : Prop := True\ndef H2 : Prop := True\ndef H3 : Prop := True\ndef H4 : Prop := True\n",
                encoding="utf-8",
            )
            items = [rid, f"{rid}.H1", f"{rid}.H2", f"{rid}.H3"]
            (done_dir / f"farm{idx}.json").write_text(
                json.dumps({"worker": "a", "items": [{"problem": rid, "kind": "reduction"}]}),
                encoding="utf-8",
            )
            evs.append({"ts_epoch": now - 120 - idx, "worker": "a", "kind": "atomic_handoff", "items": items})
            evs.append({"ts_epoch": now - 120 - idx, "worker": "a", "kind": "atomic_submit_ok", "items": items})
            for p_it in items[1:]:
                site_lines.append(f"{int(now - 100 - idx)}\tabc{idx:024d}\tproofs/{p_it}.lean\treceipt {1000 + idx * 10 + len(site_lines)}")

        # Workers b and m each close 2 direct roots
        for w, tag in (("b", "DirectB"), ("m", "DirectM")):
            for k in range(2):
                pid = f"{tag}{k}"
                evs.append({"ts_epoch": now - 90 - k, "worker": w, "kind": "handoff", "problem": pid})
                site_lines.append(f"{int(now - 80 - k)}\tdef{k:024d}\tproofs/{pid}.lean\treceipt {2000 + len(site_lines)}")

        site_fp = self.sub_oma / ".oma" / "batch" / "site.tsv"
        site_fp.parent.mkdir(parents=True, exist_ok=True)
        site_fp.write_text("\n".join(site_lines) + "\n", encoding="utf-8")
        self.cfg.paths.events_file.write_text("\n".join(json.dumps(e) for e in evs) + "\n", encoding="utf-8")
        profile_sync._OWN_REDS_CACHE.clear()

        aud = overseer.run_audit(self.cfg, read_only=True)
        cb6 = aud["conversion"]["6h"]["closure_breakdown"]
        self.assertEqual(cb6["total_atomic_reduction_bundles"], 6)
        self.assertEqual(cb6["partial_r_h1_bundles"], 6)
        self.assertEqual(cb6["unclosed_partial_bundles"], 6)
        self.assertEqual(cb6["closed_reduction_bundles"], 0)
        self.assertEqual(cb6["partial_split_ratio"], 1.0)
        self.assertEqual(cb6["direct_roots"], 4)
        self.assertEqual(aud["conversion"]["6h"]["solves"], 4)
        self.assertEqual(aud["conversion"]["6h"]["unclosed_partial_proofs"], 18)
        self.assertTrue(any(f.startswith("PARTIAL_SPLIT_FARMING") for f in aud["fleet_flags"]), aud["fleet_flags"])
        self.assertFalse(any(f.startswith("THROUGHPUT_ASYMMETRY") for f in aud["fleet_flags"]), aud["fleet_flags"])

        vel = aud["verified_solves_per_hour"]
        self.assertEqual(vel["by_worker"]["a"]["closing_counts"]["1h"], 0)
        self.assertEqual(vel["by_worker"]["a"]["unclosed_partial_counts"]["1h"], 18)
        self.assertEqual(vel["fleet"]["closing_counts"]["1h"], 4)
        self.assertEqual(vel["fleet"]["unclosed_partial_counts"]["1h"], 18)

    def test_auto_tier_does_not_promote_unclosed_split_farmer_to_t2_t3(self) -> None:
        now = time.time()
        audit = {
            "verified_solves_per_hour": {
                "by_worker": {
                    # Worker a looks huge in raw proofs (40/hr), but 0 closing and 40 unclosed partial
                    "a": {
                        "4h": 40.0,
                        "counts": {"4h": 160},
                        "closing_4h": 0.0,
                        "closing_counts": {"4h": 0},
                        "closing_total": 0,
                        "unclosed_partial_counts": {"4h": 40},
                        "reductions_counts": {"4h": 12},
                        "total": 160,
                        "reductions_total": 12,
                        "active_hours": {"4h": 4.0},
                    },
                    "b": {
                        "4h": 5.0,
                        "counts": {"4h": 20},
                        "closing_4h": 5.0,
                        "closing_counts": {"4h": 20},
                        "closing_total": 20,
                        "unclosed_partial_counts": {"4h": 0},
                        "reductions_counts": {"4h": 0},
                        "total": 20,
                        "reductions_total": 0,
                        "active_hours": {"4h": 4.0},
                    },
                    "m": {
                        "4h": 5.0,
                        "counts": {"4h": 20},
                        "closing_4h": 5.0,
                        "closing_counts": {"4h": 20},
                        "closing_total": 20,
                        "unclosed_partial_counts": {"4h": 0},
                        "reductions_counts": {"4h": 0},
                        "total": 20,
                        "reductions_total": 0,
                        "active_hours": {"4h": 4.0},
                    },
                }
            }
        }
        state: dict[str, object] = {}
        res = hygiene._reconcile_auto_tier_routing(self.cfg, now=now, halt={}, audit_report=audit, state=state)
        self.assertIn("a", res.get("updated") or [])
        wov = res["strategy"]["worker_overrides"] if "strategy" in res else json.loads(
            (self.cfg.paths.claims_dir / "strategy.json").read_text(encoding="utf-8")
        )["worker_overrides"]
        self.assertEqual(wov["a"]["prefer_tiers"], ["T1"])
        self.assertNotEqual(wov["a"]["prefer_tiers"], ["T2", "T3"])


if __name__ == "__main__":
    unittest.main()
