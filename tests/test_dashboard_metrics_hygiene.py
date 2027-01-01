"""Tests for dashboard metrics hygiene: closing-only headline metrics, attribution, event coverage, and UI contracts."""
from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from lts_fleet import overseer, profile_sync
from lts_fleet.config import FleetConfig

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_cfg(tmp: Path) -> FleetConfig:
    ws = tmp / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    oma = ws / "open-math-agents"
    for rel in (
        "claims/handoff/done",
        "claims/handoff/pending",
        "claims/handoff/processing",
        "claims/handoff/raced",
        "claims/handoff/failed",
        "claims/rescues",
        "open-math-agents/.oma/batch",
        "open-math-agents/proofs",
        "open-math-agents/reductions",
    ):
        (ws / rel).mkdir(parents=True, exist_ok=True)
    cfg_data = {
        "schema_version": 2,
        "workspace_root": str(ws),
        "github_handle": "testuser",
        "pools": [
            {"name": "default", "harness": "codex", "worker_names": ["a", "b"]},
        ],
    }
    cfg_path = ws / "fleet.config.json"
    cfg_path.write_text(json.dumps(cfg_data), encoding="utf-8")
    cfg = FleetConfig.load(cfg_path)
    for d in (
        cfg.paths.handoff_done,
        cfg.paths.handoff_pending,
        cfg.paths.handoff_processing,
        cfg.paths.handoff_raced,
        cfg.paths.handoff_failed,
        cfg.paths.claims_dir / "rescues",
        cfg.paths.oma_root / ".oma" / "batch",
        cfg.paths.oma_root / "proofs",
        cfg.paths.oma_root / "reductions",
    ):
        d.mkdir(parents=True, exist_ok=True)
    return cfg


class TestDashboardMetricsHygiene(unittest.TestCase):
    def test_events_max_lines_and_conversion_coverage_hours(self) -> None:
        self.assertGreaterEqual(overseer._AUDIT_EVENTS_MAX_LINES, 100000)
        now = time.time()
        evs = [
            {"ts_epoch": now - 10 * 3600.0, "kind": "claim", "problem": "oeis-a000001"},
            {"ts_epoch": now - 2 * 3600.0, "kind": "claim", "problem": "oeis-a000002"},
            {"ts_epoch": now - 1 * 3600.0, "kind": "rescue_created", "problem": "oeis-a000003"},
            {"ts_epoch": now - 0.5 * 3600.0, "kind": "rescue_hydrate", "problem": "oeis-a000003"},
        ]
        solves = [
            {"id": "oeis-a000001", "ts_epoch": now - 9 * 3600.0, "worker": "a"},
            {"id": "oeis-a000002", "ts_epoch": now - 1 * 3600.0, "worker": "a"},
        ]
        conv = overseer._compute_conversion_telemetry(evs, now, verified_solves=solves)
        self.assertEqual(conv["6h"]["events_coverage_hours"], 6.0)
        self.assertEqual(conv["24h"]["events_coverage_hours"], 10.0)
        self.assertEqual(conv["6h"]["claims"], 1)
        self.assertEqual(conv["24h"]["claims"], 2)
        self.assertEqual(conv["6h"]["rescues"]["created"], 1)
        self.assertEqual(conv["6h"]["rescues"]["hydrated"], 1)

    def test_handoff_done_recovers_worker_attribution_and_direct_roots(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cfg(Path(td))
            now = time.time()
            done_dir = cfg.paths.handoff_done
            # Single proof JSON with solver field, results.jsonl empty
            (done_dir / f"{int(now)}_1_abc_solver-a_oeis-a100001.json").write_text(
                json.dumps({"problem": "oeis-a100001", "solver": "solver-a"}),
                encoding="utf-8",
            )
            # Atomic bundle JSON with items using filename fallback and item solver override
            (done_dir / f"{int(now)}_2_def_solver-b_oeis-a100002__atomic.json").write_text(
                json.dumps(
                    {
                        "bundle_type": "atomic_multi",
                        "items": [
                            {"kind": "reduction", "problem": "oeis-a100002.R1"},
                            {"kind": "proof", "problem": "oeis-a100002.R1.H1"},
                            {"kind": "proof", "problem": "oeis-a100002.R1.H2"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            # Declare H1, H2, H3 for a100002.R1 so a100002.R1.H1 and .H2 are unclosed
            red_dir = cfg.paths.oma_root / "reductions"
            (red_dir / "oeis-a100002.R1.lean").write_text(
                "theorem r (H1 : True) (H2 : True) (H3 : True) : True := by trivial\n",
                encoding="utf-8",
            )
            site_fp = cfg.paths.oma_root / ".oma" / "batch" / "site.tsv"
            site_fp.write_text(
                "\n".join(
                    [
                        f"{int(now)}\tdeadbeef\tproofs/oeis-a100001.lean\treceipt 1",
                        f"{int(now)}\tdeadbeef\tproofs/oeis-a100002.R1.H1.lean\treceipt 2",
                        f"{int(now)}\tdeadbeef\tproofs/oeis-a100002.R1.H2.lean\treceipt 3",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            attr = overseer._load_handoff_worker_attribution(cfg)
            self.assertEqual(attr.get("oeis-a100001"), "a")
            self.assertEqual(attr.get("oeis-a100002.R1.H1"), "b")
            self.assertEqual(attr.get("oeis-a100002.R1.H2"), "b")

            # Also verify done JSON with explicit declared_hyps drives unclosed detection cleanly
            (done_dir / f"{int(now)}_2_def_solver-b_oeis-a100002__atomic.json").write_text(
                json.dumps(
                    {
                        "bundle_type": "atomic_multi",
                        "declared_hyps": {"oeis-a100002.R1": ["H1", "H2", "H3"]},
                        "items": [
                            {"kind": "reduction", "problem": "oeis-a100002.R1"},
                            {"kind": "proof", "problem": "oeis-a100002.R1.H1"},
                            {"kind": "proof", "problem": "oeis-a100002.R1.H2"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            vel = overseer.compute_verified_solves_per_hour(cfg, _events=[], _now=now)
            self.assertEqual(vel["fleet"]["total_verified"], 3)
            self.assertEqual(vel["fleet"]["closing_total"], 1)
            self.assertEqual(vel["fleet"]["direct_roots_total"], 1)
            self.assertEqual(vel["fleet"]["closed_steps_total"], 0)
            self.assertEqual(vel["fleet"]["unclosed_partial_total"], 2)
            self.assertEqual(vel["by_worker"]["a"]["direct_roots_total"], 1)
            self.assertEqual(vel["by_worker"]["b"]["closing_total"], 0)
            self.assertEqual(vel["by_worker"]["b"]["unclosed_partial_total"], 2)
            self.assertEqual(vel["by_pool"]["default"]["direct_roots_total"], 1)

    def test_realtime_metrics_and_feeds_use_closing_primary_with_mock_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cfg(Path(td))
            audit = {
                "verified_solves_per_hour": {
                    "fleet": {
                        "1h": 20.0,
                        "4h": 15.0,
                        "24h": 10.0,
                        "total_verified": 25,
                        "closing_1h": 3.0,
                        "closing_4h": 2.5,
                        "closing_24h": 2.0,
                        "closing_total": 5,
                        "direct_roots_total": 2,
                        "closed_steps_total": 3,
                        "unclosed_partial_total": 20,
                        "active_hours": {"1h": 1.0, "4h": 4.0, "24h": 24.0},
                    },
                    "by_worker": {
                        "a": {
                            "1h": 18.0,
                            "4h": 12.0,
                            "24h": 8.0,
                            "total": 20,
                            "closing_1h": 1.0,
                            "closing_4h": 1.0,
                            "closing_24h": 1.0,
                            "closing_total": 2,
                            "direct_roots_total": 1,
                            "unclosed_partial_total": 18,
                            "active_hours": {"1h": 1.0, "4h": 4.0, "24h": 24.0},
                        },
                        "b": {
                            "1h": 2.0,
                            "4h": 3.0,
                            "24h": 2.0,
                            "total": 5,
                            "closing_1h": 2.0,
                            "closing_4h": 1.5,
                            "closing_24h": 1.0,
                            "closing_total": 3,
                            "direct_roots_total": 1,
                            "unclosed_partial_total": 2,
                            "active_hours": {"1h": 1.0, "4h": 4.0, "24h": 24.0},
                        },
                    },
                },
                "rescue_count": 42,
                "rescue_summary": {"open": 42, "cap": 150, "created_6h": 10, "hydrated_6h": 5, "closed_6h": 1},
                "conversion": {
                    "6h": {
                        "claims": 50,
                        "solves": 5,
                        "unclosed_partial_proofs": 20,
                        "conversion_rate": 0.1,
                        "events_coverage_hours": 6.0,
                        "rescues": {"created": 10, "hydrated": 5, "solves": 1},
                        "closure_breakdown": {"direct_roots": 2},
                    }
                },
                "workers": [
                    {
                        "worker": "a",
                        "pool": "default",
                        "harness": "codex",
                        "verified_solves_per_hour": {
                            "1h": 18.0, "4h": 12.0, "24h": 8.0, "total": 20,
                            "closing_1h": 1.0, "closing_4h": 1.0, "closing_24h": 1.0,
                            "closing_total": 2, "direct_roots_total": 1, "unclosed_partial_total": 18,
                        },
                        "window_stats": {},
                    },
                    {
                        "worker": "b",
                        "pool": "default",
                        "harness": "codex",
                        "verified_solves_per_hour": {
                            "1h": 2.0, "4h": 3.0, "24h": 2.0, "total": 5,
                            "closing_1h": 2.0, "closing_4h": 1.5, "closing_24h": 1.0,
                            "closing_total": 3, "direct_roots_total": 1, "unclosed_partial_total": 2,
                        },
                        "window_stats": {},
                    },
                ],
            }
            pools = [{"name": "default", "harness": "codex", "configured_workers": 2, "worker_names": ["a", "b"]}]
            rt = profile_sync.compute_realtime_metrics(cfg, audit=audit, pools=pools, events=[])
            self.assertEqual(rt["solves_per_hour"]["1h"], 3.0)
            self.assertEqual(rt["closing_solves_per_hour"]["1h"], 3.0)
            self.assertEqual(rt["raw_solves_per_hour"]["1h"], 20.0)
            self.assertEqual(rt["closing_total"], 5)
            self.assertEqual(rt["direct_roots_total"], 2)
            self.assertEqual(rt["closed_steps_total"], 3)
            self.assertEqual(rt["unclosed_partial_total"], 20)
            self.assertEqual(rt["rescue_summary"]["open"], 42)
            self.assertEqual(rt["conversion_6h"]["claims"], 50)
            self.assertEqual(rt["by_worker"]["a"]["closing_total"], 2)
            self.assertEqual(rt["by_worker"]["b"]["closing_1h"], 2.0)

            feeds = profile_sync.build_overview_feeds(
                cfg, audit=audit, pools=pools, realtime_metrics=rt, raw_events=[]
            )
            by_w = {s["worker"]: s for s in feeds["solvers"]}
            self.assertEqual(by_w["a"]["solves_1h"], 1.0)
            self.assertEqual(by_w["a"]["total_solves"], 2)
            self.assertEqual(by_w["a"]["raw_solves_1h"], 18.0)
            self.assertEqual(by_w["b"]["solves_1h"], 2.0)
            self.assertEqual(by_w["b"]["total_solves"], 3)
            self.assertEqual(feeds["overseers"][0]["solves_1h"], 3.0)
            self.assertEqual(feeds["overseers"][0]["total_solves"], 5)

            # Fallback when a mock omits closing_* keys
            mock_audit = {
                "verified_solves_per_hour": {
                    "fleet": {"1h": 4.0, "4h": 2.0, "24h": 1.0, "active_hours": {"1h": 1.0, "4h": 4.0, "24h": 24.0}}
                },
                "workers": [],
            }
            rt_fb = profile_sync.compute_realtime_metrics(cfg, audit=mock_audit, pools=pools, events=[])
            self.assertEqual(rt_fb["solves_per_hour"]["1h"], 4.0)
            self.assertEqual(rt_fb["closing_solves_per_hour"]["1h"], 4.0)

    def test_web_ui_option_a_contracts(self) -> None:
        html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO_ROOT / "lts_fleet" / "web" / "app.css").read_text(encoding="utf-8")

        for dom_id in (
            "ov-tile-closed-proofs",
            "ov-tile-closing-rate",
            "ov-tile-active-rescues",
            "ov-tile-quality",
            "ov-quality-val",
            "ov-quality-sec",
            "ov-quality-sub",
            "ov-checks-1h",
            "ov-critic-strip",
        ):
            self.assertIn(f'id="{dom_id}"', html, f"Missing HTML id={dom_id!r}")

        self.assertIn("Completed Bundles", html)
        self.assertIn("Proofs Accepted", html)
        for opt in ("harness", "recent", "earners", "productive", "active", "alerts"):
            self.assertIn(f'value="{opt}"', html)

        for removed in ("ov-reductions-pill", "0.05 hr", "Unclosed single-leaf splits", "ov-pending-points", "ov-pts-1h"):
            self.assertNotIn(removed, html, f"Legacy HTML token still present: {removed!r}")
        for removed_js in ("solver-red-pill", "solver-pts-pill", "ov-reductions-pill", "ov-pending-points", "ov-pts-1h"):
            self.assertNotIn(removed_js, js, f"Legacy JS token still present: {removed_js!r}")

        self.assertIn(".hero-kv-cell.hero-err", css)
        self.assertIn(".critic-strip.is-red", css)

    def test_session_header_detection_large_logs_no_stale_fallback(self) -> None:
        from unittest import mock
        from lts_fleet.harnesses import dispatch

        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "pool_default_a.log"
            s1 = (
                "=== lts-fleet pool start @ 2027-01-01T10:00:00Z ===\n"
                "model: gpt-6.3-astra\nreasoning effort: xhigh\n"
                + ("x" * 20000)
                + "\n"
            )
            s2_offset = len(s1.encode("utf-8"))
            s2 = (
                "=== lts-fleet pool start @ 2027-01-01T17:40:29Z ===\n"
                "model: gpt-6.3-astra\nreasoning effort: high\n"
                + ("y" * (1600 * 1024))
                + "\n"
            )
            lp.write_bytes((s1 + s2).encode("utf-8"))

            # 1) Log > 1.5 MiB finds session 2 (high), not stale session 1 (xhigh)
            det = dispatch._detect_runtime_model_effort(
                lp, harness="codex", configured_model="default", configured_effort="high"
            )
            self.assertEqual(det["effective_effort"], "high")
            self.assertEqual(det["effort_source"], "live")

            # 2) Cold scan exceeding scan_cap without log_start_offset must NOT fall back to byte 0's stale xhigh
            dispatch._SESSION_HEADER_CACHE.clear()
            with mock.patch.object(dispatch, "_SESSION_HEADER_MAX_SCAN_BYTES", 256 * 1024):
                det_cap = dispatch._detect_runtime_model_effort(
                    lp, harness="codex", configured_model="default", configured_effort="high"
                )
                self.assertEqual(det_cap["detected_effort"], "")
                self.assertEqual(det_cap["effective_effort"], "high")
                self.assertEqual(det_cap["effort_source"], "config")

                # 3) Passing log_start_offset recovers live 'high' even past scan_cap
                det_off = dispatch._detect_runtime_model_effort(
                    lp,
                    harness="codex",
                    configured_model="default",
                    configured_effort="default",
                    log_start_offset=s2_offset,
                )
                self.assertEqual(det_off["effective_effort"], "high")
                self.assertEqual(det_off["effort_source"], "live")

            # 4) Incremental cache picks up a newly appended session banner immediately
            s3 = (
                "=== lts-fleet pool start @ 2027-01-01T19:40:00Z ===\n"
                "model: gpt-6.3-astra\nreasoning effort: medium\n"
            )
            with lp.open("ab") as fh:
                fh.write(s3.encode("utf-8"))
            det_inc = dispatch._detect_runtime_model_effort(
                lp, harness="codex", configured_model="default", configured_effort="high"
            )
            self.assertEqual(det_inc["effective_effort"], "medium")
            self.assertEqual(det_inc["effort_source"], "live")


if __name__ == "__main__":
    unittest.main()
