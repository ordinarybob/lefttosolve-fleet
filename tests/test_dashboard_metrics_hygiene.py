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
        self.assertIn('id="server-stale-banner"', html)
        self.assertIn('id="set-details-overseer"', html)
        self.assertIn("daemons_to_restart", js)
        self.assertIn("pool-overseer-line", js)
        self.assertIn("critic-metrics-grid", css)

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

    def test_decoupled_overseer_effort_and_claude_bootstrap_and_site_cap_429(self) -> None:
        from unittest import mock
        from lts_fleet import submitter
        from lts_fleet.harnesses import dispatch
        from lts_fleet.service import FleetService

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_cfg(root)
            cfg.data["pools"] = [
                {
                    "name": "default",
                    "harness": "codex",
                    "model": "default",
                    "effort": "low",
                    "workers": 1,
                    "worker_names": ["a"],
                    "tier": "any",
                },
                {
                    "name": "claude-code",
                    "harness": "claude-code",
                    "model": "claude-opus-5-6",
                    "effort": "low",
                    "workers": 1,
                    "worker_names": ["m"],
                    "tier": "any",
                },
            ]
            cfg.data["overseer"] = {
                **(cfg.data.get("overseer") or {}),
                "per_harness": True,
                "efforts": {},
                "models": {},
                "critic_models": {},
                "critic_efforts": {},
            }
            cfg.config_path.write_text(json.dumps(cfg.data, indent=2), encoding="utf-8")

            # 1) Overseer defaults to xhigh independently of solver pool effort="low"
            self.assertEqual(dispatch._resolve_overseer_model_effort(cfg, "codex"), ("default", "xhigh"))
            self.assertEqual(dispatch._resolve_overseer_model_effort(cfg, "claude-code"), ("claude-opus-5-6", "xhigh"))

            # Explicit override takes precedence
            cfg.data["overseer"]["efforts"] = {"codex": "medium"}
            self.assertEqual(dispatch._resolve_overseer_model_effort(cfg, "codex"), ("default", "medium"))
            self.assertEqual(dispatch._resolve_overseer_model_effort(cfg, "claude-code"), ("claude-opus-5-6", "xhigh"))
            cfg.data["overseer"]["efforts"] = {}
            cfg.config_path.write_text(json.dumps(cfg.data, indent=2), encoding="utf-8")

            # 2) Reload impact when solver effort changes does NOT put running overseers into affected_running_overseers
            svc = FleetService(config_path=cfg.config_path)
            fake_ov_rt = {
                "overseers": [
                    {"harness": "codex", "running": True},
                    {"harness": "claude-code", "running": True},
                ],
                "stray_records": [],
            }
            fake_pool_rt = {
                "pools": [
                    {"name": "default", "harness": "codex", "running_count": 1, "workers": [{"worker": "a", "running": True}]},
                    {"name": "claude-code", "harness": "claude-code", "running_count": 1, "workers": [{"worker": "m", "running": True}]},
                ]
            }
            with mock.patch("lts_fleet.service.pool_runtime_status", return_value=fake_pool_rt), \
                 mock.patch("lts_fleet.service.overseer_runtime_status", return_value=fake_ov_rt), \
                 mock.patch("lts_fleet.service.stop_pool_workers", return_value={"ok": True}), \
                 mock.patch("lts_fleet.service.start_pool_workers", return_value={"ok": True}), \
                 mock.patch("lts_fleet.service.stop_harness_overseer") as m_ov_stop, \
                 mock.patch("lts_fleet.service.start_harness_overseer") as m_ov_start:
                res = svc.configure_pool("default", effort="high", apply=True)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res.get("overseers_restarted") or [], [])
            m_ov_stop.assert_not_called()
            m_ov_start.assert_not_called()

            # 3) Claude bootstrap prompt includes anti-churn rule and drops stale blind-claim / unclosed-reduction copy
            with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="claude.exe"):
                cl_b = dispatch.build_worker_launch_bundle(cfg, "m")
                cx_b = dispatch.build_worker_launch_bundle(cfg, "a")
            self.assertIn("Claude workflow rule:", cl_b["bootstrap_instruction"])
            self.assertNotIn("Claude workflow rule:", cx_b["bootstrap_instruction"])
            self.assertIn("up to 3 top candidate", cl_b["bootstrap_instruction"])
            self.assertNotIn("immediately claim target #1 on Turn 1-2 before opening", cl_b["bootstrap_instruction"])
            self.assertNotIn("write a genuine structural multi-lemma reduction", cl_b["bootstrap_instruction"])

            # 4) _run_oma_send skips pre-send fork sync in mode="site" and returns in 1 attempt on 100 MB cap HTTP 429
            sub_oma = root / "sub_oma"
            sub_fc = root / "sub_fc"
            batch_dir = sub_oma / ".oma" / "batch"
            (sub_oma / "tools").mkdir(parents=True, exist_ok=True)
            batch_dir.mkdir(parents=True, exist_ok=True)
            sub_fc.mkdir(parents=True, exist_ok=True)
            (sub_oma / "tools" / "oma.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (batch_dir / "sending.tsv").write_text("1\tproofs/x.lean\tabc\tx\tnone\n", encoding="utf-8")
            (batch_dir / "site.tsv").write_text("1\tproofs/y.lean\tdef\ty\tsub\n", encoding="utf-8")
            cfg.data["submission"] = {**(cfg.data.get("submission") or {}), "mode": "site", "fork_sync_enabled": True}

            fake_proc = mock.Mock(
                returncode=1,
                timed_out=False,
                stdout='oma: the site answered HTTP 429 ({"ok":false,"error":"rate_limited","hint":"at most 100 MB of pending proofs"})',
                stderr="",
            )
            with mock.patch.object(submitter, "_try_sync_fork_upstream") as m_sync, \
                 mock.patch.object(submitter, "seed_oma_upstream_ref"), \
                 mock.patch.object(submitter, "_resolve_git_remote_url", return_value=""), \
                 mock.patch.object(submitter, "run_managed_subprocess", return_value=fake_proc) as m_run:
                rc, out = submitter._run_oma_send(
                    cfg,
                    sub_oma,
                    sub_fc,
                    watchdog_sec=60,
                    skip_pre_fetch=True,
                )
            self.assertEqual(rc, 1)
            self.assertIn("at most 100 MB", out)
            m_sync.assert_not_called()
            self.assertEqual(m_run.call_count, 1)

    def test_claude_auto_memory_and_refusal_fallback_controls_and_idle_recycle(self) -> None:
        from datetime import datetime, timezone
        from unittest import mock
        from lts_fleet import hygiene
        from lts_fleet.harnesses import dispatch
        from lts_fleet.harnesses.registry import CLAUDE_WORKSPACE_DENY_RULES

        # 1) Deny rules block ~/.claude/projects/** with zero Write(...) entries
        self.assertIn("Read(~/.claude/projects/**)", CLAUDE_WORKSPACE_DENY_RULES)
        self.assertIn("Edit(~/.claude/projects/**)", CLAUDE_WORKSPACE_DENY_RULES)
        self.assertFalse(any(r.startswith("Write(") for r in CLAUDE_WORKSPACE_DENY_RULES))

        # 2) Launch bundles disable auto-memory & silent refusal fallback for Claude only
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_cfg(root)
            cfg.data["pools"] = [
                {
                    "name": "default",
                    "harness": "codex",
                    "model": "default",
                    "effort": "high",
                    "workers": 1,
                    "worker_names": ["a"],
                    "tier": "any",
                },
                {
                    "name": "claude-code",
                    "harness": "claude-code",
                    "model": "claude-opus-5-6",
                    "effort": "high",
                    "workers": 1,
                    "worker_names": ["m"],
                    "tier": "any",
                },
            ]
            with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="fake.exe"):
                cl_w = dispatch.build_worker_launch_bundle(cfg, "m")
                cx_w = dispatch.build_worker_launch_bundle(cfg, "a")
                cl_o = dispatch.build_overseer_launch_bundle(cfg, "claude-code")
                cx_o = dispatch.build_overseer_launch_bundle(cfg, "codex")
            for b in (cl_w, cl_o):
                self.assertEqual(b["env"].get("CLAUDE_CODE_DISABLE_AUTO_MEMORY"), "1")
                self.assertNotIn("CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK", b["env"])
            for b in (cx_w, cx_o):
                self.assertNotIn("CLAUDE_CODE_DISABLE_AUTO_MEMORY", b["env"])
                self.assertNotIn("CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK", b["env"])

        # 3) _is_downgraded_fallback_model handles dated snapshots, default, and downgrades
        self.assertTrue(hygiene._is_downgraded_fallback_model("claude-opus-5-6", "claude-opus-5-5"))
        self.assertTrue(hygiene._is_downgraded_fallback_model("claude-opus-5-6", "claude-opus-5"))
        self.assertFalse(hygiene._is_downgraded_fallback_model("claude-opus-5-6", "claude-opus-5-6"))
        self.assertFalse(hygiene._is_downgraded_fallback_model("claude-opus-5-6", "claude-opus-5-6-20270101"))
        self.assertFalse(hygiene._is_downgraded_fallback_model("default", "claude-opus-5-5"))

        # 4) run_hygiene_tick recycles ONLY idle downgraded Claude workers and honors 600s cooldown
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_cfg(root)
            cfg.data["pools"] = [
                {
                    "name": "claude-code",
                    "harness": "claude-code",
                    "model": "claude-opus-5-6",
                    "effort": "high",
                    "workers": 1,
                    "worker_names": ["m"],
                    "tier": "any",
                }
            ]
            cfg.paths.ensure_runtime_dirs()
            fake_rt = {
                "pools": [
                    {
                        "name": "claude-code",
                        "harness": "claude-code",
                        "binary_available": True,
                        "running_count": 1,
                        "workers": [
                            {
                                "worker": "m",
                                "running": True,
                                "model_source": "live",
                                "configured_model": "claude-opus-5-6",
                                "detected_model": "claude-opus-5-5",
                                "started_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            }
                        ],
                    }
                ]
            }
            with mock.patch.object(dispatch, "pool_runtime_status", return_value=fake_rt), \
                 mock.patch.object(dispatch, "overseer_runtime_status", return_value={"overseers": []}), \
                 mock.patch.object(hygiene, "_read_daemon_status", return_value={"daemons": []}) if hasattr(hygiene, "_read_daemon_status") else mock.patch("lts_fleet.daemon_ctl.daemon_status", return_value={"daemons": []}), \
                 mock.patch.object(hygiene, "_active_compile_slot_workers", return_value=set()) as m_slots, \
                 mock.patch("lts_fleet.claims.list_active_locks", return_value=[{"solver": "m", "problem": "p1"}]) as m_locks, \
                 mock.patch.object(dispatch, "stop_pool_workers", return_value={"ok": True, "stopped_count": 1}) as m_stop, \
                 mock.patch.object(dispatch, "start_pool_workers", return_value={"ok": True, "workers": [{"worker": "m", "status": "started"}]}) as m_start:
                # Active claim -> skip
                hygiene.run_hygiene_tick(cfg, force_all=False)
                m_stop.assert_not_called()
                # Active compile slot -> skip
                m_locks.return_value = []
                m_slots.return_value = {"m"}
                hygiene.run_hygiene_tick(cfg, force_all=False)
                m_stop.assert_not_called()
                # Idle -> recycle once
                m_slots.return_value = set()
                hygiene.run_hygiene_tick(cfg, force_all=False)
                m_stop.assert_called_once_with(cfg, "claude-code", workers={"m"}, timeout_sec=5.0)
                m_start.assert_called_once_with(cfg, "claude-code", workers={"m"})
                # Immediate 2nd tick -> skipped by 600s cooldown
                hygiene.run_hygiene_tick(cfg, force_all=False)
                self.assertEqual(m_stop.call_count, 1)

    def test_validate_and_save_settings_overseer_critic_and_surgical_restarts(self) -> None:
        from unittest import mock
        from lts_fleet.service import FleetService

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_cfg(root)
            cfg.data["pools"] = [
                {
                    "name": "default",
                    "harness": "codex",
                    "model": "default",
                    "effort": "xhigh",
                    "workers": 1,
                    "worker_names": ["a"],
                    "tier": "any",
                },
                {
                    "name": "claude-code",
                    "harness": "claude-code",
                    "model": "claude-opus-5-6",
                    "effort": "high",
                    "workers": 1,
                    "worker_names": ["m"],
                    "tier": "any",
                },
            ]
            cfg.data["backend"] = {"provider": "local", "fallback_local": True, "nodes": [], "options": {}}
            cfg.data["overseer"] = {
                **(cfg.data.get("overseer") or {}),
                "per_harness": True,
                "review_interval_minutes": 10,
                "models": {"codex": "default", "claude-code": "claude-opus-5-6"},
                "efforts": {"codex": "xhigh", "claude-code": "xhigh"},
                "critic_models": {"claude-code": "claude-fable-5-2", "codex": "default"},
                "critic_efforts": {"claude-code": "high", "codex": "high"},
            }
            cfg.config_path.write_text(json.dumps(cfg.data, indent=2), encoding="utf-8")

            svc = FleetService(config_path=cfg.config_path, run_recovery=False)
            fake_daemons = {
                "running_total": 4,
                "running_count": 4,
                "daemons": [
                    {"name": "refresher", "running": True},
                    {"name": "hygiene", "running": True},
                    {"name": "submitter", "running": True},
                    {"name": "mcp", "running": True},
                ],
            }
            fake_pool_rt = {
                "running_workers": 2,
                "pools": [
                    {"name": "default", "harness": "codex", "running_count": 1, "workers": [{"worker": "a", "running": True}]},
                    {"name": "claude-code", "harness": "claude-code", "running_count": 1, "workers": [{"worker": "m", "running": True}]},
                ],
            }
            fake_ov_rt = {
                "running_overseers": 2,
                "overseers": [
                    {"harness": "codex", "running": True},
                    {"harness": "claude-code", "running": True},
                ],
                "stray_records": [],
            }

            with mock.patch("lts_fleet.service.daemon_status", return_value=fake_daemons), \
                 mock.patch("lts_fleet.service.pool_runtime_status", return_value=fake_pool_rt), \
                 mock.patch("lts_fleet.service.overseer_runtime_status", return_value=fake_ov_rt):
                # 1) Save overseer/critic maps explicitly -> persisted, not dropped
                res_maps = svc.save_settings(
                    {
                        "schema_version": 2,
                        "overseer": {
                            "models": {"codex": "default", "claude-code": "claude-opus-5-6"},
                            "efforts": {"codex": "xhigh", "claude-code": "xhigh"},
                            "critic_models": {"claude-code": "claude-fable-5-2", "codex": "default"},
                            "critic_efforts": {"claude-code": "high", "codex": "high"},
                        },
                    },
                    auto_regen_prompts=False,
                )
                self.assertTrue(res_maps["ok"], res_maps)
                ov_saved = res_maps["config"]["overseer"]
                self.assertEqual(ov_saved["models"], {"codex": "default", "claude-code": "claude-opus-5-6"})
                self.assertEqual(ov_saved["efforts"], {"codex": "xhigh", "claude-code": "xhigh"})
                self.assertEqual(ov_saved["critic_models"], {"claude-code": "claude-fable-5-2", "codex": "default"})
                self.assertEqual(ov_saved["critic_efforts"], {"claude-code": "high", "codex": "high"})

                # 2) Identical save -> no-op short-circuit
                res_noop = svc.save_settings(
                    {
                        "schema_version": 2,
                        "overseer": {
                            "models": {"codex": "default", "claude-code": "claude-opus-5-6"},
                            "efforts": {"codex": "xhigh", "claude-code": "xhigh"},
                            "critic_models": {"claude-code": "claude-fable-5-2", "codex": "default"},
                            "critic_efforts": {"claude-code": "high", "codex": "high"},
                        },
                    },
                    auto_regen_prompts=False,
                )
                self.assertTrue(res_noop["ok"], res_noop)
                self.assertTrue(res_noop.get("no_changes"))
                self.assertFalse(res_noop.get("backup_written"))
                imp_noop = res_noop["reload_impact"]
                self.assertFalse(imp_noop["needs_daemon_restart"])
                self.assertEqual(imp_noop["daemons_to_restart"], [])
                self.assertEqual(imp_noop["affected_running_pools"], [])
                self.assertEqual(imp_noop["affected_running_overseers"], [])

                # 3) Change only submission.flush_min_files -> only submitter restarts, no pools or overseers
                res_sub = svc.save_settings(
                    {"schema_version": 2, "submission": {"flush_min_files": 8}},
                    auto_regen_prompts=False,
                )
                self.assertTrue(res_sub["ok"], res_sub)
                imp_sub = res_sub["reload_impact"]
                self.assertTrue(imp_sub["needs_daemon_restart"])
                self.assertEqual(imp_sub["daemons_to_restart"], ["submitter"])
                self.assertEqual(imp_sub["affected_running_pools"], [])
                self.assertEqual(imp_sub["affected_running_overseers"], [])

                # 4) Change only discovery.refresh_interval_sec -> only refresher restarts
                res_disc = svc.save_settings(
                    {"schema_version": 2, "discovery": {"refresh_interval_sec": 600}},
                    auto_regen_prompts=False,
                )
                self.assertTrue(res_disc["ok"], res_disc)
                imp_disc = res_disc["reload_impact"]
                self.assertEqual(imp_disc["daemons_to_restart"], ["refresher"])
                self.assertEqual(imp_disc["affected_running_pools"], [])

                # 5) Change resources on a non-local backend -> hot_reloaded, zero daemon or pool restarts
                cur_on_disk = json.loads(cfg.config_path.read_text(encoding="utf-8"))
                cur_on_disk["backend"] = {"provider": "ssh", "fallback_local": False, "nodes": [], "options": {}}
                cfg.config_path.write_text(json.dumps(cur_on_disk, indent=2), encoding="utf-8")
                res_res = svc.save_settings(
                    {"schema_version": 2, "resources": {"compile_timeout_sec": 720}},
                    auto_regen_prompts=False,
                )
                self.assertTrue(res_res["ok"], res_res)
                imp_res = res_res["reload_impact"]
                self.assertIn("resources", imp_res["hot_reloaded"])
                self.assertEqual(imp_res["daemons_to_restart"], [])
                self.assertEqual(imp_res["affected_running_pools"], [])

                # 6) Change Codex solver pool effort -> only default pool restarts, zero overseers or daemons
                pools_edit = json.loads(cfg.config_path.read_text(encoding="utf-8"))["pools"]
                pools_edit[0]["effort"] = "high"
                res_eff = svc.save_settings(
                    {"schema_version": 2, "pools": pools_edit},
                    auto_regen_prompts=False,
                )
                self.assertTrue(res_eff["ok"], res_eff)
                imp_eff = res_eff["reload_impact"]
                self.assertEqual(imp_eff["affected_running_pools"], ["default"])
                self.assertEqual(imp_eff["affected_running_overseers"], [])
                self.assertEqual(imp_eff["daemons_to_restart"], [])

    def test_overview_exposes_blind_critic_config_trigger_and_stale_flag(self) -> None:
        from unittest import mock
        from lts_fleet.service import FleetService

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_cfg(root)
            cfg.data["overseer"] = {
                **(cfg.data.get("overseer") or {}),
                "critic_models": {"claude-code": "claude-fable-5-2", "codex": "default"},
                "critic_efforts": {"claude-code": "high", "codex": "medium"},
            }
            cfg.config_path.write_text(json.dumps(cfg.data, indent=2), encoding="utf-8")
            svc = FleetService(config_path=cfg.config_path, run_recovery=False)
            fake_audit = {
                "backend": "local",
                "host": {},
                "daemons": {"daemons": []},
                "submitter": {"handoff": {}, "batch": {}},
                "refresher": {},
                "workers": [],
                "step_back_critic": None,
                "step_back_trigger": {
                    "due": False,
                    "reason": "below_threshold",
                    "delta_bundles": 12,
                    "delta_rescues": 34,
                    "active_since_last_sec": 1800.0,
                },
                "verified_solves_per_hour": {"fleet": {}, "by_worker": {}},
            }
            with mock.patch("lts_fleet.service.run_audit", return_value=fake_audit), \
                 mock.patch("lts_fleet.service.pool_runtime_status", return_value={"pools": []}), \
                 mock.patch("lts_fleet.service.overseer_runtime_status", return_value={"overseers": []}), \
                 mock.patch("lts_fleet.service.daemon_status", return_value={"daemons": []}), \
                 mock.patch.object(svc, "_get_backend_health_for_cfg", return_value={"ok": True, "backend_name": "local"}):
                ov = svc.get_overview()
            cc = ov["step_back_critic_config"]
            self.assertEqual(cc["pairing"], "opposite_harness")
            self.assertEqual(cc["models"]["claude-code"], "claude-fable-5-2")
            self.assertEqual(cc["efforts"]["codex"], "medium")
            self.assertEqual(cc["thresholds"], {"bundles": 50, "rescues": 100, "active_hours": 2.0})
            self.assertEqual(cc["trigger"]["delta_bundles"], 12)
            self.assertFalse(ov["server_code_stale"])

            # Simulate a newer .py file on disk past cache interval
            svc._stale_code_cache = (0.0, False)
            with mock.patch.object(svc, "_scan_package_code_mtime", return_value=svc._boot_code_mtime + 5.0):
                self.assertTrue(svc._is_server_code_stale())

            # Subprocess-only modules must NOT trigger server_code_stale; GUI/service modules MUST
            import os
            fake_pkg = root / "fake_pkg"
            fake_pkg.mkdir()
            (fake_pkg / "service.py").write_text("# service\n", encoding="utf-8")
            (fake_pkg / "gui_server.py").write_text("# gui\n", encoding="utf-8")
            (fake_pkg / "step_back_critic.py").write_text("# critic\n", encoding="utf-8")
            (fake_pkg / "submitter.py").write_text("# submitter\n", encoding="utf-8")
            base_t = 1_700_000_000.0
            for fn in ("service.py", "gui_server.py", "step_back_critic.py", "submitter.py"):
                os.utime(fake_pkg / fn, (base_t, base_t))
            svc._pkg_root = fake_pkg
            svc._boot_code_mtime = svc._scan_package_code_mtime()
            svc._stale_code_cache = (0.0, False)
            self.assertFalse(svc._is_server_code_stale())
            os.utime(fake_pkg / "step_back_critic.py", (base_t + 100.0, base_t + 100.0))
            os.utime(fake_pkg / "submitter.py", (base_t + 100.0, base_t + 100.0))
            svc._stale_code_cache = (0.0, False)
            self.assertFalse(svc._is_server_code_stale())
            os.utime(fake_pkg / "service.py", (base_t + 200.0, base_t + 200.0))
            svc._stale_code_cache = (0.0, False)
            self.assertTrue(svc._is_server_code_stale())
            os.utime(fake_pkg / "service.py", (base_t, base_t))
            os.utime(fake_pkg / "gui_server.py", (base_t + 300.0, base_t + 300.0))
            svc._stale_code_cache = (0.0, False)
            self.assertTrue(svc._is_server_code_stale())

    def test_stopped_pool_and_overseer_ignore_stale_logs_and_jsonl_and_offset_guard(self) -> None:
        from unittest import mock
        from lts_fleet.harnesses import dispatch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_cfg(root)
            cfg.data["pools"] = [
                {
                    "name": "default",
                    "harness": "codex",
                    "model": "default",
                    "effort": "xhigh",
                    "workers": 1,
                    "worker_names": ["a"],
                    "tier": "any",
                },
                {
                    "name": "claude-code",
                    "harness": "claude-code",
                    "model": "claude-opus-5-6",
                    "effort": "high",
                    "workers": 1,
                    "worker_names": ["m"],
                    "tier": "any",
                },
            ]
            cfg.data["overseer"] = {
                **(cfg.data.get("overseer") or {}),
                "per_harness": True,
                "models": {"codex": "default", "claude-code": "claude-opus-5-6"},
                "efforts": {"codex": "xhigh", "claude-code": "xhigh"},
            }
            cfg.config_path.write_text(json.dumps(cfg.data, indent=2), encoding="utf-8")
            cfg.paths.daemon_logs_dir.mkdir(parents=True, exist_ok=True)
            cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)

            # Write dead logs from a previous run with conflicting effort="high"
            dead_codex_log = cfg.paths.daemon_logs_dir / "pool_default_a.log"
            dead_codex_log.write_text(
                "=== lts-fleet pool start @ 2027-01-01T10:00:00Z ===\n"
                "model: gpt-6.3-astra\nreasoning effort: high\n",
                encoding="utf-8",
            )
            dead_ov_log = cfg.paths.daemon_logs_dir / "overseer_codex.log"
            dead_ov_log.write_text(
                "=== lts-fleet overseer check-in @ 2027-01-01T10:00:00Z ===\n"
                "model: gpt-6.3-astra\nreasoning effort: high\n",
                encoding="utf-8",
            )

            # 1) Stopped pools ignore dead logs & dead Claude JSONLs and return fleet.config.json values
            with mock.patch.object(dispatch, "_detect_claude_session_model_effort") as m_cl_det:
                prt = dispatch.pool_runtime_status(cfg)
                m_cl_det.assert_not_called()
            by_pool = {p["name"]: p for p in prt["pools"]}
            self.assertEqual(by_pool["default"]["running_count"], 0)
            self.assertEqual(by_pool["default"]["detected_model"], "")
            self.assertEqual(by_pool["default"]["detected_effort"], "")
            w_a = by_pool["default"]["workers"][0]
            self.assertEqual(w_a["effective_effort"], "xhigh")
            self.assertEqual(w_a["effort_source"], "config")
            self.assertEqual(by_pool["claude-code"]["running_count"], 0)
            self.assertEqual(by_pool["claude-code"]["detected_model"], "")
            self.assertEqual(by_pool["claude-code"]["detected_effort"], "")
            w_m = by_pool["claude-code"]["workers"][0]
            self.assertEqual(w_m["effective_model"], "claude-opus-5-6")
            self.assertEqual(w_m["effective_effort"], "high")
            self.assertEqual(w_m["effort_source"], "config")

            # 2) Stopped overseers ignore dead logs & dead Claude JSONLs
            with mock.patch.object(dispatch, "_detect_claude_session_model_effort") as m_cl_ov:
                ort = dispatch.overseer_runtime_status(cfg)
                m_cl_ov.assert_not_called()
            by_ov = {o["harness"]: o for o in ort["overseers"]}
            self.assertEqual(by_ov["codex"]["detected_model"], "")
            self.assertEqual(by_ov["codex"]["detected_effort"], "")
            self.assertEqual(by_ov["codex"]["effective_effort"], "xhigh")
            self.assertEqual(by_ov["codex"]["effort_source"], "config")

            # 3) Freshly restarted worker with min_offset >= log size never reads previous run's banner
            dispatch._SESSION_HEADER_CACHE.clear()
            log_size = dead_codex_log.stat().st_size
            self.assertEqual(dispatch._read_latest_session_header(dead_codex_log, min_offset=log_size), [])

            # 4) _detect_claude_session_model_effort rejects a JSONL older than min_mtime
            fake_jsonl = root / "old_session.jsonl"
            fake_jsonl.write_text(
                json.dumps({"type": "assistant", "effort": "xhigh", "message": {"model": "claude-opus-5-5"}}) + "\n",
                encoding="utf-8",
            )
            now_ep = time.time()
            with mock.patch("lts_fleet.transcript_feed._match_claude_session", return_value=(("claude_jsonl", fake_jsonl), {})), \
                 mock.patch.dict("os.environ", {"LTS_FLEET_NO_EXTERNAL_SESSION_PROBE": "0"}):
                dispatch._CLAUDE_SESSION_META_CACHE.clear()
                self.assertEqual(
                    dispatch._detect_claude_session_model_effort(
                        cfg, role="solver", worker="m", min_mtime=now_ep + 60.0, session_tag="fresh-run"
                    ),
                    ("", ""),
                )

    def test_configure_overseer_is_independent_of_solver_pools_and_prompt_shows_runtime(self) -> None:
        from unittest import mock
        from lts_fleet.service import FleetService
        from lts_fleet.setup_init import _render_harness_overseer_prompt

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_cfg(root)
            cfg.data["pools"] = [
                {
                    "name": "default",
                    "harness": "codex",
                    "model": "default",
                    "effort": "high",
                    "workers": 1,
                    "worker_names": ["a"],
                    "tier": "any",
                },
                {
                    "name": "claude-code",
                    "harness": "claude-code",
                    "model": "claude-opus-5-6",
                    "effort": "high",
                    "workers": 1,
                    "worker_names": ["m"],
                    "tier": "any",
                },
            ]
            cfg.data["overseer"] = {
                **(cfg.data.get("overseer") or {}),
                "per_harness": True,
                "models": {"codex": "default", "claude-code": "claude-opus-5-6"},
                "efforts": {"codex": "xhigh", "claude-code": "xhigh"},
            }
            cfg.config_path.write_text(json.dumps(cfg.data, indent=2), encoding="utf-8")
            svc = FleetService(config_path=cfg.config_path, run_recovery=False)

            fake_ov_rt = {
                "running_overseers": 2,
                "overseers": [
                    {"harness": "codex", "running": True},
                    {"harness": "claude-code", "running": True},
                ],
                "stray_records": [],
            }
            fake_pool_rt = {
                "running_workers": 2,
                "pools": [
                    {"name": "default", "harness": "codex", "running_count": 1, "workers": [{"worker": "a", "running": True}]},
                    {"name": "claude-code", "harness": "claude-code", "running_count": 1, "workers": [{"worker": "m", "running": True}]},
                ],
            }
            fake_daemons = {"running_total": 0, "running_count": 0, "daemons": []}
            fake_cat = {
                "codex": {"effort_supported": True, "supported_efforts": ["low", "medium", "high", "xhigh"], "models": []},
                "claude-code": {"effort_supported": True, "supported_efforts": ["low", "medium", "high", "xhigh"], "models": []},
            }

            with self.assertRaises(ValueError):
                svc.configure_overseer("bogus-harness", effort="high")

            with mock.patch("lts_fleet.service.daemon_status", return_value=fake_daemons), \
                 mock.patch("lts_fleet.service.pool_runtime_status", return_value=fake_pool_rt), \
                 mock.patch("lts_fleet.service.overseer_runtime_status", return_value=fake_ov_rt), \
                 mock.patch("lts_fleet.service.discover_harness_models", return_value=fake_cat), \
                 mock.patch("lts_fleet.service.stop_harness_overseer", return_value={"ok": True}) as m_ov_stop, \
                 mock.patch("lts_fleet.service.start_harness_overseer", return_value={"ok": True}) as m_ov_start, \
                 mock.patch("lts_fleet.service.stop_pool_workers") as m_pool_stop, \
                 mock.patch("lts_fleet.service.start_pool_workers") as m_pool_start:
                res = svc.configure_overseer("codex", effort="medium", apply=True)

            self.assertTrue(res["ok"], res)
            self.assertTrue(res["changed"])
            self.assertTrue(res["restarted"])
            self.assertEqual(res["harness"], "codex")
            self.assertEqual(res["effort"], "medium")
            self.assertEqual(res["overseers_restarted"], ["codex"])
            self.assertEqual(res["reload_impact"]["affected_running_pools"], [])
            self.assertEqual(res["reload_impact"]["affected_running_overseers"], ["codex"])
            m_ov_stop.assert_called_once()
            m_ov_start.assert_called_once()
            m_pool_stop.assert_not_called()
            m_pool_start.assert_not_called()

            on_disk = json.loads(cfg.config_path.read_text(encoding="utf-8"))
            self.assertEqual(on_disk["pools"][0]["effort"], "high")
            self.assertEqual(on_disk["pools"][1]["effort"], "high")
            self.assertEqual(on_disk["overseer"]["efforts"], {"codex": "medium", "claude-code": "xhigh"})

            # Verify prompt prints independent Overseer Runtime
            reloaded = svc.load_config(allow_corrupt=False)
            rendered = _render_harness_overseer_prompt(reloaded, "# Overseer Prompt\n", "codex")
            self.assertIn("**Overseer Runtime:** model=`default`, effort=`medium`", rendered)
            self.assertIn("effort=`high`", rendered)

            # Verify paused workspace skips overseer restart
            cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
            (cfg.paths.claims_dir / "PAUSED.flag").write_text("paused\n", encoding="utf-8")
            with mock.patch("lts_fleet.service.daemon_status", return_value=fake_daemons), \
                 mock.patch("lts_fleet.service.pool_runtime_status", return_value=fake_pool_rt), \
                 mock.patch("lts_fleet.service.overseer_runtime_status", return_value=fake_ov_rt), \
                 mock.patch("lts_fleet.service.discover_harness_models", return_value=fake_cat), \
                 mock.patch("lts_fleet.service.stop_harness_overseer") as m_ov_stop_p, \
                 mock.patch("lts_fleet.service.start_harness_overseer") as m_ov_start_p:
                res_p = svc.configure_overseer("codex", effort="xhigh", apply=True)
            self.assertTrue(res_p["ok"], res_p)
            self.assertFalse(res_p["restarted"])
            self.assertEqual(res_p["restart_skipped_reason"], "paused")
            m_ov_stop_p.assert_not_called()
            m_ov_start_p.assert_not_called()

            # Verify independent overseer model update leaves solver pools untouched
            with mock.patch("lts_fleet.service.daemon_status", return_value=fake_daemons), \
                 mock.patch("lts_fleet.service.pool_runtime_status", return_value=fake_pool_rt), \
                 mock.patch("lts_fleet.service.overseer_runtime_status", return_value=fake_ov_rt), \
                 mock.patch("lts_fleet.service.discover_harness_models", return_value=fake_cat):
                res_m = svc.configure_overseer("claude-code", model="claude-fable-5-2", apply=False)
            self.assertTrue(res_m["ok"], res_m)
            self.assertEqual(res_m["model"], "claude-fable-5-2")
            on_disk_m = json.loads(cfg.config_path.read_text(encoding="utf-8"))
            self.assertEqual(on_disk_m["overseer"]["models"]["claude-code"], "claude-fable-5-2")
            self.assertEqual(on_disk_m["pools"][0]["model"], "default")
            self.assertEqual(on_disk_m["pools"][0]["effort"], "high")
            self.assertEqual(on_disk_m["pools"][1]["model"], "claude-opus-5-6")
            self.assertEqual(on_disk_m["pools"][1]["effort"], "high")

    def test_save_ui_prefs_persists_saved_overview_layout_and_clears_empty_reset(self) -> None:
        from unittest import mock
        from lts_fleet.service import FleetService

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_cfg(root)
            prefs_file = root / "ui_prefs.json"
            svc = FleetService(config_path=cfg.config_path, run_recovery=False)
            with mock.patch("lts_fleet.service.user_ui_prefs_path", return_value=prefs_file):
                saved_res = svc.save_ui_prefs(
                    {
                        "overview_layout": {
                            "mode": "free",
                            "windows": {"health": {"x": 516, "y": 596, "w": 1480, "h": None, "z": 21}},
                        },
                        "saved_overview_layout": {
                            "overview_layout": {
                                "mode": "free",
                                "windows": {"health": {"x": 516, "y": 596, "w": 1480, "h": None, "z": 21}},
                            },
                            "rail_left_w": 9999,
                            "rail_left_gap": -5,
                            "rail_left_h": 1120,
                            "rail_right_w": None,
                            "rail_right_gap": 12,
                            "rail_right_h": 80,
                        },
                    }
                )
                self.assertTrue(saved_res["ok"])
                sl = saved_res["ui_prefs"]["saved_overview_layout"]
                self.assertEqual(sl["overview_layout"]["mode"], "free")
                self.assertEqual(sl["rail_left_w"], 1600)
                self.assertEqual(sl["rail_left_gap"], 0)
                self.assertEqual(sl["rail_left_h"], 1120)
                self.assertIsNone(sl["rail_right_w"])
                self.assertEqual(sl["rail_right_gap"], 12)
                self.assertEqual(sl["rail_right_h"], 220)

                # Sending overview_layout: {} must clear saved windows instead of keeping stale keys
                reset_res = svc.save_ui_prefs({"overview_layout": {}})
                self.assertTrue(reset_res["ok"])
                self.assertEqual(reset_res["ui_prefs"]["overview_layout"], {})
                self.assertEqual(reset_res["ui_prefs"]["saved_overview_layout"], sl)

                split_res = svc.save_ui_prefs(
                    {
                        "overview_layout": {
                            "mode": "free",
                            "windows": {
                                "services": {"x": 1259, "y": 384, "w": 735, "h": 330, "z": 60},
                                "activity": {"x": 516, "y": 1004, "w": 734, "h": 200, "z": 75},
                                "uploads": {"x": 1262, "y": 1004, "w": 734, "h": 200, "z": 76},
                            },
                            "collapsed": {"services": True, "activity": False, "uploads": True},
                        }
                    }
                )
                self.assertTrue(split_res["ok"])
                ov_split = split_res["ui_prefs"]["overview_layout"]
                self.assertEqual(set(ov_split["windows"].keys()), {"services", "activity", "uploads"})
                self.assertEqual(
                    ov_split["collapsed"],
                    {"services": True, "activity": False, "uploads": True},
                )

                for valid_hv in ("all", "codex", "claude-code", "antigravity"):
                    hv_res = svc.save_ui_prefs({"overview_harness_view": valid_hv.upper()})
                    self.assertTrue(hv_res["ok"])
                    self.assertEqual(hv_res["ui_prefs"]["overview_harness_view"], valid_hv)
                bad_hv_res = svc.save_ui_prefs({"overview_harness_view": "../bad"})
                self.assertTrue(bad_hv_res["ok"])
                self.assertEqual(bad_hv_res["ui_prefs"]["overview_harness_view"], "antigravity")

                # Per-harness live & saved layouts merge per key, clamp, and reject invalid/"all" keys
                codex_pref = {
                    "overview_layout": {
                        "mode": "free",
                        "windows": {"pools": {"x": -10, "y": 20, "w": 600, "h": 240, "z": 2}},
                    },
                    "rail_left_w": 9999,
                    "rail_left_gap": -3,
                    "rail_left_h": 400,
                    "rail_right_w": None,
                    "rail_right_gap": 8,
                    "rail_right_h": 50,
                }
                agy_pref = {
                    "overview_layout": {
                        "mode": "free",
                        "windows": {"solvers": {"x": 44, "y": 88, "w": 920, "h": 500, "z": 3}},
                    },
                    "rail_left_w": 320,
                    "rail_left_gap": 0,
                    "rail_left_h": None,
                    "rail_right_w": 380,
                    "rail_right_gap": 0,
                    "rail_right_h": None,
                }
                r1 = svc.save_ui_prefs(
                    {
                        "overview_layouts_by_harness": {"CODEX": codex_pref, "all": codex_pref, "../bad": codex_pref},
                        "saved_overview_layouts_by_harness": {"CODEX": codex_pref, "all": codex_pref},
                    }
                )
                self.assertTrue(r1["ok"])
                self.assertEqual(set(r1["ui_prefs"]["saved_overview_layouts_by_harness"].keys()), {"codex"})
                c_saved = r1["ui_prefs"]["saved_overview_layouts_by_harness"]["codex"]
                self.assertEqual(c_saved["overview_layout"]["windows"]["pools"]["x"], 0)
                self.assertEqual(c_saved["rail_left_w"], 1600)
                self.assertEqual(c_saved["rail_left_gap"], 0)
                self.assertEqual(c_saved["rail_right_h"], 220)

                r2 = svc.save_ui_prefs(
                    {
                        "overview_layouts_by_harness": {"antigravity": agy_pref},
                        "saved_overview_layouts_by_harness": {"antigravity": agy_pref},
                    }
                )
                self.assertTrue(r2["ok"])
                self.assertEqual(set(r2["ui_prefs"]["saved_overview_layouts_by_harness"].keys()), {"codex", "antigravity"})
                self.assertEqual(r2["ui_prefs"]["saved_overview_layouts_by_harness"]["antigravity"]["overview_layout"]["windows"]["solvers"]["x"], 44)

    def test_per_harness_telemetry_slices(self) -> None:
        import time
        from lts_fleet.overseer import (
            _compute_conversion_telemetry,
            _submitter_summary,
            compute_verified_solves_per_hour,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_cfg(root)
            cfg.data["pools"] = [
                {"name": "default", "harness": "codex", "worker_names": ["a", "b"], "workers": 2},
                {"name": "antigravity", "harness": "antigravity", "worker_names": ["y"], "workers": 1},
            ]
            cfg.paths.handoff_done.mkdir(parents=True, exist_ok=True)
            cfg.paths.handoff_pending.mkdir(parents=True, exist_ok=True)
            (cfg.paths.handoff_done / "1700000001_1_abc_solver-a_p1.json").write_text(
                json.dumps({"problem": "p1"}), encoding="utf-8"
            )
            (cfg.paths.handoff_pending / "1700000002_1_def_solver-y_p2.json").write_text(
                json.dumps({"problem": "p2"}), encoding="utf-8"
            )
            sub_sum = _submitter_summary(cfg)
            by_h_ho = sub_sum["handoff"]["by_harness"]
            self.assertEqual(by_h_ho["codex"]["done"], 1)
            self.assertEqual(by_h_ho["codex"]["done_proofs"], 1)
            self.assertEqual(by_h_ho["antigravity"]["pending"], 1)

            now = time.time()
            solves = [
                {"id": "p1", "ts_epoch": now - 600.0, "worker": "a", "source": "site_tsv"},
                {"id": "p2", "ts_epoch": now - 300.0, "worker": "y", "source": "site_tsv"},
            ]
            vel = compute_verified_solves_per_hour(cfg, _events=[], _now=now, _solves=solves)
            self.assertEqual(vel["by_harness"]["codex"]["closing_total"], 1)
            self.assertEqual(vel["by_harness"]["antigravity"]["closing_total"], 1)

            events = [
                {"kind": "claim", "worker": "a", "problem": "p1", "ts_epoch": now - 900.0},
                {"kind": "claim", "worker": "y", "problem": "p2", "ts_epoch": now - 800.0},
                {"kind": "claim", "worker": "y", "problem": "p3", "ts_epoch": now - 700.0},
                {"kind": "rescue_hydrate", "worker": "a", "problem": "p1", "ts_epoch": now - 850.0},
            ]
            conv = _compute_conversion_telemetry(events, now, verified_solves=solves, cfg=cfg)
            c6_h = conv["6h"]["by_harness"]
            self.assertEqual(c6_h["codex"]["claims"], 1)
            self.assertEqual(c6_h["codex"]["solves"], 1)
            self.assertEqual(c6_h["codex"]["conversion_rate"], 1.0)
            self.assertEqual(c6_h["codex"]["rescues"]["solves"], 1)
            self.assertEqual(c6_h["antigravity"]["claims"], 2)
            self.assertEqual(c6_h["antigravity"]["solves"], 1)
            self.assertEqual(c6_h["antigravity"]["conversion_rate"], 0.5)

    def test_settings_roundtrip_preserves_windows_ssh_key_path_and_blocks_redacted_placeholder(self) -> None:
        from unittest import mock
        from lts_fleet.config import REDACTED_SENTINEL, redact_text_secrets
        from lts_fleet.service import FleetService

        win_user_dir = "C:\\" + "Users" + "\\sample_user"
        real_key = win_user_dir + r"\.ssh\oma_lefttosolve_ed25519"
        redacted_prefix = "C:\\" + "Users" + "\\[REDACTED]"
        redacted_key = redacted_prefix + r"\.ssh\oma_lefttosolve_ed25519"
        self.assertEqual(redact_text_secrets(win_user_dir + r"\secret"), redacted_prefix + r"\secret")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_cfg(root)
            cfg.data["submission"] = {
                **(cfg.data.get("submission") or {}),
                "mode": "site",
                "ssh_key_path": real_key,
            }
            cfg.data["backend"] = {
                "provider": "http",
                "fallback_local": False,
                "nodes": [
                    {
                        "id": "n1",
                        "transport": "http",
                        "url": "https://checker.example.com:8790",
                        "token": "super-secret-token-value",
                    }
                ],
                "options": {},
            }
            cfg.config_path.write_text(json.dumps(cfg.data, indent=2), encoding="utf-8")

            svc = FleetService(config_path=cfg.config_path, run_recovery=False)
            with mock.patch("lts_fleet.service.daemon_status", return_value={"running_total": 0, "daemons": []}), \
                 mock.patch("lts_fleet.service.discover_harness_models", return_value={}):
                got = svc.get_settings()
                self.assertEqual(got["config"]["submission"]["ssh_key_path"], real_key)
                self.assertEqual(got["config"]["backend"]["nodes"][0]["token"], REDACTED_SENTINEL)
                self.assertTrue(got["config"]["backend"]["nodes"][0]["has_token"])

                # Legacy stale tab saving matching [REDACTED] path must restore real path on disk
                res_restore = svc.save_settings(
                    {"schema_version": 2, "submission": {"ssh_key_path": redacted_key}},
                    auto_regen_prompts=False,
                )
                self.assertTrue(res_restore["ok"], res_restore)
                self.assertEqual(res_restore["config"]["submission"]["ssh_key_path"], real_key)
                on_disk = json.loads(cfg.config_path.read_text(encoding="utf-8"))
                self.assertEqual(on_disk["submission"]["ssh_key_path"], real_key)

                # Unmatched [REDACTED] path must be rejected
                res_bad = svc.save_settings(
                    {
                        "schema_version": 2,
                        "submission": {"ssh_key_path": redacted_prefix + r"\.ssh\other_key"},
                    },
                    auto_regen_prompts=False,
                )
                self.assertFalse(res_bad["ok"])
                self.assertIn("submission.ssh_key_path", res_bad["errors"])

                # Corrupted on-disk [REDACTED] path must NOT silently restore itself
                corrupted = json.loads(cfg.config_path.read_text(encoding="utf-8"))
                corrupted["submission"]["ssh_key_path"] = redacted_key
                cfg.config_path.write_text(json.dumps(corrupted, indent=2), encoding="utf-8")
                res_corrupt = svc.save_settings(
                    {"schema_version": 2, "submission": {"ssh_key_path": redacted_key}},
                    auto_regen_prompts=False,
                )
                self.assertFalse(res_corrupt["ok"])
                self.assertIn("submission.ssh_key_path", res_corrupt["errors"])

    def test_root_closure_convergence_scoring_siblings_and_rescue_viability(self) -> None:
        import time
        from unittest import mock
        from lts_fleet import claims, discover, rescue

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_cfg(root)
            cfg.data["pools"] = [
                {
                    "name": "default",
                    "harness": "codex",
                    "model": "default",
                    "effort": "high",
                    "workers": 3,
                    "worker_names": ["a", "b", "l"],
                    "tier": "any",
                }
            ]
            cfg.paths.ensure_runtime_dirs()
            oma = cfg.paths.oma_root
            (oma / "reductions").mkdir(parents=True, exist_ok=True)
            (oma / "proofs").mkdir(parents=True, exist_ok=True)
            (oma / "data").mkdir(parents=True, exist_ok=True)

            # 1) _build_tree_queue: depth-1 P0 root closer beats depth-5 P0 deep_closer buried under open ancestors
            d1_rid = "shallow-p0.R1"
            d5_parent_rid = "deep-p0.R1.H1.R1.H1.R1.H1.R1"
            d5_rid = f"{d5_parent_rid}.H1.R1"
            (oma / "reductions" / f"{d1_rid}.lean").write_text(
                "def H1 : Prop := True\ndef H2 : Prop := ∃ n ≤ 10, n = 4\n",
                encoding="utf-8",
            )
            (oma / "proofs" / f"{d1_rid}.H1.lean").write_text(
                "theorem OMA.solution : True := trivial\n", encoding="utf-8"
            )
            (oma / "reductions" / f"{d5_parent_rid}.lean").write_text(
                "def H1 : Prop := True\ndef H2 : Prop := True\ndef H3 : Prop := True\n",
                encoding="utf-8",
            )
            (oma / "reductions" / f"{d5_rid}.lean").write_text(
                "def H1 : Prop := True\ndef H2 : Prop := ∃ n ≤ 10, n = 4\n",
                encoding="utf-8",
            )
            (oma / "proofs" / f"{d5_rid}.H1.lean").write_text(
                "theorem OMA.solution : True := trivial\n", encoding="utf-8"
            )

            discover.refresh_queues_coordinated(cfg, kinds=("tree",), max_depth=3, fetch_upstream=False)
            tq_built = json.loads(cfg.paths.tree_queue.read_text(encoding="utf-8"))
            by_rid = {it["rid"]: it for it in tq_built.get("items", [])}
            self.assertIn(d1_rid, by_rid)
            self.assertIn(d5_rid, by_rid)
            self.assertTrue(by_rid[d1_rid]["closes_root"])
            self.assertEqual(by_rid[d1_rid]["root_open_leaves"], 1)
            self.assertTrue(by_rid[d5_rid].get("deep_closer"))
            self.assertFalse(by_rid[d5_rid]["closes_root"])
            self.assertGreater(
                by_rid[d1_rid]["tractability_score"],
                by_rid[d5_rid]["tractability_score"],
            )

            # 2) Pre-sort keeps P0_own_partial ahead of 100 boosted P3_untouched_gems (> max_scan=60)
            discover.save_fleet_strategy(
                cfg,
                {"boost_families": ["oeis"], "include_rescues": True},
                updated_by="overseer",
            )
            (oma / "data" / "catalog.json").write_text(
                json.dumps(
                    {
                        "problems": [
                            {"id": "BusyBeaver.BB_6", "kind": "open"},
                            {"id": "known-p0", "kind": "known"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            items = [
                {
                    "tier": "P3_untouched_gems",
                    "rid": f"oeis-a{100000 + i}.R1",
                    "root": f"oeis-a{100000 + i}",
                    "root_family": "oeis",
                    "kind": "community",
                    "depth": 1,
                    "open_hs": ["H1", "H2"],
                    "open_leaves": 2,
                    "total_h": 2,
                    "hs_verified": True,
                    "targets": [f"oeis-a{100000 + i}.R1.H1", f"oeis-a{100000 + i}.R1.H2"],
                    "tractability_score": 120.0,
                }
                for i in range(100)
            ]
            items.extend(
                [
                    {
                        "tier": "P0_own_partial",
                        "rid": "p0-close.R1",
                        "root": "p0-close",
                        "root_family": "other",
                        "kind": "community",
                        "depth": 1,
                        "open_hs": ["H2"],
                        "open_leaves": 1,
                        "total_h": 2,
                        "hs_verified": True,
                        "true_last_leaf": True,
                        "closes_root": True,
                        "root_open_leaves": 1,
                        "targets": ["p0-close.R1.H2"],
                        "tractability_score": 90.0,
                    },
                    {
                        "tier": "P0_own_partial",
                        "rid": "p0-resc.R1",
                        "root": "p0-resc",
                        "root_family": "other",
                        "kind": "community",
                        "depth": 1,
                        "open_hs": ["H2"],
                        "open_leaves": 1,
                        "total_h": 2,
                        "hs_verified": True,
                        "true_last_leaf": True,
                        "closes_root": True,
                        "root_open_leaves": 1,
                        "targets": ["p0-resc.R1.H2"],
                        "tractability_score": 80.0,
                    },
                    {
                        "tier": "P3_untouched_gems",
                        "rid": "active-tree.R1",
                        "root": "active-tree",
                        "root_family": "other",
                        "kind": "community",
                        "depth": 1,
                        "open_hs": ["H1", "H2"],
                        "open_leaves": 2,
                        "total_h": 2,
                        "hs_verified": True,
                        "targets": ["active-tree.R1.H1", "active-tree.R1.H2"],
                        "tractability_score": 60.0,
                    },
                    {
                        "tier": "P2_fresh_sweep",
                        "rid": "open-deep.R1.H1.R1.H1.R1.H1.R1",
                        "root": "open-deep",
                        "root_family": "other",
                        "kind": "open",
                        "depth": 4,
                        "open_hs": ["H1", "H2"],
                        "open_leaves": 2,
                        "total_h": 2,
                        "hs_verified": True,
                        "targets": [
                            "open-deep.R1.H1.R1.H1.R1.H1.R1.H1",
                            "open-deep.R1.H1.R1.H1.R1.H1.R1.H2",
                        ],
                        "tractability_score": 110.0,
                    },
                ]
            )
            cfg.paths.tree_queue.write_text(
                json.dumps({"refreshed_epoch": int(time.time()), "items": items}),
                encoding="utf-8",
            )

            # Active locks: worker l holds shallow active-tree.R1.H1; worker b holds deep open tree leaf
            assert claims.claim_problem(cfg, "l", "active-tree.R1.H1", skip_remote_check=True).ok
            assert claims.claim_problem(
                cfg,
                "b",
                "open-deep.R1.H1.R1.H1.R1.H1.R1.H1",
                allow_deep=True,
                skip_remote_check=True,
            ).ok

            # Direct check: conflict index matches _check_active_lock_conflicts (allows same-branch siblings)
            active_now = claims.list_active_locks(cfg)
            twins_now = discover.load_twins_map(cfg.paths.oma_root)
            c_idx = claims.build_active_lock_conflict_index(cfg, active_now, twins_map=twins_now)
            self.assertIsNone(
                claims.check_conflict_against_index(cfg, "active-tree.R1.H2", c_idx, twins_map=twins_now)
            )
            self.assertEqual(
                claims.check_conflict_against_index(cfg, "active-tree.R2.H1", c_idx, twins_map=twins_now).exit_code,
                claims.RC_PARALLEL_SIBLING,
            )
            self.assertEqual(
                claims.check_conflict_against_index(cfg, "active-tree", c_idx, twins_map=twins_now).exit_code,
                claims.RC_ALREADY_CLAIMED,
            )
            self.assertEqual(
                claims.check_conflict_against_index(
                    cfg, "active-tree.R1.H1.R1.H1", c_idx, twins_map=twins_now
                ).exit_code,
                claims.RC_ALREADY_CLAIMED,
            )

            # 3) Rescues: R0 (P0 tree), R1 (generic d=1), plus non-viable open/3-att/unsatisfiable
            helper_lean = root / "helper.lean"
            helper_lean.write_text(
                "import Mathlib\nlemma h1 : True := trivial\ntheorem OMA.solution : True := by sorry\n",
                encoding="utf-8",
            )
            self.assertTrue(rescue.create_rescue_bundle(cfg, "l", "p0-resc.R1.H2", helper_lean, reason="timeout")["ok"])
            self.assertTrue(rescue.create_rescue_bundle(cfg, "l", "comm-resc.R1.H1", helper_lean, reason="timeout")["ok"])
            self.assertTrue(rescue.create_rescue_bundle(cfg, "l", "BusyBeaver.BB_6", helper_lean, reason="timeout")["ok"])
            self.assertTrue(
                rescue.create_rescue_bundle(
                    cfg, "l", "unsat-resc.R1.H1", helper_lean, reason="open/likely unsatisfiable"
                )["ok"]
            )
            self.assertTrue(rescue.create_rescue_bundle(cfg, "l", "three-att.R1.H1", helper_lean, reason="timeout")["ok"])
            # Bump three-att attempts to 3 in its rescue metadata JSON
            att_json = cfg.paths.rescue_dir / "three-att.R1.H1.json"
            att_meta = json.loads(att_json.read_text(encoding="utf-8"))
            att_meta["attempts"] = 3
            att_json.write_text(json.dumps(att_meta), encoding="utf-8")

            with mock.patch.object(discover, "_fetch_unregistered_rids", return_value=set()):
                cands = discover.next_targets(
                    cfg, worker="a", mode="tree", top=12, live_pending_check=False, unsharded=True
                )
            by_t = {c["target"]: c for c in cands}
            # Active sibling #1 with T1 and teammate attribution; deep open tree is NOT swarmed
            self.assertEqual(cands[0]["target"], "active-tree.R1.H2")
            self.assertEqual(cands[0]["convergence_reason"], "active_sibling")
            self.assertEqual(cands[0]["active_teammates"], ["l"])
            self.assertEqual(cands[0]["difficulty_tier"], "T1")
            self.assertNotEqual(by_t.get("open-deep.R1.H1.R1.H1.R1.H1.R1.H2", {}).get("convergence_reason"), "active_sibling")

            # R0 P0 rescue precedes P0 closer and R1 generic rescue; all non-viable rescues are NOT in head slots
            order = [c["target"] for c in cands]
            self.assertIn("p0-resc.R1.H2", order)
            self.assertIn("p0-close.R1.H2", order)
            self.assertIn("comm-resc.R1.H1", order)
            self.assertLess(order.index("p0-resc.R1.H2"), order.index("p0-close.R1.H2"))
            self.assertLess(order.index("p0-close.R1.H2"), order.index("comm-resc.R1.H1"))
            for bad_r in ("BusyBeaver.BB_6", "unsat-resc.R1.H1", "three-att.R1.H1"):
                self.assertNotIn(bad_r, order[:6])

            # Explicit rescue mode still returns non-viable rescues tagged rescue_viable=False / T3 at the tail
            r_all = discover.next_targets(
                cfg, worker="a", mode="rescue", top=10, live_pending_check=False, unsharded=True
            )
            r_map = {c["target"]: c for c in r_all}
            self.assertTrue(r_map["p0-resc.R1.H2"]["rescue_viable"])
            self.assertTrue(r_map["comm-resc.R1.H1"]["rescue_viable"])
            for bad_r in ("BusyBeaver.BB_6", "unsat-resc.R1.H1", "three-att.R1.H1"):
                self.assertFalse(r_map[bad_r]["rescue_viable"])
                self.assertEqual(r_map[bad_r]["difficulty_tier"], "T3")
            r_order = [c["target"] for c in r_all]
            self.assertLess(r_order.index("p0-resc.R1.H2"), r_order.index("comm-resc.R1.H1"))
            self.assertLess(r_order.index("comm-resc.R1.H1"), r_order.index("BusyBeaver.BB_6"))

            # 4) Primary-only head rescues prevent fallback_r[0] from colliding across all sharded workers
            claims.release_problem(cfg, "l", "active-tree.R1.H1")
            claims.release_problem(cfg, "b", "open-deep.R1.H1.R1.H1.R1.H1.R1.H1")
            # Keep only one viable rescue so exactly one worker owns its shard
            for rm_name in ("comm-resc.R1.H1", "BusyBeaver.BB_6", "unsat-resc.R1.H1", "three-att.R1.H1"):
                (cfg.paths.rescue_dir / f"{rm_name}.json").unlink(missing_ok=True)
                (cfg.paths.rescue_dir / f"{rm_name}.lean").unlink(missing_ok=True)
            with mock.patch.object(discover, "_fetch_unregistered_rids", return_value=set()):
                heads = [
                    discover.next_targets(
                        cfg, worker=wn, mode="tree", top=4, live_pending_check=False, unsharded=False
                    )[0]
                    for wn in ("a", "b", "l")
                ]
            self.assertEqual(
                sum(1 for h in heads if h.get("source") == "rescue" and h.get("target") == "p0-resc.R1.H2"),
                1,
            )

    def test_submitter_shared_site_pending_cap_backoff(self) -> None:
        import time
        from unittest import mock
        from lts_fleet import submitter

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_cfg(root)
            cfg.paths.ensure_runtime_dirs()

            # 1) Helpers clamp, read, expire, and clear safely
            now = time.time()
            until = submitter._record_site_upload_backoff(
                cfg,
                backoff_sec=10.0,  # clamped up to 60s minimum
                reason="site_pending_cap",
                submitter_name="submitter",
                now=now,
            )
            self.assertGreaterEqual(until - now, 59.0)
            active = submitter._read_site_upload_backoff(cfg, now=now + 10.0)
            self.assertIsNotNone(active)
            self.assertEqual(active["reason"], "site_pending_cap")
            self.assertIsNone(submitter._read_site_upload_backoff(cfg, now=until + 1.0))
            submitter._clear_site_upload_backoff(cfg)
            self.assertIsNone(submitter._read_site_upload_backoff(cfg, now=now))

            # 2) Submitter 1 hitting HTTP 429 pending cap writes shared backoff + defer_reason;
            #    submitter-2 skips _run_oma_send while active; rc=0 clears backoff.
            for sname in ("submitter", "submitter-2"):
                s_oma = cfg.paths.submitter_oma(sname)
                s_fc = cfg.paths.submitter_fc(sname)
                (s_oma / ".oma" / "batch").mkdir(parents=True, exist_ok=True)
                s_fc.mkdir(parents=True, exist_ok=True)
                (s_oma / ".oma" / "batch" / "queue.tsv").write_text(
                    "1\tproofs/x.lean\tabc\tx\tnone\n", encoding="utf-8"
                )
            cfg.data["submission"] = {
                **(cfg.data.get("submission") or {}),
                "mode": "site",
                "flush_min_files": 1,
                "flush_idle_sec": 0,
            }
            fake_backend = mock.Mock(name="stub")
            fake_backend.name = "stub"
            with mock.patch.object(submitter, "load_backend", return_value=fake_backend), \
                 mock.patch.object(submitter, "_prune_conflicted_atomic_rows_before_send", return_value=[]), \
                 mock.patch.object(
                     submitter,
                     "_run_oma_send",
                     return_value=(1, 'oma: HTTP 429 ({"ok":false,"error":"rate_limited","hint":"at most 100 MB of pending proofs"})'),
                 ) as m_send:
                submitter.run_submitter_daemon(cfg, sub_name="submitter", once=True, flush_only=True)
                self.assertEqual(m_send.call_count, 1)
                self.assertIsNotNone(submitter._read_site_upload_backoff(cfg))

                # Second submitter must defer silently without hitting _run_oma_send
                submitter.run_submitter_daemon(cfg, sub_name="submitter-2", once=True, flush_only=True)
                self.assertEqual(m_send.call_count, 1)

            res_lines = [
                json.loads(ln)
                for ln in cfg.paths.handoff_results.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            send_recs = [r for r in res_lines if r.get("event") == "send"]
            self.assertEqual(len(send_recs), 1)
            self.assertEqual(send_recs[0].get("defer_reason"), "site_pending_cap")

            # After clearing/expiry, rc=0 succeeds and keeps shared backoff cleared
            submitter._record_site_upload_backoff(
                cfg, backoff_sec=60.0, reason="site_pending_cap", submitter_name="submitter", now=time.time() - 120.0
            )
            with mock.patch.object(submitter, "load_backend", return_value=fake_backend), \
                 mock.patch.object(submitter, "_prune_conflicted_atomic_rows_before_send", return_value=[]), \
                 mock.patch.object(submitter, "_run_oma_send", return_value=(0, "sent ok")) as m_send_ok:
                submitter.run_submitter_daemon(cfg, sub_name="submitter-2", once=True, flush_only=True)
                self.assertEqual(m_send_ok.call_count, 1)
                self.assertIsNone(submitter._read_site_upload_backoff(cfg))

    def test_queued_verified_incremental_progress_and_site_cap_flag(self) -> None:
        from unittest import mock
        from lts_fleet import overseer, profile_sync, rescue, submitter
        from lts_fleet.events import append_jsonl
        from lts_fleet.resources import HostSnapshot

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_cfg(ws)
            now = time.time()
            # Plant 1 locally verified proof in queue.tsv (not in sent.tsv/site.tsv)
            bdir = cfg.paths.submitter_oma("submitter") / ".oma" / "batch"
            bdir.mkdir(parents=True, exist_ok=True)
            (bdir / "queue.tsv").write_text(
                f"{int(now - 300)}\tproofs/mo-47942.lean\t{'a' * 40}\tmo-47942\tnone\n",
                encoding="utf-8",
            )
            # Record submit_ok attribution + 3 send failures + active site_pending_cap backoff
            cfg.paths.handoff_results.parent.mkdir(parents=True, exist_ok=True)
            for _ in range(3):
                append_jsonl(cfg.paths.handoff_results, {"event": "send", "submitter": "submitter", "rc": 1})
            submitter._record_site_upload_backoff(
                cfg, backoff_sec=600.0, reason="site_pending_cap", submitter_name="submitter", now=now
            )
            # Plant a rescue with 4 proven helper lemmas and attempts=2
            lean_src = ws / "draft.lean"
            lean_src.write_text(
                "import Mathlib\n"
                "lemma h1 : True := trivial\nlemma h2 : True := trivial\n"
                "lemma h3 : True := trivial\nlemma h4 : True := trivial\n"
                "theorem main : True := by sorry\n",
                encoding="utf-8",
            )
            rescue.create_rescue_bundle(cfg, "a", "mse-100.R1.H1", lean_src, reason="Extended RatioGrid")
            r_json = cfg.paths.rescue_dir / "mse-100.R1.H1.json"
            rd = json.loads(r_json.read_text(encoding="utf-8"))
            rd["attempts"] = 2
            r_json.write_text(json.dumps(rd), encoding="utf-8")

            with mock.patch("lts_fleet.overseer.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5, 1.0)):
                audit = overseer.run_audit(cfg, window_minutes=20)
            vel = audit["verified_solves_per_hour"]["fleet"]
            # Uploaded-only invariants stay 0 while queued_verified and effective_closing reflect the real proof
            self.assertEqual(vel["closing_total"], 0)
            self.assertEqual(vel["closing_1h"], 0.0)
            self.assertEqual(vel["queued_verified_total"], 1)
            self.assertGreater(vel["effective_closing_1h"], 0.0)
            self.assertTrue(audit["site_upload_backoff"]["active"])
            self.assertTrue(any(f.startswith("SITE_UPLOAD_CAP_BACKOFF") for f in audit["fleet_flags"]), audit["fleet_flags"])
            self.assertFalse(any(f.startswith("REPEATED_SEND_FAILURES") for f in audit["fleet_flags"]), audit["fleet_flags"])

            inc = audit["incremental_progress"]
            self.assertEqual(inc["verified_waiting_upload"]["total"], 1)
            self.assertEqual(inc["verified_waiting_upload"]["recent"][0]["problem"], "mo-47942")
            self.assertEqual(inc["rescue_totals"]["multi_attempt"], 1)
            self.assertEqual(inc["rescue_totals"]["total_proven_lemmas"], 4)
            self.assertEqual(inc["workstreams"][0]["problem_id"], "mse-100.R1.H1")
            self.assertEqual(inc["workstreams"][0]["proven_lemmas"], 4)
            self.assertEqual(inc["workstreams"][0]["attempts"], 2)
            self.assertIn("RatioGrid", inc["workstreams"][0]["note"])

            rt = profile_sync.compute_realtime_metrics(
                cfg, audit=audit, pools=[{"configured_workers": 2, "running_count": 2}], external_profile={}, events=[], now_epoch=now
            )
            self.assertEqual(rt["local_verified_total"], 0)
            self.assertEqual(rt["solves_per_hour"]["1h"], 0.0)
            self.assertEqual(rt["queued_verified_total"], 1)
            self.assertGreater(rt["effective_closing_1h"], 0.0)
            self.assertTrue(rt["site_upload_backoff"]["active"])

            # Without site_pending_cap backoff, REPEATED_SEND_FAILURES still fires
            submitter._clear_site_upload_backoff(cfg)
            with mock.patch("lts_fleet.overseer.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5, 1.0)):
                audit2 = overseer.run_audit(cfg, window_minutes=20)
            self.assertTrue(any(f.startswith("REPEATED_SEND_FAILURES") for f in audit2["fleet_flags"]), audit2["fleet_flags"])

    def test_incremental_pulse_buckets_and_harness_slices(self) -> None:
        from unittest import mock
        from lts_fleet import overseer, rescue
        from lts_fleet.events import append_jsonl
        from lts_fleet.resources import HostSnapshot

        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            cfg = _make_cfg(ws)
            cfg.data["pools"] = [
                {"name": "default", "harness": "codex", "mode": "cli_dispatch", "workers": 1, "worker_names": ["a"]},
                {"name": "claude-code", "harness": "claude-code", "mode": "cli_dispatch", "workers": 1, "worker_names": ["b"]},
            ]
            cfg.data["workers"] = ["a", "b"]
            cfg.save()
            now = time.time()
            cfg.paths.events_file.parent.mkdir(parents=True, exist_ok=True)

            # Seed uploaded closing solve (oeis-1 -> worker a / codex) and queued closing solve (mo-99 -> worker b / claude-code)
            bdir = cfg.paths.submitter_oma("submitter") / ".oma" / "batch"
            bdir.mkdir(parents=True, exist_ok=True)
            (bdir / "site.tsv").write_text(
                f"{int(now - 50)}\tproofs/oeis-1.lean\t{'a' * 40}\treceipt r1\n",
                encoding="utf-8",
            )
            (bdir / "queue.tsv").write_text(
                f"{int(now - 40)}\tproofs/mo-99.lean\t{'b' * 40}\tmo-99\tnone\n",
                encoding="utf-8",
            )

            # Events: Codex 2 pass, 1 fail, 1 lint fail, 1 claim, 1 rescue_created, 1 uploaded closing solve
            #         Claude 1 pass, 1 claim, 1 queued closing solve, 1 unclosed partial solve (excluded)
            #         Out-of-window event (>4h ago) excluded from 4h buckets
            for rec in (
                {"kind": "compile", "worker": "a", "rc": 0, "ts_epoch": now - 120},
                {"kind": "compile", "worker": "a", "rc": 0, "ts_epoch": now - 100},
                {"kind": "compile", "worker": "a", "rc": 1, "ts_epoch": now - 80},
                {"kind": "compile_lint_fail", "worker": "a", "ts_epoch": now - 60},
                {"kind": "claim", "worker": "a", "problem": "oeis-1", "ts_epoch": now - 150},
                {"kind": "submit_ok", "worker": "a", "problem": "oeis-1", "ts_epoch": now - 50},
                {"kind": "compile", "worker": "b", "rc": 0, "ts_epoch": now - 200},
                {"kind": "claim", "worker": "b", "problem": "mo-99", "ts_epoch": now - 220},
                {"kind": "submit_ok", "worker": "b", "problem": "mo-99", "ts_epoch": now - 40},
                {"kind": "atomic_submit_ok", "worker": "b", "is_unclosed_partial": True, "items": ["open-p.R1", "open-p.R1.H1"], "ts_epoch": now - 30},
                {"kind": "compile", "worker": "a", "rc": 0, "ts_epoch": now - 5 * 3600},
            ):
                append_jsonl(cfg.paths.events_file, rec)

            lean_src = ws / "mse10.lean"
            lean_src.write_text(
                "import Mathlib\n"
                "lemma h1 : True := trivial\n"
                "lemma h2 : True := trivial\n"
                "theorem goal : True := by sorry\n",
                encoding="utf-8",
            )
            rescue.create_rescue_bundle(cfg, "a", "mse-10.R1.H1", lean_src, reason="two helpers")
            rj = cfg.paths.rescue_dir / "mse-10.R1.H1.json"
            rd = json.loads(rj.read_text(encoding="utf-8"))
            rd["attempts"] = 3
            rj.write_text(json.dumps(rd), encoding="utf-8")

            with mock.patch("lts_fleet.overseer.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5, 1.0)):
                audit = overseer.run_audit(cfg, window_minutes=20)

            inc = audit["incremental_progress"]
            self.assertEqual(inc["bucket_minutes"], 15)
            self.assertEqual(len(inc["buckets_4h"]), 16)
            f4 = inc["funnel_4h"]
            self.assertEqual(f4["checks_pass"], 3)
            self.assertEqual(f4["checks_fail"], 2)
            self.assertEqual(f4["checks_total"], 5)
            self.assertEqual(f4["pass_pct"], 60)
            self.assertEqual(f4["claims"], 2)
            self.assertEqual(f4["rescues"], 1)
            self.assertEqual(f4["closed_uploaded"], 1)
            self.assertEqual(f4["closed_queued"], 1)
            self.assertEqual(f4["closed"], 2)

            mat = inc["rescue_maturity"]
            self.assertEqual(mat["multi_with_lemmas"], 1)
            self.assertEqual(mat["single_with_lemmas"], 0)
            self.assertEqual(mat["raw_open"], 0)
            self.assertEqual(mat["proven_lemmas"], 2)

            bh = inc["by_harness"]
            self.assertEqual(len(bh["codex"]["buckets_4h"]), 16)
            self.assertEqual(bh["codex"]["funnel_4h"]["checks_pass"], 2)
            self.assertEqual(bh["codex"]["funnel_4h"]["closed_uploaded"], 1)
            self.assertEqual(bh["codex"]["rescue_maturity"]["multi_with_lemmas"], 1)
            self.assertEqual(bh["claude-code"]["funnel_4h"]["checks_pass"], 1)
            self.assertEqual(bh["claude-code"]["funnel_4h"]["closed_queued"], 1)
            self.assertEqual(bh["claude-code"]["funnel_4h"]["closed"], 1)
            self.assertEqual(inc["verified_waiting_upload"]["by_harness"]["claude-code"]["total"], 1)


if __name__ == "__main__":
    unittest.main()
