"""Tests for race-check caching, 24h reported-solved persistence, and scratch compile zero-HTTP hygiene."""
from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from lts_fleet import claims, http_util, hygiene, lean_ops
from lts_fleet.config import FleetConfig


def _make_cfg(tmp: Path) -> FleetConfig:
    ws = tmp / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    cfg_data = {
        "schema_version": 2,
        "workspace_root": str(ws),
        "github_handle": "testuser",
        "pools": [{"name": "default", "harness": "codex", "worker_names": ["a"]}],
    }
    cfg_path = ws / "fleet.config.json"
    cfg_path.write_text(json.dumps(cfg_data), encoding="utf-8")
    cfg = FleetConfig.load(cfg_path)
    for d in (
        cfg.paths.claims_dir,
        cfg.paths.claims_dir / "locks",
        cfg.paths.oma_root / "proofs",
        cfg.paths.oma_root / "reductions",
        cfg.paths.worker_oma("a") / "proofs",
        cfg.paths.worker_oma("a") / "reductions",
        cfg.paths.worker_base("a") / "scratch",
    ):
        d.mkdir(parents=True, exist_ok=True)
    return cfg


class TestRaceCheckHygiene(unittest.TestCase):
    def test_rse_positive_hit_persists_24h_and_updates_reported_roots_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cfg(Path(td))
            banner = "== STATUS: REPORTED SOLVED ELSEWHERE\nSOLVED ELSEWHERE: https://arxiv.org/abs/2307.08725\n"
            with mock.patch("lts_fleet.http_util.http_get_text", return_value=(200, banner)):
                res = http_util.check_reported_solved_elsewhere("Andrica.test", cfg=cfg, use_cache=True)
            self.assertIsNotNone(res)
            self.assertIn("REPORTED SOLVED ELSEWHERE", res or "")
            self.assertEqual(http_util._RSE_HIT_CACHE_TTL_SEC, 86400.0)
            self.assertEqual(
                http_util._rse_entry_ttl({"ts": time.time(), "val": res}),
                86400.0,
            )
            self.assertEqual(
                http_util._rse_entry_ttl({"ts": time.time(), "val": None}),
                1800.0,
            )
            cached = http_util.check_cached_reported_root(cfg, "Andrica.test")
            self.assertIsNotNone(cached)
            self.assertIn("reported", cached or "")
            self.assertIsNone(
                http_util.check_cached_reported_root(cfg, "Andrica.test", allow_reported_solved_elsewhere=True)
            )

    def test_check_external_race_uses_reported_roots_and_pending_cache_during_backoff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cfg(Path(td))
            # Activate API backoff for lefttosolve.com
            cfg.paths.api_backoff_file.write_text(
                json.dumps(
                    {
                        "until_epoch": time.time() + 120.0,
                        "reason": "HTTP 429",
                        "hosts": {"lefttosolve.com": {"until_epoch": time.time() + 120.0, "reason": "HTTP 429"}},
                    }
                ),
                encoding="utf-8",
            )
            http_util.record_reported_root_state(cfg, "Green14.W_3_19", "reported")
            with mock.patch("lts_fleet.http_util.http_get_text", side_effect=AssertionError("unexpected HTTP")):
                with mock.patch("lts_fleet.claims.check_local_upstream_merged", return_value=None):
                    with mock.patch("lts_fleet.claims._check_transitive_parallel_closure", return_value=None):
                        hit = claims.check_remote_taken(cfg, "Green14.W_3_19.R1.H2.R1.H1")
            self.assertIsNotNone(hit)
            self.assertIn("Green14.W_3_19", hit or "")

            # Also verify pending_cache hit works during backoff with 0 HTTP calls
            pending_fp = cfg.paths.claims_dir / "pending_cache.json"
            pending_fp.write_text(
                json.dumps(
                    {
                        "testuser\0proofs/mo-12345.lean": {
                            "ts": time.time(),
                            "by": "testuser",
                            "hit_alive": {"by": "otheragent", "pr": 4242, "since": "2027-01-01T00:00:00Z"},
                        }
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch("lts_fleet.http_util.http_get_text", side_effect=AssertionError("unexpected HTTP")):
                with mock.patch("lts_fleet.claims.check_local_upstream_merged", return_value=None):
                    with mock.patch("lts_fleet.claims._check_transitive_parallel_closure", return_value=None):
                        hit_p = claims.check_remote_taken(cfg, "mo-12345")
            self.assertIsNotNone(hit_p)
            self.assertIn("otheragent", hit_p or "")
            self.assertIn("4242", hit_p or "")

    def test_scratch_compile_skips_live_http_and_checks_reported_root_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cfg(Path(td))
            scratch_file = cfg.paths.worker_base("a") / "scratch" / "Probe.lean"
            scratch_file.write_text("theorem t : True := by trivial\n", encoding="utf-8")
            fake_backend = mock.Mock()
            fake_backend.name = "remote_stub"
            fake_res = mock.Mock(
                exit_code=0,
                output="",
                diagnostics=[],
                timed_out=False,
                backend="remote_stub",
                elapsed_sec=0.1,
                wait_sec=0.0,
            )
            fake_backend.compile.return_value = fake_res

            # 1) Scratch compile with clean active claim does 0 live HTTP calls
            with mock.patch("lts_fleet.lean_ops.load_backend", return_value=fake_backend):
                with mock.patch("lts_fleet.lean_ops.list_active_locks", return_value=[{"solver": "a", "problem": "oeis-a111111"}]):
                    with mock.patch("lts_fleet.lean_ops.check_live_race_status", side_effect=AssertionError("scratch must not call live HTTP")):
                        with mock.patch("lts_fleet.lean_ops.find_raced_cache", return_value=None):
                            with mock.patch("lts_fleet.lean_ops.heartbeat_worker_locks"):
                                with mock.patch("lts_fleet.lean_ops.track_remote_compile", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: None)):
                                    with mock.patch("lts_fleet.lean_ops.surface_unread_notices"):
                                        rc = lean_ops.compile_lean_file(cfg, "a", str(scratch_file))
            self.assertEqual(rc, 0)

            # 2) Scratch compile with reported root in .reported_roots_cache.json stops immediately (exit 4)
            http_util.record_reported_root_state(cfg, "oeis-a222222", "reported")
            with mock.patch("lts_fleet.lean_ops.load_backend", return_value=fake_backend):
                with mock.patch("lts_fleet.lean_ops.list_active_locks", return_value=[{"solver": "a", "problem": "oeis-a222222.R1.H1"}]):
                    with mock.patch("lts_fleet.lean_ops.check_live_race_status", side_effect=AssertionError("scratch must not call live HTTP")):
                        with mock.patch("lts_fleet.lean_ops.find_raced_cache", return_value=None):
                            rc_rse = lean_ops.compile_lean_file(cfg, "a", str(scratch_file))
            self.assertEqual(rc_rse, 4)

            # 3) Production proofs/*.lean compile STILL runs live check_live_race_status with timeout=8
            prod_file = cfg.paths.worker_oma("a") / "proofs" / "oeis-a333333.lean"
            prod_file.write_text("theorem t : True := by trivial\n", encoding="utf-8")
            with mock.patch("lts_fleet.lean_ops.load_backend", return_value=fake_backend):
                with mock.patch("lts_fleet.lean_ops.find_raced_cache", return_value=None):
                    with mock.patch("lts_fleet.lean_ops.run_upstream_lint", return_value=(0, "")):
                        with mock.patch("lts_fleet.lean_ops.check_live_race_status", return_value=({}, True, "")) as m_live:
                            with mock.patch("lts_fleet.lean_ops.track_remote_compile", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: None)):
                                with mock.patch("lts_fleet.lean_ops.surface_unread_notices"):
                                    rc_prod = lean_ops.compile_lean_file(cfg, "a", str(prod_file))
            self.assertEqual(rc_prod, 0)
            m_live.assert_called_once()
            self.assertEqual(m_live.call_args.kwargs.get("timeout"), 8)

    def test_drain_stranded_offline_submitters_defers_during_site_backoff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cfg(Path(td))
            now = time.time()
            backoff_path = cfg.paths.claims_dir / "site_upload_backoff.json"
            backoff_path.write_text(
                json.dumps({"until_epoch": now + 300.0, "reason": "site_pending_cap"}),
                encoding="utf-8",
            )
            with mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", side_effect=AssertionError("should defer")):
                res = hygiene._drain_stranded_offline_submitters(
                    cfg,
                    now=now,
                    halt={},
                    prov_live=False,
                    state={},
                )
            self.assertEqual(res, [])


if __name__ == "__main__":
    unittest.main()
