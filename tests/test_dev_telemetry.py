"""Tests for dev instrumentation (`dev_telemetry`), CLI `dev-health`, GUI routes, and refresh throttling."""
from __future__ import annotations

import http.client
import io
import json
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from lts_fleet import dev_telemetry, discover, http_util
from lts_fleet.cli import main as cli_main
from lts_fleet.config import FleetConfig
from lts_fleet.gui_server import create_gui_server


def _make_cfg(tmp: Path) -> FleetConfig:
    cfg_path = tmp / "fleet.config.json"
    data = {
        "schema_version": 2,
        "workspace_root": str(tmp),
        "github_handle": "testuser",
        "aggressiveness": "balanced",
        "workers": {"names": ["a"], "submitters": ["submitter"]},
        "paths": {
            "oma_root": str(tmp / "open-math-agents"),
            "fc_root": str(tmp / "formal-conjectures"),
            "workers_dir": str(tmp / "workers"),
            "claims_dir": str(tmp / "claims"),
        },
        "backend": {"provider": "local"},
        "discovery": {"statement_auditor": True, "refresh_interval_sec": 300},
    }
    cfg_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    cfg = FleetConfig.load(explicit_path=str(cfg_path))
    cfg.paths.ensure_runtime_dirs()
    for sub in ("statements", "reductions", "proofs", "data"):
        (cfg.paths.oma_root / sub).mkdir(parents=True, exist_ok=True)
    return cfg


class TestDevTelemetry(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cfg = _make_cfg(self.root)
        with dev_telemetry._DEDUP_LOCK:
            dev_telemetry._DEDUP_LAST_TS.clear()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_record_dedup_redaction_symlink_and_rotation(self) -> None:
        ok1 = dev_telemetry.record_dev_anomaly(
            self.cfg,
            kind="api_429_backoff",
            source="http_util",
            severity="warn",
            summary="Token ghp_1234567890abcdefghijklmnopqrstuvwx failed with Bearer secret_token_value",
            metrics={"authorization": "Bearer abcdef123456"},
            dedup_key="k1",
            cooldown_sec=120.0,
        )
        self.assertTrue(ok1)
        # Same dedup key inside cooldown is suppressed
        ok2 = dev_telemetry.record_dev_anomaly(
            self.cfg,
            kind="api_429_backoff",
            source="http_util",
            severity="warn",
            summary="duplicate",
            dedup_key="k1",
            cooldown_sec=120.0,
        )
        self.assertFalse(ok2)

        log_p = self.cfg.paths.claims_dir / dev_telemetry.DEV_ANOMALIES_NAME
        lines = [json.loads(ln) for ln in log_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        self.assertNotIn("ghp_1234567890", lines[0]["summary"])
        self.assertNotIn("secret_token_value", lines[0]["summary"])
        self.assertNotIn("abcdef123456", json.dumps(lines[0]))

        # Symlink/junction path refused
        with mock.patch.object(dev_telemetry, "is_link_or_junction", return_value=True):
            self.assertFalse(
                dev_telemetry.record_dev_anomaly(
                    self.cfg,
                    kind="x",
                    source="s",
                    summary="blocked",
                    cooldown_sec=0.0,
                )
            )

        # Rotation at 2 MiB
        log_p.write_bytes(b"x" * (dev_telemetry._MAX_LOG_BYTES + 10))
        ok3 = dev_telemetry.record_dev_anomaly(
            self.cfg,
            kind="after_rotate",
            source="test",
            summary="fresh record",
            cooldown_sec=0.0,
        )
        self.assertTrue(ok3)
        backup = self.cfg.paths.claims_dir / f"{dev_telemetry.DEV_ANOMALIES_NAME}.1"
        self.assertTrue(backup.is_file())
        self.assertLess(log_p.stat().st_size, 1024)

    def test_collect_dev_health_healthy_and_detectors(self) -> None:
        # Clean workspace -> healthy
        res_clean = dev_telemetry.collect_dev_health(self.cfg, live_check=False)
        self.assertTrue(res_clean["ok"])
        self.assertEqual(res_clean["status"], "healthy")
        self.assertEqual(res_clean["finding_count"], 0)

        # REFRESHER_STUCK via refresh_started_epoch older than threshold & newer than ts_epoch
        now = time.time()
        hb = {
            "pid": 1234,
            "ts_epoch": now - 600.0,
            "refresh_started_epoch": now - 400.0,
            "last_error": "",
        }
        (self.cfg.paths.heartbeats_dir / "refresher.json").write_text(json.dumps(hb), encoding="utf-8")

        # REFRESHER_SLOW via refresher.log
        dlog_dir = self.cfg.paths.logs_dir / "daemons"
        dlog_dir.mkdir(parents=True, exist_ok=True)
        (dlog_dir / "refresher.log").write_text("[refresh] 145.2s | tree={} | root={}\n", encoding="utf-8")
        # LOG_TRACEBACK via submitter.log
        (dlog_dir / "submitter.log").write_text(
            "Traceback (most recent call last):\n  File 'x.py', line 1\nRuntimeError: boom\n",
            encoding="utf-8",
        )
        # API_RATE_LIMIT_BURST via api_backoff.json
        (self.cfg.paths.claims_dir / "api_backoff.json").write_text(
            json.dumps({"until_epoch": now + 60.0, "reason": "HTTP 429"}),
            encoding="utf-8",
        )

        with mock.patch.object(dev_telemetry, "daemon_status", return_value={"refresher": {"running": True}}):
            res = dev_telemetry.collect_dev_health(self.cfg, live_check=True)
        kinds = {f["kind"] for f in res["findings"]}
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "error")
        self.assertIn("REFRESHER_STUCK", kinds)
        self.assertIn("REFRESHER_SLOW", kinds)
        self.assertIn("LOG_TRACEBACK", kinds)
        self.assertIn("API_RATE_LIMIT_BURST", kinds)

    def test_http_backoff_records_anomaly(self) -> None:
        http_util._record_api_backoff(self.cfg, 30.0, "HTTP 429", url="https://lefttosolve.com/api/problems")
        log_p = self.cfg.paths.claims_dir / dev_telemetry.DEV_ANOMALIES_NAME
        self.assertTrue(log_p.is_file())
        recs = [json.loads(ln) for ln in log_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["kind"], "api_429_backoff")
        self.assertEqual(recs[0]["source"], "http_util")

    def test_discover_live_probe_bounds_and_timing_event(self) -> None:
        (self.cfg.paths.oma_root / ".git").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "data").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "data" / "catalog.json").write_text('{"problems": []}', encoding="utf-8")
        (self.cfg.paths.oma_root / "data" / "open_review.json").write_text("{}", encoding="utf-8")
        for i in range(45):
            pid = f"mo-{1000 + i}"
            (self.cfg.paths.oma_root / "statements" / f"{pid}.lean").write_text(
                "import Mathlib\ntheorem OMA.statement : 1 = 1 := by sorry\n",
                encoding="utf-8",
            )
            rid = f"mo-{1000 + i}.R1"
            (self.cfg.paths.oma_root / "reductions" / f"{rid}.lean").write_text(
                f"import Mathlib\n-- H1: leaf\ntheorem OMA.reduction.{rid}.H1 : 1 = 1 := by sorry\n",
                encoding="utf-8",
            )

        rr_calls: list[dict[str, object]] = []
        meta_calls: list[dict[str, object]] = []
        unreg_calls: list[dict[str, object]] = []

        def fake_rr(cfg, roots, **kw):
            rr_calls.append({"roots": len(roots), **kw})
            probed_out = kw.get("probed_out")
            used = min(len(roots), int(kw.get("max_probe", 0)))
            if isinstance(probed_out, dict):
                probed_out["probed"] = used
            return set()

        def fake_meta(cfg, pids, **kw):
            meta_calls.append({"count": len(pids), **kw})
            return {}

        def fake_unreg(cfg, cands, max_probe=60, **kw):
            unreg_calls.append({"max_probe": max_probe, **kw})
            return set()

        # Patch `fetch_upstream` live check so allow_live_probes is True without hitting network
        with (
            mock.patch.object(discover, "_sync_upstream_and_metadata"),
            mock.patch.object(discover.http_util, "query_frontier", return_value=[]),
            mock.patch.object(discover.http_util, "fetch_reported_roots_batch", side_effect=fake_rr),
            mock.patch.object(discover.http_util, "fetch_problem_meta_batch", side_effect=fake_meta),
            mock.patch.object(discover, "_fetch_unregistered_rids", side_effect=fake_unreg),
        ):
            discover.refresh_queues_coordinated(self.cfg, kinds=("tree", "root"), max_depth=2, fetch_upstream=True)

        total_rr_probe = sum(int(c.get("max_probe", 0)) for c in rr_calls)
        # First call (tree) gets <=30; second call (root) gets whatever budget remains (0 here since tree probed 30)
        self.assertGreaterEqual(len(rr_calls), 1)
        self.assertEqual(total_rr_probe, 30)
        for c in rr_calls:
            self.assertLessEqual(int(c["max_workers"]), 3)
            self.assertEqual(float(c["stagger_sec"]), 0.15)
        for c in meta_calls:
            self.assertLessEqual(int(c["count"]), 20)
            self.assertLessEqual(int(c["max_workers"]), 3)
            self.assertEqual(float(c["stagger_sec"]), 0.15)
        for c in unreg_calls:
            self.assertLessEqual(int(c["max_probe"]), 20)
            self.assertLessEqual(int(c.get("max_workers", 3)), 3)

        ev_path = self.cfg.paths.claims_dir / "events.jsonl"
        self.assertTrue(ev_path.is_file())
        evs = [json.loads(ln) for ln in ev_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        timing_evs = [e for e in evs if e.get("event") == "queue_refresh_timing" or e.get("kind") == "queue_refresh_timing"]
        self.assertGreaterEqual(len(timing_evs), 1)
        for k in ("total_s", "sync_s", "closure_s", "tree_s", "root_s"):
            self.assertIn(k, timing_evs[-1])

    def test_cli_dev_health_json_and_strict(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--config", str(self.cfg.config_path), "dev-health", "--json", "--hours", "2"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["status"], "healthy")

        # Add warning (api_backoff) -> rc=0 normally, rc=1 under --strict
        (self.cfg.paths.claims_dir / "api_backoff.json").write_text(
            json.dumps({"until_epoch": time.time() + 120.0, "reason": "HTTP 429"}),
            encoding="utf-8",
        )
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(["--config", str(self.cfg.config_path), "dev-health", "--json"])
        self.assertEqual(rc2, 0)
        self.assertEqual(json.loads(buf2.getvalue())["status"], "warn")

        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            rc3 = cli_main(["--config", str(self.cfg.config_path), "dev-health", "--strict"])
        self.assertEqual(rc3, 1)

    def test_gui_dev_health_and_client_error_routes(self) -> None:
        srv = create_gui_server(self.cfg.config_path, host="127.0.0.1", port=0)
        tok = srv.auth_token
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            def req(method: str, path: str, headers: dict[str, str] | None = None, body: bytes | None = None):
                conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
                try:
                    conn.request(method, path, body=body, headers=headers or {})
                    resp = conn.getresponse()
                    return resp.status, resp.read()
                finally:
                    conn.close()

            # Auth required
            st, _ = req("GET", "/api/dev/health")
            self.assertEqual(st, 401)
            st, _ = req("POST", "/api/dev/client-error", headers={"Content-Type": "application/json"}, body=b'{"message":"x"}')
            self.assertEqual(st, 401)

            # GET /api/dev/health works with token
            st, raw = req("GET", "/api/dev/health?hours=4", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            payload = json.loads(raw)
            self.assertEqual(payload["status"], "healthy")

            # POST /api/dev/client-error rejects > 2048 bytes
            big = json.dumps({"message": "a" * 2200}).encode("utf-8")
            st, _ = req(
                "POST",
                "/api/dev/client-error",
                headers={"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"},
                body=big,
            )
            self.assertEqual(st, 413)

            # POST /api/dev/client-error records redacted anomaly
            ok_body = json.dumps({
                "message": "Uncaught TypeError ghp_1234567890abcdefghijklmnopqrstuvwx",
                "source": "app.js",
                "lineno": 42,
            }).encode("utf-8")
            st, raw = req(
                "POST",
                "/api/dev/client-error",
                headers={"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"},
                body=ok_body,
            )
            self.assertEqual(st, 200)
            self.assertTrue(json.loads(raw)["recorded"])

            log_p = self.cfg.paths.claims_dir / dev_telemetry.DEV_ANOMALIES_NAME
            recs = [json.loads(ln) for ln in log_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(recs[-1]["kind"], "frontend_js_error")
            self.assertNotIn("ghp_1234567890", json.dumps(recs[-1]))
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
