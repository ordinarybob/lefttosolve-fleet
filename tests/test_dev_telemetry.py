"""Tests for dev instrumentation (`dev_telemetry`), CLI `dev-health`, GUI routes, and refresh throttling."""
from __future__ import annotations

import http.client
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from lts_fleet import dev_telemetry, discover, http_util, hygiene, submitter
from lts_fleet.cli import main as cli_main
from lts_fleet.config import FleetConfig, derive_rss_cap_mb
from lts_fleet.gui_server import create_gui_server
from lts_fleet.resources import HostSnapshot, compute_budget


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
        fake_ghp = "ghp_" + "1234567890" + "abcdefghijklmnopqrstuvwx"
        ok1 = dev_telemetry.record_dev_anomaly(
            self.cfg,
            kind="api_429_backoff",
            source="http_util",
            severity="warn",
            summary=f"Token {fake_ghp} failed with Bearer secret_token_value",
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

        with mock.patch.object(dev_telemetry, "daemon_status", return_value={"daemons": [{"name": "refresher", "running": True}]}):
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
            fake_ghp = "ghp_" + "1234567890" + "abcdefghijklmnopqrstuvwx"
            ok_body = json.dumps({
                "message": f"Uncaught TypeError {fake_ghp}",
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

    def test_collect_dev_health_skips_ai_transcript_logs(self) -> None:
        dlog_dir = self.cfg.paths.logs_dir / "daemons"
        dlog_dir.mkdir(parents=True, exist_ok=True)
        (dlog_dir / "overseer_codex.log").write_text("reading 0xC0000022 and SetEnv rejected\n", encoding="utf-8")
        (dlog_dir / "pool_default_a.log").write_text("Traceback (most recent call last):\nfake\n", encoding="utf-8")
        res_clean = dev_telemetry.collect_dev_health(self.cfg, live_check=False)
        self.assertEqual(res_clean["finding_count"], 0)
        self.assertEqual(res_clean["status"], "healthy")

        (dlog_dir / "submitter.log").write_text("Traceback (most recent call last):\nreal\n", encoding="utf-8")
        res_err = dev_telemetry.collect_dev_health(self.cfg, live_check=False)
        self.assertTrue(any(f["kind"] == "LOG_TRACEBACK" and f["source"] == "submitter" for f in res_err["findings"]))

    def test_resolve_bash_prefers_usr_bin_over_bin_on_win32(self) -> None:
        git_cmd = self.root / "Git" / "cmd" / "git.exe"
        bin_bash = self.root / "Git" / "bin" / "bash.exe"
        usr_bash = self.root / "Git" / "usr" / "bin" / "bash.exe"
        git_cmd.parent.mkdir(parents=True, exist_ok=True)
        bin_bash.parent.mkdir(parents=True, exist_ok=True)
        usr_bash.parent.mkdir(parents=True, exist_ok=True)
        git_cmd.write_bytes(b"")
        bin_bash.write_bytes(b"")
        usr_bash.write_bytes(b"")

        # 1. Both exist -> prefers usr/bin/bash.exe (both from PATH and git_bin fallback)
        with (
            mock.patch("lts_fleet.config.sys.platform", "win32"),
            mock.patch("lts_fleet.config.which_no_cwd", return_value=str(bin_bash)),
        ):
            self.assertEqual(Path(self.cfg.resolve_bash() or "").resolve(), usr_bash.resolve())

        with (
            mock.patch("lts_fleet.config.sys.platform", "win32"),
            mock.patch("lts_fleet.config.which_no_cwd", return_value=None),
            mock.patch.object(self.cfg, "tool_bin", return_value=str(git_cmd)),
        ):
            self.assertEqual(Path(self.cfg.resolve_bash() or "").resolve(), usr_bash.resolve())

        # 2. Only bin/bash.exe exists -> falls back cleanly
        usr_bash.unlink()
        with (
            mock.patch("lts_fleet.config.sys.platform", "win32"),
            mock.patch("lts_fleet.config.which_no_cwd", return_value=None),
            mock.patch.object(self.cfg, "tool_bin", return_value=str(git_cmd)),
        ):
            self.assertEqual(Path(self.cfg.resolve_bash() or "").resolve(), bin_bash.resolve())

    def test_win32_python3_shim_translates_msys_paths(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Windows-only Git Bash shim test")
        bash = self.cfg.resolve_bash()
        if not bash:
            self.skipTest("Git Bash not installed")
        shim_dir = self.root / "shims"
        self.cfg.ensure_tool_shims(shim_dir=shim_dir, create=True)
        cat_path = self.root / "catalog.json"
        cat_path.write_text(json.dumps({"meta": {"upstreamCommit": "deadbeef1234"}}), encoding="utf-8")
        a_path = self.root / "a.txt"
        b_path = self.root / "b.txt"
        a_path.write_text("hello", encoding="utf-8")
        b_path.write_text("world!!", encoding="utf-8")

        def to_msys(p: Path) -> str:
            drv = p.drive.rstrip(":").lower()
            rest = p.resolve().as_posix()[len(p.drive):]
            return f"/{drv}{rest}"

        msys_cat = to_msys(cat_path)
        msys_a = to_msys(a_path)
        msys_b = to_msys(b_path)
        env = dict(os.environ)
        env["PATH"] = str(shim_dir) + os.pathsep + str(Path(bash).parent) + os.pathsep + env.get("PATH", "")

        # Case 1: embedded POSIX path inside `-c` code (like check.sh:77 / oma.sh:2916)
        r1 = subprocess.run(
            [
                bash,
                "-c",
                f"""python3 -I -c 'import json; print(json.load(open("{msys_cat}"))["meta"]["upstreamCommit"])'""",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r1.stdout.strip(), "deadbeef1234")

        # Case 2: newline-delimited POSIX paths in argv (like check.sh:215 INSERT)
        r2 = subprocess.run(
            [
                bash,
                "-c",
                f"""INS="{msys_a}"$'\\n'"{msys_b}"; python3 -I -c 'import sys; print(sum(len(open(p).read()) for p in sys.argv[1].split("\\n") if p))' "$INS" """,
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(r2.stdout.strip(), "12")

    def test_sweep_worker_orphans_protects_active_submitter_verification(self) -> None:
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        oma_sh = sub_oma / "tools" / "oma.sh"
        oma_sh.parent.mkdir(parents=True, exist_ok=True)
        oma_sh.write_text("#!/usr/bin/env bash\n", encoding="utf-8")

        # Live submitter daemon + active handoff/processing ticket
        self.cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.handoff_processing.mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.daemons_dir / "submitter.json").write_text(
            json.dumps({"pid": 4242, "boot_id": "test", "proc_start": "123"}),
            encoding="utf-8",
        )
        (self.cfg.paths.handoff_processing / "t1.json").write_text('{"problem":"x"}', encoding="utf-8")

        fake_snap = HostSnapshot("win32", 16, 32.0, 24.0, 8.0, 25.0)
        lean_mem = compute_budget(self.cfg.aggressiveness, host=fake_snap, overrides=self.cfg.data.get("resources")).lean_memory_mb
        compile_cap = float(derive_rss_cap_mb(lean_mem, verify=False))
        verify_cap = float(derive_rss_cap_mb(lean_mem, verify=True))
        mid_rss = min(verify_cap - 10.0, compile_cap + 250.0) if verify_cap > compile_cap + 20.0 else compile_cap - 10.0

        fake_proc = {
            "pid": 99999,
            "ppid": 21924,
            "rss_mb": mid_rss,
            "cmdline": f'"C:\\Program Files\\Git\\usr\\bin\\bash.exe" {oma_sh} check oeis-a380414.R2.H2',
            "proc_start": "999",
        }
        with (
            mock.patch.object(hygiene.sys, "platform", "win32"),
            mock.patch("lts_fleet.resources.probe_host", return_value=fake_snap),
            mock.patch.object(hygiene, "_enumerate_processes", return_value=([fake_proc], "")),
            mock.patch.object(hygiene, "lock_owner_is_alive", return_value=True),
            mock.patch.object(hygiene, "pid_is_alive", return_value=False),
            mock.patch.object(hygiene, "_terminate_verified_pid", return_value=True) as mock_kill,
        ):
            res = hygiene.sweep_worker_orphans(self.cfg, enforce=True)
        self.assertEqual(res["matched_boundary"], 1)
        self.assertEqual(res["flagged"], [])
        self.assertEqual(res["reaped"], [])
        mock_kill.assert_not_called()

        # Negative control: once submitter is idle (no processing ticket), dead-parent orphan is flagged
        (self.cfg.paths.handoff_processing / "t1.json").unlink()
        idle_proc = dict(fake_proc, rss_mb=compile_cap - 10.0)
        with (
            mock.patch.object(hygiene.sys, "platform", "win32"),
            mock.patch("lts_fleet.resources.probe_host", return_value=fake_snap),
            mock.patch.object(hygiene, "_enumerate_processes", return_value=([idle_proc], "")),
            mock.patch.object(hygiene, "lock_owner_is_alive", return_value=True),
            mock.patch.object(hygiene, "pid_is_alive", return_value=False),
            mock.patch.object(hygiene, "_terminate_verified_pid", return_value=True) as mock_kill2,
        ):
            res2 = hygiene.sweep_worker_orphans(self.cfg, enforce=False)
        self.assertEqual(res2["matched_boundary"], 1)
        self.assertEqual(len(res2["flagged"]), 1)
        self.assertIn("dead_parent_orphan", res2["flagged"][0]["reason"])
        mock_kill2.assert_not_called()

    def test_resolve_oma_env_first_send_timeout_and_github_auth(self) -> None:
        fc = self.cfg.paths.worker_fc("a")
        with mock.patch("lts_fleet.http_util.resolve_github_git_env") as mock_gh_env:
            def _add_auth(_cfg, *, base_env=None):
                e = dict(base_env or {})
                e["GIT_CONFIG_COUNT"] = "1"
                e["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraHeader"
                e["GIT_CONFIG_VALUE_0"] = "Authorization: basic dGVzdA=="
                return e

            mock_gh_env.side_effect = _add_auth
            env_auth = self.cfg.resolve_oma_env(fc, disable_auto_send=True, create_shims=False, clear_credentials=False)
            self.assertEqual(env_auth["OMA_FIRST_SEND"], "0")
            self.assertEqual(env_auth["OMA_GIT_TIMEOUT"], "90")
            self.assertEqual(env_auth.get("GIT_CONFIG_VALUE_0"), "Authorization: basic dGVzdA==")
            mock_gh_env.assert_called_once()

            mock_gh_env.reset_mock()
            env_clean = self.cfg.resolve_oma_env(fc, disable_auto_send=True, create_shims=False, clear_credentials=True)
            self.assertEqual(env_clean["OMA_FIRST_SEND"], "0")
            self.assertEqual(env_clean["OMA_GIT_TIMEOUT"], "90")
            mock_gh_env.assert_not_called()

    def test_seed_oma_upstream_ref_updates_ref_and_stamp(self) -> None:
        repo = self.root / "oma_seed"
        repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
        (repo / "README.md").write_text("hi\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
        sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        subprocess.run(["git", "-C", str(repo), "update-ref", "refs/remotes/upstream/main", sha], check=True, capture_output=True)

        seeded = submitter.seed_oma_upstream_ref(repo, git_bin="git")
        self.assertEqual(seeded, sha)
        oma_ref = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "refs/oma/upstream/lefttosolve2/open-math-agents"],
            text=True,
        ).strip()
        self.assertEqual(oma_ref, sha)
        stamp = (repo / ".oma" / "upstream.lefttosolve2.open-math-agents").read_text(encoding="utf-8").strip().split()
        self.assertEqual(len(stamp), 2)
        self.assertTrue(stamp[0].isdigit())
        self.assertEqual(stamp[1], sha)

    def test_save_settings_reports_added_pools_and_overseers_to_start(self) -> None:
        from lts_fleet.service import FleetService

        self.cfg.data["pools"] = [
            {
                "name": "default",
                "harness": "codex",
                "model": "default",
                "effort": "default",
                "workers": 1,
                "tier": "any",
                "on_quota_hit": "cooldown_and_shift",
                "node_affinity": "any",
                "worker_names": ["a"],
            }
        ]
        self.cfg.data["overseer"] = {"per_harness": True}
        self.cfg.save()
        svc = FleetService(self.cfg.config_path)

        new_pools = [
            self.cfg.data["pools"][0],
            {
                "name": "claude-pool",
                "harness": "claude-code",
                "model": "default",
                "effort": "default",
                "workers": 1,
                "tier": "any",
                "on_quota_hit": "cooldown_and_shift",
                "node_affinity": "any",
                "worker_names": ["b"],
            },
        ]
        idle_rt = {"running_workers": 0, "pools": []}
        idle_ov = {"overseers": []}
        with (
            mock.patch("lts_fleet.service.pool_runtime_status", return_value=idle_rt),
            mock.patch("lts_fleet.service.overseer_runtime_status", return_value=idle_ov),
        ):
            r_idle = svc.save_settings({"pools": new_pools}, auto_regen_prompts=False)
        self.assertTrue(r_idle["ok"], r_idle)
        self.assertEqual(r_idle["reload_impact"]["added_pools_to_start"], [])
        self.assertEqual(r_idle["reload_impact"]["added_overseers_to_start"], [])

        # Reset back to 1 pool, then simulate running codex pool + codex overseer and add claude-code pool
        with (
            mock.patch("lts_fleet.service.pool_runtime_status", return_value=idle_rt),
            mock.patch("lts_fleet.service.overseer_runtime_status", return_value=idle_ov),
        ):
            svc.save_settings({"pools": [new_pools[0]]}, auto_regen_prompts=False)

        live_rt = {"running_workers": 1, "pools": [{"name": "default", "running_count": 1}]}
        live_ov = {"overseers": [{"harness": "codex", "running": True}]}
        with (
            mock.patch("lts_fleet.service.pool_runtime_status", return_value=live_rt),
            mock.patch("lts_fleet.service.overseer_runtime_status", return_value=live_ov),
        ):
            r_live = svc.save_settings({"pools": new_pools}, auto_regen_prompts=False)
        self.assertTrue(r_live["ok"], r_live)
        self.assertEqual(r_live["reload_impact"]["added_pools_to_start"], ["claude-pool"])
        self.assertEqual(r_live["reload_impact"]["added_overseers_to_start"], ["claude-code"])

    def test_enumerate_processes_windows_sanitizes_control_chars(self) -> None:
        raw_json = (
            '[{"ProcessId": 42, "ParentProcessId": 1, "WorkingSetSize": 2097152, '
            '"CommandLine": "codex \x1b[31mhi\x07world"}]'
        )
        seen_cmds: list[list[str]] = []

        def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, raw_json, "")

        with mock.patch("lts_fleet.hygiene.subprocess.run", side_effect=_fake_run):
            procs, err = hygiene._enumerate_processes_windows()
        self.assertEqual(err, "")
        self.assertEqual(len(procs), 1)
        self.assertEqual(procs[0]["pid"], 42)
        self.assertNotIn("\x1b", procs[0]["cmdline"])
        self.assertNotIn("\x07", procs[0]["cmdline"])
        self.assertIn("codex", procs[0]["cmdline"])
        self.assertIn("world", procs[0]["cmdline"])
        self.assertTrue(seen_cmds and r"[\x00-\x1f]" in seen_cmds[0][-1])

        bad = subprocess.CompletedProcess(["powershell"], 0, "{not valid json", "")
        with mock.patch("lts_fleet.hygiene.subprocess.run", return_value=bad):
            procs_bad, err_bad = hygiene._enumerate_processes_windows()
        self.assertEqual(procs_bad, [])
        self.assertTrue(err_bad.startswith("win32_cim_json_error:"), err_bad)

    def test_acquire_desk_lease_503_isolated_and_cooled_down(self) -> None:
        resp_503 = (
            b"HTTP/1.1 503 Service Unavailable\r\n"
            b"Content-Type: text/plain; charset=UTF-8\r\n\r\n"
            b"error code: 1102\n503"
        )
        fake_proc = subprocess.CompletedProcess(["curl.exe"], 0, resp_503, b"")
        with (
            mock.patch.object(http_util, "_curl_bin", return_value="curl.exe"),
            mock.patch("lts_fleet.http_util.subprocess.run", return_value=fake_proc) as run_mock,
        ):
            ok1, err1, _ = http_util.acquire_desk_lease(self.cfg, self.cfg.paths.oma_root, "prob-503")
            self.assertFalse(ok1)
            self.assertEqual(err1, "http_503")
            self.assertFalse(self.cfg.paths.api_backoff_file.exists())
            anom_path = self.cfg.paths.claims_dir / dev_telemetry.DEV_ANOMALIES_NAME
            self.assertFalse(anom_path.exists())

            ok2, err2, detail2 = http_util.acquire_desk_lease(self.cfg, self.cfg.paths.oma_root, "prob-503")
            self.assertFalse(ok2)
            self.assertEqual(err2, "desk_unavailable_cached")
            self.assertIn("HTTP 503", detail2)
            self.assertEqual(run_mock.call_count, 1)

            # release_desk_lease 503 also does not poison host-wide backoff
            self.assertFalse(http_util.release_desk_lease("tok-xyz", cfg=self.cfg))
            self.assertFalse(self.cfg.paths.api_backoff_file.exists())
            self.assertFalse(anom_path.exists())

    def test_http_get_text_503_records_host_backoff_and_path(self) -> None:
        resp_503 = (
            b"HTTP/1.1 503 Service Unavailable\r\n"
            b"Content-Type: text/plain; charset=UTF-8\r\n\r\n"
            b"busy\n503"
        )
        fake_proc = subprocess.CompletedProcess(["curl.exe"], 0, resp_503, b"")
        with (
            mock.patch.object(http_util, "_curl_bin", return_value="curl.exe"),
            mock.patch("lts_fleet.http_util.subprocess.run", return_value=fake_proc),
        ):
            code, _ = http_util.http_get_text(
                "https://lefttosolve.com/api/pending?view=earliest&paths=a",
                cfg=self.cfg,
            )
        self.assertEqual(code, 503)
        self.assertTrue(self.cfg.paths.api_backoff_file.is_file())
        backoff_obj = json.loads(self.cfg.paths.api_backoff_file.read_text(encoding="utf-8"))
        self.assertIn("lefttosolve.com", backoff_obj.get("hosts", {}))
        anom_path = self.cfg.paths.claims_dir / dev_telemetry.DEV_ANOMALIES_NAME
        recs = [json.loads(ln) for ln in anom_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["kind"], "api_429_backoff")
        self.assertEqual(recs[0]["metrics"].get("path"), "/api/pending")
        self.assertNotIn("view=earliest", json.dumps(recs[0]))

    def test_clean_idle_batch_locks_respects_checkout_sync_lock(self) -> None:
        from lts_fleet import config as config_mod, lean_ops

        oma_root = self.cfg.paths.oma_root
        lock_dir = oma_root / ".oma" / "batch" / "lock"
        lock_dir.mkdir(parents=True, exist_ok=True)
        (lock_dir / "pid").write_text(
            json.dumps({"pid": 999999, "boot_id": "stale-boot-id", "proc_start": "1"}),
            encoding="utf-8",
        )
        old_ts = time.time() - 600.0
        os.utime(lock_dir / "pid", (old_ts, old_ts))
        os.utime(lock_dir, (old_ts, old_ts))

        sync_lock = lean_ops.checkout_sync_lock_path(self.cfg, oma_root)
        with config_mod.file_lock(sync_lock, timeout_sec=2.0) as held:
            self.assertTrue(held)
            self.assertEqual(config_mod.clean_idle_batch_locks(self.cfg, oma_root, stale_sec=0.0), [])
            self.assertTrue(lock_dir.exists())

        cleaned = config_mod.clean_idle_batch_locks(self.cfg, oma_root, stale_sec=0.0)
        self.assertIn(".oma/batch/lock", cleaned)
        self.assertFalse(lock_dir.exists())

    def test_index_track_upstream_statement_sparse_sha_check(self) -> None:
        import hashlib
        from lts_fleet import lean_ops

        oma_root = self.cfg.paths.oma_root
        (oma_root / ".git").mkdir(parents=True, exist_ok=True)
        stmt = oma_root / "statements" / "p-sparse.lean"
        content = b"theorem t : True := trivial\n"
        stmt.write_bytes(content)
        oid = hashlib.sha1(f"blob {len(content)}\0".encode("ascii") + content).hexdigest()

        def _make_runner(tree_oid: str, calls: list[list[str]]):
            def _run(cmd: list[str], **kwargs: object) -> mock.Mock:
                calls.append(cmd)
                if "ls-files" in cmd:
                    return mock.Mock(returncode=1, timed_out=False, stdout="", stderr="")
                if "add" in cmd and "--sparse" not in cmd:
                    return mock.Mock(
                        returncode=1,
                        timed_out=False,
                        stdout="",
                        stderr="The following paths are ignored by sparse-checkout",
                    )
                if "ls-tree" in cmd:
                    return mock.Mock(
                        returncode=0,
                        timed_out=False,
                        stdout=f"100644 blob {tree_oid}\tstatements/p-sparse.lean\n",
                        stderr="",
                    )
                if "add" in cmd and "--sparse" in cmd:
                    return mock.Mock(returncode=0, timed_out=False, stdout="", stderr="")
                raise AssertionError(f"unexpected cmd: {cmd}")
            return _run

        calls_ok: list[list[str]] = []
        with (
            mock.patch.object(self.cfg, "tool_bin", return_value="git"),
            mock.patch.object(lean_ops, "run_managed_subprocess", side_effect=_make_runner(oid, calls_ok)),
        ):
            self.assertTrue(lean_ops.index_track_upstream_statement(self.cfg, oma_root, "p-sparse"))
        self.assertIn("-c", calls_ok[0])
        self.assertIn("core.sparseCheckout=false", calls_ok[0])
        self.assertTrue(any("--sparse" in c for c in calls_ok))

        calls_bad: list[list[str]] = []
        with (
            mock.patch.object(self.cfg, "tool_bin", return_value="git"),
            mock.patch.object(lean_ops, "run_managed_subprocess", side_effect=_make_runner("0" * 40, calls_bad)),
        ):
            self.assertFalse(lean_ops.index_track_upstream_statement(self.cfg, oma_root, "p-sparse"))
        self.assertFalse(any("--sparse" in c for c in calls_bad))

    def test_cmd_mcp_windows_stdio_closes_dup_fd_cleanly(self) -> None:
        import argparse
        from lts_fleet import cli as cli_mod

        r_fd, w_fd = os.pipe()
        os.close(w_fd)
        self.addCleanup(lambda: os.close(r_fd) if not _fd_closed(r_fd) else None)

        def _fd_closed(fd: int) -> bool:
            try:
                os.fstat(fd)
                return False
            except OSError:
                return True

        fake_stdin = mock.Mock()
        fake_stdin.isatty.return_value = False
        dup_fds: list[int] = []
        dup2_calls: list[tuple[int, int]] = []
        real_dup = os.dup

        def _fake_dup(fd: int) -> int:
            new_fd = real_dup(r_fd)
            dup_fds.append(new_fd)
            return new_fd

        def _fake_dup2(src: int, dst: int) -> int:
            dup2_calls.append((src, dst))
            return dst

        def _fake_run_mcp(cfg: FleetConfig, *, stdin: object = None, role: str = "all") -> int:
            self.assertIsNotNone(stdin)
            self.assertEqual(len(dup2_calls), 1)
            self.assertEqual(dup2_calls[0][1], 0)
            return 0

        ns = argparse.Namespace(transport="stdio", role="all", token="", token_file="", host="127.0.0.1", port=8766)
        with (
            mock.patch.object(cli_mod.os, "name", "nt"),
            mock.patch.object(cli_mod.sys, "stdin", fake_stdin),
            mock.patch.object(cli_mod.sys, "__stdin__", fake_stdin),
            mock.patch.object(cli_mod.os, "dup", side_effect=_fake_dup),
            mock.patch.object(cli_mod.os, "dup2", side_effect=_fake_dup2),
            mock.patch.object(cli_mod, "run_mcp_stdio", side_effect=_fake_run_mcp),
        ):
            rc = cli_mod._cmd_mcp(self.cfg, ns)
        self.assertEqual(rc, 0)
        self.assertEqual(len(dup_fds), 1)
        self.assertTrue(_fd_closed(dup_fds[0]), "duplicated stdin fd leaked open")
        self.assertEqual(len(dup2_calls), 2)
        self.assertEqual(dup2_calls[1], (dup_fds[0], 0))

    def test_extract_root_family_buckets_freeform_community_slugs(self) -> None:
        self.assertEqual(discover.extract_root_family("am-vs-np"), "community")
        self.assertEqual(discover.extract_root_family("bonus-cryptid-bb25"), "community")
        self.assertEqual(discover.extract_root_family("atsp-subtour-factor-two"), "community")
        self.assertEqual(discover.extract_root_family("mo-12345.R1.H2"), "mo")
        self.assertEqual(discover.extract_root_family("mse-9999"), "mse")
        self.assertEqual(discover.extract_root_family("arxiv-2401.12345.R2.H1"), "arxiv")
        self.assertEqual(discover.extract_root_family("oeis-a257918-c2"), "oeis")
        self.assertEqual(discover.extract_root_family("opg-wide-partition-conjecture.R1.H4"), "opg")
        self.assertEqual(discover.extract_root_family("erdos-528.R1.H4"), "erdos")
        self.assertEqual(discover.extract_root_family("Erdos288.erdos_288.R1.H1"), "erdos")
        self.assertEqual(discover.extract_root_family("Borsuk.borsuk_conjecture.four.R1.H1"), "borsuk")

    def test_build_root_queue_sorts_compact_before_probing_and_filters_famous_slugs(self) -> None:
        oma = self.cfg.paths.oma_root
        (oma / ".git").mkdir(parents=True, exist_ok=True)
        for sid, size_pad in (
            ("achilles-register-machine-8", 4000),
            ("am-vs-np", 300),
            ("bonus-cryptid-bb25", 300),
            ("phys-fluid-sim", 300),
            ("mo-104444", 300),
            ("mo-compact-win", 320),
            ("oeis-a100001", 350),
        ):
            (oma / "statements" / f"{sid}.lean").write_text(
                f"import Mathlib\ntheorem stmt_{sid.replace('-', '_')} (n : Nat) : n + 0 = n := by sorry\n"
                + ("-- x\n" * (size_pad // 5)),
                encoding="utf-8",
            )
        probed_ids: list[str] = []

        def _fake_meta_batch(cfg, pids, **kwargs):
            probed_ids.extend(pids)
            return {pid: {"id": pid, "points": 25, "difficulty": 40} for pid in pids if pid == "mo-compact-win"}

        with (
            mock.patch.object(discover, "_sync_upstream_and_metadata"),
            mock.patch.object(discover, "_is_audit_blocked", return_value=False),
            mock.patch.object(discover.http_util, "fetch_reported_roots_batch", return_value=set()),
            mock.patch.object(discover.http_util, "fetch_problem_meta_batch", side_effect=_fake_meta_batch),
        ):
            discover.refresh_queues_coordinated(self.cfg, kinds=("root",), max_depth=3, fetch_upstream=True)
        rq = json.loads(self.cfg.paths.root_queue.read_text(encoding="utf-8"))
        ids = [it["id"] for it in rq["items"]]
        self.assertIn("am-vs-np", ids)
        self.assertIn("bonus-cryptid-bb25", ids)
        self.assertIn("phys-fluid-sim", ids)
        self.assertIn("mo-104444", ids)  # unscoped root queue no longer uses hardcoded NON_MATH_KEYWORDS
        self.assertIn("mo-compact-win", ids)
        self.assertLess(ids.index("mo-compact-win"), ids.index("achilles-register-machine-8"))
        self.assertIn("mo-compact-win", probed_ids[:2])

    def test_build_tree_queue_depth3_no_empty_targets_and_h4_penalty(self) -> None:
        oma = self.cfg.paths.oma_root
        (oma / "proofs").mkdir(parents=True, exist_ok=True)
        # Depth-3 untouched gem (should be included by default max_depth=3!)
        (oma / "reductions" / "oeis-d3.R1.H1.R1.H1.R1.lean").write_text(
            "def H1 : Prop := ∃ n ≤ 10, n = 3\ndef H2 : Prop := True\n",
            encoding="utf-8",
        )
        # Already-complete reduction (open_hs == [] must NOT enter queue!)
        (oma / "reductions" / "done-red.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\n",
            encoding="utf-8",
        )
        (oma / "proofs" / "done-red.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        (oma / "proofs" / "done-red.R1.H2.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        # Community 3/4 done leaving lone non-urgent H4 tail (should score below urgent fast-win!)
        (oma / "reductions" / "comm-h4.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\ndef H3 : Prop := True\ndef H4 : Prop := ∀ n : Nat, n = n\n",
            encoding="utf-8",
        )
        for h in ("H1", "H2", "H3"):
            (oma / "proofs" / f"comm-h4.R1.{h}.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        # Urgent fast-win leaf (NOT_NONEMPTY)
        (oma / "reductions" / "urg-gem.R1.lean").write_text(
            "def H1 : Prop := ¬ Nonempty (Fin 0)\ndef H2 : Prop := ∀ n : Nat, n = n\n",
            encoding="utf-8",
        )
        discover.refresh_queues_coordinated(self.cfg, kinds=("tree",), max_depth=3, fetch_upstream=False)
        tq = json.loads(self.cfg.paths.tree_queue.read_text(encoding="utf-8"))
        by_rid = {it["rid"]: it for it in tq["items"]}
        self.assertIn("oeis-d3.R1.H1.R1.H1.R1", by_rid)
        self.assertNotIn("done-red.R1", by_rid)
        self.assertTrue(all(bool(it.get("targets")) for it in tq["items"]))
        self.assertGreater(by_rid["urg-gem.R1"]["tractability_score"], by_rid["comm-h4.R1"]["tractability_score"])

    def test_strategy_cli_mcp_and_dynamic_steering(self) -> None:
        from lts_fleet.mcp_server import FleetMcpDispatcher

        # Seed queue with two families: mo and arxiv
        self.cfg.paths.tree_queue.write_text(
            json.dumps(
                {
                    "items": [
                        {
                            "rid": "arxiv-1.R1",
                            "root": "arxiv-1",
                            "root_family": "arxiv",
                            "tier": "P3_untouched_gems",
                            "depth": 1,
                            "total_h": 2,
                            "open_hs": ["H1"],
                            "targets": ["arxiv-1.R1.H1"],
                            "tractability_score": 80.0,
                        },
                        {
                            "rid": "mo-1.R1",
                            "root": "mo-1",
                            "root_family": "mo",
                            "tier": "P3_untouched_gems",
                            "depth": 1,
                            "total_h": 2,
                            "open_hs": ["H1"],
                            "targets": ["mo-1.R1.H1"],
                            "tractability_score": 50.0,
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        # CLI set boosts mo, suppresses arxiv
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(
                [
                    "--config",
                    str(self.cfg.config_path),
                    "overseer",
                    "strategy",
                    "set",
                    "--boost-families",
                    "mo",
                    "--suppress-families",
                    "arxiv",
                    "--worker-override",
                    "a:tree:mo",
                    "--rationale",
                    "mo converting",
                    "--json",
                ]
            )
        self.assertEqual(rc, 0)
        saved = json.loads(buf.getvalue())
        self.assertEqual(saved["boost_families"], ["mo"])
        self.assertEqual(saved["suppress_families"], ["arxiv"])

        cands = discover.next_targets(self.cfg, worker="a", mode="tree", live_pending_check=False, unsharded=True)
        self.assertEqual([c["target"] for c in cands[:2]], ["mo-1.R1.H1", "arxiv-1.R1.H1"])

        # CLI show + reset
        buf_show = io.StringIO()
        with redirect_stdout(buf_show):
            self.assertEqual(cli_main(["--config", str(self.cfg.config_path), "overseer", "strategy", "show", "--json"]), 0)
        self.assertEqual(json.loads(buf_show.getvalue())["boost_families"], ["mo"])

        buf_reset = io.StringIO()
        with redirect_stdout(buf_reset):
            self.assertEqual(cli_main(["--config", str(self.cfg.config_path), "overseer", "strategy", "reset", "--json"]), 0)
        self.assertEqual(json.loads(buf_reset.getvalue())["boost_families"], [])

        # MCP RBAC: solver denied strategy_set, overseer allowed
        solver_disp = FleetMcpDispatcher(self.cfg, role="solver")
        ov_disp = FleetMcpDispatcher(self.cfg, role="overseer")
        solver_resp = solver_disp.handle_payload(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fleet_overseer_strategy_set", "arguments": {"include_rescues": False}}}
        )
        self.assertTrue((solver_resp or {}).get("result", {}).get("isError"), solver_resp)
        self.assertIn("not permitted", json.dumps(solver_resp))
        self.assertTrue(discover.load_fleet_strategy(self.cfg)["include_rescues"])
        ov_resp = ov_disp.handle_payload(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fleet_overseer_strategy_set", "arguments": {"boost_families": ["erdos"], "rationale": "hot"}}}
        )
        self.assertIn("result", ov_resp or {})
        self.assertEqual(discover.load_fleet_strategy(self.cfg)["boost_families"], ["erdos"])

    def test_overseer_audit_conversion_telemetry_and_collapse_flag(self) -> None:
        from lts_fleet import events as ev_mod, overseer

        for i in range(14):
            ev_mod.log_event(self.cfg, "a", "claim", problem=f"oeis-a{i}.R1.H4")
        ev_mod.log_event(self.cfg, "a", "handoff", problem="oeis-a0.R1.H4")
        ev_mod.log_event(self.cfg, "a", "rescue_created", problem="oeis-a1.R1.H4")
        ev_mod.log_event(self.cfg, "a", "rescue_hydrate", problem="oeis-a1.R1.H4")
        report = overseer.run_audit(self.cfg, read_only=True)
        conv6 = report["conversion"]["6h"]
        self.assertEqual(conv6["claims"], 14)
        self.assertEqual(conv6["solves"], 0)
        self.assertEqual(conv6["rescues"], {"created": 1, "hydrated": 1, "solves": 0})
        self.assertTrue(any(f.startswith("LOW_CONVERSION_COLLAPSE") for f in report["fleet_flags"]), report["fleet_flags"])

    def test_lazy_fetch_stratified_p0_first_and_probe_cap(self) -> None:
        oma = self.cfg.paths.oma_root
        (oma / ".git").mkdir(parents=True, exist_ok=True)
        reds = ["my-p0.R1"]
        for i in range(100):
            reds.append(f"mo-d1-{i}.R1")
            reds.append(f"mse-d2-{i}.R1.H1.R1")
            reds.append(f"erdos-d3-{i}.R1.H1.R1.H1.R1")
            reds.append(f"arxiv-d3-{i}.R1.H1.R1.H1.R1")
        fetched: list[str] = []

        def _fake_ok(url: str, dst: Path, **kwargs: object) -> bool:
            stem = dst.stem
            fetched.append(stem)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text("def H1 : Prop := True\ndef H2 : Prop := True\n", encoding="utf-8")
            return True

        with mock.patch.object(discover, "download_file", side_effect=_fake_ok):
            discover._collect_closure_and_reduction_index(
                self.cfg,
                reds,
                max_depth=3,
                base_solved={"my-p0.R1.H1"},
                local_red_scan={},
                allow_lazy_fetch=True,
                parse_all_shallow=True,
                ours_done={"my-p0.R1.H1"},
            )
        self.assertEqual(fetched[0], "my-p0.R1")
        self.assertEqual(len(fetched), discover._LAZY_FETCH_MAX_ATTEMPTS)
        d3_count = sum(1 for r in fetched if discover.reduction_depth(r) == 3)
        d2_count = sum(1 for r in fetched if discover.reduction_depth(r) == 2)
        d1_count = sum(1 for r in fetched if discover.reduction_depth(r) == 1)
        self.assertGreaterEqual(d3_count, 40)
        self.assertGreaterEqual(d2_count, 30)
        self.assertGreaterEqual(d1_count, 15)
        fams = {discover.extract_root_family(r) for r in fetched[1:10]}
        self.assertGreaterEqual(len(fams), 2)

        # Probe-first failure cap stops after 3 consecutive failures
        fail_calls = 0

        def _fake_fail(url: str, dst: Path, **kwargs: object) -> bool:
            nonlocal fail_calls
            fail_calls += 1
            return False

        neg_cache_p = discover._neg_fetch_cache_path(self.cfg)
        neg_cache_p.unlink(missing_ok=True)
        with mock.patch.object(discover, "download_file", side_effect=_fake_fail):
            discover._collect_closure_and_reduction_index(
                self.cfg,
                [f"fail-{i}.R1" for i in range(50)],
                max_depth=3,
                base_solved=set(),
                local_red_scan={},
                allow_lazy_fetch=True,
                parse_all_shallow=True,
            )
        self.assertEqual(fail_calls, 3)

    def test_tree_queue_verified_first_and_empty_targets_last(self) -> None:
        oma = self.cfg.paths.oma_root
        red_d3 = oma / "reductions" / "oeis-ver-d3.R1.H1.R1.H1.R1.lean"
        red_d3.write_text("def H1 : Prop := ∃ n ≤ 5, n = 2\ndef H2 : Prop := True\n", encoding="utf-8")
        scan = {"oeis-ver-d3.R1.H1.R1.H1.R1": (red_d3, red_d3.stat().st_size)}
        bodies = {"oeis-ver-d3.R1.H1.R1.H1.R1": {"H1": "∃ n ≤ 5, n = 2", "H2": "True"}}
        discover._build_tree_queue(
            self.cfg,
            3,
            ["oeis-ver-d3.R1.H1.R1.H1.R1", "unver-empty.R1", "unver-nonempty.R1"],
            {"unver-empty.R1.H1", "unver-empty.R1.H2"},
            set(),
            bodies,
            {"oeis-ver-d3.R1.H1.R1.H1.R1"},
            scan,
            {},
            {},
            set(),
            set(),
            {},
            {},
            {"unver-empty.R1.H1"},
            ({}, {}),
            {},
            set(),
            {},
        )
        tq = json.loads(self.cfg.paths.tree_queue.read_text(encoding="utf-8"))
        rids = [it["rid"] for it in tq["items"]]
        self.assertEqual(rids, ["oeis-ver-d3.R1.H1.R1.H1.R1", "unver-nonempty.R1", "unver-empty.R1"])
        self.assertTrue(tq["items"][0]["hs_verified"])
        self.assertTrue(bool(tq["items"][0]["targets"]))
        self.assertEqual(tq["items"][-1]["targets"], [])

    def test_root_queue_sparse_lazy_fetch_and_family_separation(self) -> None:
        oma = self.cfg.paths.oma_root
        (oma / ".git").mkdir(parents=True, exist_ok=True)
        stmt_dir = oma / "statements"
        if stmt_dir.exists():
            import shutil

            shutil.rmtree(stmt_dir)
        all_stmts = {
            "achilles-register-machine-8",
            "mo-good-1",
            "mse-good-1",
            "arxiv-2401.0001",
            "oeis-open-conj-drop",
            "erdos-good-1",
            "opg-good-1",
        }
        downloaded: list[str] = []

        def _fake_stmt_dl(url: str, dst: Path, **kwargs: object) -> bool:
            pid = dst.stem
            downloaded.append(pid)
            dst.parent.mkdir(parents=True, exist_ok=True)
            if pid == "oeis-open-conj-drop":
                txt = "/- Goldbach conjecture: still an open problem -/\ntheorem s : True := by sorry\n" + ("-- p\n" * 60)
            else:
                txt = "import Mathlib\ntheorem s (n : Nat) : ∃ k ≤ 10, k = n := by sorry\n" + ("-- p\n" * 60)
            dst.write_text(txt, encoding="utf-8")
            return True

        probed_meta: list[str] = []

        def _fake_meta_batch(cfg, pids, **kwargs):
            probed_meta.extend(pids)
            return {pid: {"id": pid, "points": 20, "difficulty": 45} for pid in pids if pid in ("mo-good-1", "mse-good-1")}

        with (
            mock.patch.object(discover, "download_file", side_effect=_fake_stmt_dl),
            mock.patch.object(discover, "_is_audit_blocked", return_value=False),
            mock.patch.object(discover.http_util, "fetch_reported_roots_batch", return_value=set()),
            mock.patch.object(discover.http_util, "fetch_problem_meta_batch", side_effect=_fake_meta_batch),
        ):
            discover._build_root_queue(
                self.cfg,
                all_stmts,
                set(),
                {},
                {},
                set(),
                set(),
                {},
                {},
                set(),
                ({}, {}),
                {},
                {},
                allow_live_probes=True,
            )
        rq = json.loads(self.cfg.paths.root_queue.read_text(encoding="utf-8"))
        ids = [it["id"] for it in rq["items"]]
        self.assertIn("oeis-open-conj-drop", ids)
        self.assertIn("mo-good-1", downloaded)
        self.assertIn("mse-good-1", downloaded)
        by_id = {it["id"]: it for it in rq["items"]}
        self.assertIsNotNone(by_id["mo-good-1"]["file_size"])
        self.assertIsNotNone(by_id["mse-good-1"]["file_size"])
        self.assertGreaterEqual(len({discover.extract_root_family(p) for p in probed_meta}), 3)
        self.assertIn("achilles-register-machine-8", ids)
        self.assertLess(ids.index("mo-good-1"), ids.index("achilles-register-machine-8"))

    def test_detect_quota_hit_ignores_prompt_prose_and_account_switch_errors(self) -> None:
        from lts_fleet.harnesses.dispatch import detect_quota_hit

        prompt_log = (
            "5. **Preemptive Failure-Mode Triage:** Catch upstream rate limits and quota limit issues.\n"
            + ("normal tool output line\n" * 800)
            + "exec done\n"
        )
        self.assertEqual(detect_quota_hit(1, prompt_log), "")
        self.assertEqual(detect_quota_hit(1, '5. **Check:** upstream rate limits\nError exiting cleanly\n'), "")
        self.assertEqual(detect_quota_hit(1, '{"rate_limits": {"remaining": 100}}\n'), "")
        self.assertEqual(detect_quota_hit(1, "HTTP 401 Unauthorized: session expired, please log in\n"), "")
        self.assertEqual(detect_quota_hit(1, "Error: account switched while running; re-authenticate\n"), "")
        self.assertEqual(detect_quota_hit(0, "Error: 429 rate limit quota exceeded\n"), "")

        for real_err in (
            "Error: 429 rate limit quota exceeded",
            "HTTP 429 Too Many Requests",
            "insufficient_quota",
            "You've hit your usage limit",
            "credit balance is too low",
            "rate limit exceeded",
        ):
            res = detect_quota_hit(1, real_err)
            self.assertTrue(res.startswith("quota_hit:"), f"expected quota_hit for {real_err!r}, got {res!r}")

    def test_resolve_rescue_bundle_non_worker_does_not_create_heartbeat(self) -> None:
        from lts_fleet import rescue

        lean_src = self.cfg.paths.root / "tmp_rescue.lean"
        lean_src.write_text("theorem t : True := by sorry\n", encoding="utf-8")
        rescue.create_rescue_bundle(
            self.cfg,
            "a",
            "mo-nonworker-hb",
            lean_src,
            reason="test",
            force=True,
        )
        self.assertTrue(rescue.resolve_rescue_bundle(self.cfg, "mo-nonworker-hb", status="abandoned", worker="overhaul"))
        self.assertFalse((self.cfg.paths.heartbeats_dir / "overhaul.json").exists())

    def test_dispatch_popen_detached_uses_breakaway_with_fallback(self) -> None:
        import errno
        import subprocess
        from lts_fleet.harnesses import dispatch as dispatch_mod

        base_flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200) | getattr(
            subprocess, "CREATE_NO_WINDOW", 0x08000000
        )
        breakaway_flag = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)

        seen_flags: list[int] = []
        sentinel = object()

        def _fake_popen_ok(cmd: list[str], **kwargs: object) -> object:
            seen_flags.append(int(kwargs.get("creationflags", 0)))  # type: ignore[arg-type]
            return sentinel

        with (
            mock.patch.object(dispatch_mod.sys, "platform", "win32"),
            mock.patch.object(dispatch_mod.subprocess, "Popen", side_effect=_fake_popen_ok),
        ):
            self.assertIs(dispatch_mod._popen_detached(["echo", "ok"], {}), sentinel)
        self.assertEqual(seen_flags, [base_flags | breakaway_flag])

        retry_flags: list[int] = []

        def _fake_popen_retry(cmd: list[str], **kwargs: object) -> object:
            retry_flags.append(int(kwargs.get("creationflags", 0)))  # type: ignore[arg-type]
            if len(retry_flags) == 1:
                raise PermissionError(errno.EACCES, "Access is denied")
            return sentinel

        with (
            mock.patch.object(dispatch_mod.sys, "platform", "win32"),
            mock.patch.object(dispatch_mod.subprocess, "Popen", side_effect=_fake_popen_retry),
        ):
            self.assertIs(dispatch_mod._popen_detached(["echo", "ok"], {}), sentinel)
        self.assertEqual(retry_flags, [base_flags | breakaway_flag, base_flags])

    def test_overseer_milestone_stall_excludes_stopped_paused_and_restarted_time(self) -> None:
        from datetime import datetime, timezone
        from lts_fleet import events as ev_mod, overseer
        from lts_fleet.resources import HostSnapshot

        host = HostSnapshot("win32", 8, 32.0, 24.0, 8.0, 25.0)
        now = time.time()

        def _iso(ts: float) -> str:
            return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        def _fake_pool_status(running: bool, started_ts: float) -> dict[str, object]:
            return {
                "pools": [
                    {
                        "name": "default",
                        "mode": "cli_dispatch",
                        "workers": [
                            {
                                "worker": "a",
                                "running": running,
                                "started_at": _iso(started_ts) if running else "",
                            }
                        ],
                    }
                ]
            }

        def _seed_stale_state(*, active_sec: float = 7500.0, was_halted: bool = False, was_running: bool = True, last_started: float = 0.0) -> None:
            st_p = self.cfg.paths.overseer_state_file
            st_p.parent.mkdir(parents=True, exist_ok=True)
            st_p.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "last_tick_epoch": now - 60.0,
                        "was_halted": was_halted,
                        "fleet_active_seconds_since_solve": active_sec,
                        "last_verified_total": 0,
                        "workers": {
                            "a": {
                                "active_seconds_since_solve": active_sec,
                                "was_cooling_down": False,
                                "was_running": was_running,
                                "last_session_started_epoch": last_started,
                                "last_verified_total": 0,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

        # 1. Stopped CLI worker resets to 0.0 and emits no MILESTONE_STALL or IDLE_OR_STALLED
        _seed_stale_state(active_sec=7500.0, was_running=True)
        with mock.patch("lts_fleet.harnesses.dispatch.pool_runtime_status", return_value=_fake_pool_status(False, 0.0)):
            rep1 = overseer.run_audit(self.cfg, host=host, read_only=False)
        w1 = next(w for w in rep1["workers"] if w["worker"] == "a")
        self.assertEqual(w1["active_seconds_since_solve"], 0.0)
        self.assertFalse(any(f.startswith(("MILESTONE_STALL", "IDLE_OR_STALLED")) for f in w1["flags"]), w1["flags"])

        # 2. Freshly started CLI worker (8m ago) with stale 7500s & 4h heartbeat clamps to <= 490s
        hb_p = self.cfg.paths.heartbeats_dir / "a.json"
        hb_p.parent.mkdir(parents=True, exist_ok=True)
        hb_p.write_text(json.dumps({"worker": "a", "ts_epoch": now - 14400.0, "kind": "old"}), encoding="utf-8")
        _seed_stale_state(active_sec=7500.0, was_running=True, last_started=0.0)
        with mock.patch("lts_fleet.harnesses.dispatch.pool_runtime_status", return_value=_fake_pool_status(True, now - 480.0)):
            rep2 = overseer.run_audit(self.cfg, host=host, read_only=False)
        w2 = next(w for w in rep2["workers"] if w["worker"] == "a")
        self.assertLessEqual(float(w2["active_seconds_since_solve"]), 490.0)
        self.assertFalse(any(f.startswith(("MILESTONE_STALL", "IDLE_OR_STALLED")) for f in w2["flags"]), w2["flags"])

        # 3. Worker resuming 5m ago with stale pre-pause 7500s clamps to <= 310s
        ev_mod.log_event(self.cfg, "fleet", "resume", touch_hb=False, ts_epoch=now - 300.0, ts=_iso(now - 300.0))
        _seed_stale_state(active_sec=7500.0, was_halted=True, was_running=True, last_started=now - 7200.0)
        with mock.patch("lts_fleet.harnesses.dispatch.pool_runtime_status", return_value=_fake_pool_status(True, now - 7200.0)):
            rep3 = overseer.run_audit(self.cfg, host=host, read_only=False)
        w3 = next(w for w in rep3["workers"] if w["worker"] == "a")
        self.assertLessEqual(float(w3["active_seconds_since_solve"]), 310.0)
        self.assertFalse(any(f.startswith("MILESTONE_STALL") for f in w3["flags"]), w3["flags"])

        # 4. Continuously running CLI worker (started 120m ago, no recent resume, 6000s active) DOES emit MILESTONE_STALL
        self.cfg.paths.events_file.unlink(missing_ok=True)
        _seed_stale_state(active_sec=6000.0, was_halted=False, was_running=True, last_started=now - 7200.0)
        with mock.patch("lts_fleet.harnesses.dispatch.pool_runtime_status", return_value=_fake_pool_status(True, now - 7200.0)):
            rep4 = overseer.run_audit(self.cfg, host=host, read_only=False)
        w4 = next(w for w in rep4["workers"] if w["worker"] == "a")
        self.assertTrue(any(f.startswith("MILESTONE_STALL") for f in w4["flags"]), w4["flags"])

    def test_stage_files_excluded_from_meta_work_ratio_and_unread_inbox_ids_emitted(self) -> None:
        from lts_fleet import events as ev_mod, overseer
        from lts_fleet.resources import HostSnapshot

        scratch = self.cfg.paths.worker_base("a") / "scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        for i in range(6):
            (scratch / f"prob_{i}.brief.txt").write_text("brief", encoding="utf-8")
            (scratch / f"prob_{i}.skeleton.txt").write_text("skeleton", encoding="utf-8")
        ev_mod.post_inbox_message(self.cfg, "a", "check your proof", severity="warn", sender="overseer")
        host = HostSnapshot("win32", 8, 32.0, 24.0, 8.0, 25.0)
        rep = overseer.run_audit(self.cfg, host=host, read_only=True)
        wa = next(w for w in rep["workers"] if w["worker"] == "a")
        self.assertFalse(any(f.startswith("META_WORK_RATIO") for f in wa["flags"]), wa["flags"])
        self.assertEqual(wa["unread_inbox"], 1)
        self.assertEqual(len(wa["unread_inbox_ids"]), 1)
        self.assertTrue(bool(wa["unread_inbox_ids"][0]))

    def test_hygiene_auto_restarts_dead_partial_and_stale_cli_solvers_with_guards(self) -> None:
        from lts_fleet import hygiene
        from lts_fleet.harnesses import dispatch as dispatch_mod

        clean_log = self.cfg.paths.root / "solver_e_clean.log"
        clean_log.write_text("Worker e stopped cleanly.\n", encoding="utf-8")
        quota_log = self.cfg.paths.root / "solver_e_quota.log"
        quota_log.write_text("HTTP 429 Too Many Requests\n", encoding="utf-8")
        crash_rec = self.cfg.paths.daemons_dir / "pool_default_e.json"
        crash_rec.parent.mkdir(parents=True, exist_ok=True)
        crash_rec.write_text(
            json.dumps({"pool": "default", "worker": "e", "pid": 999999, "exit_code": 1}),
            encoding="utf-8",
        )

        def _make_rt(
            e_running: bool,
            *,
            a_running: bool = True,
            e_stale: bool = False,
            log_p: Path = clean_log,
            rec_p: Path | None = None,
        ) -> dict[str, object]:
            e_entry: dict[str, object] = {
                "worker": "e",
                "running": e_running,
                "cooling_down": False,
                "stale": e_stale,
                "log_path": str(log_p),
            }
            if rec_p is not None:
                e_entry["record_path"] = str(rec_p)
            return {
                "pools": [
                    {
                        "name": "default",
                        "harness": "codex",
                        "paused": False,
                        "cooling_down": False,
                        "binary_available": True,
                        "running_count": int(a_running) + int(e_running),
                        "workers": [
                            {"worker": "a", "running": a_running, "cooling_down": False, "stale": False, "log_path": str(clean_log)},
                            e_entry,
                        ],
                    }
                ]
            }

        ov_idle = {"overseers": []}
        # 1a. Partial pool where worker e stopped cleanly (e_stale=False, no crash record) -> do NOT auto-restart
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=_make_rt(False, a_running=True, e_stale=False, rec_p=None)),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value=ov_idle),
            mock.patch.object(dispatch_mod, "start_pool_workers", return_value={"ok": True, "workers": [{"worker": "e", "status": "started"}]}) as m_start_clean,
            mock.patch.object(dispatch_mod, "enforce_quota_policy") as m_quota_clean,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_start_clean.assert_not_called()
        m_quota_clean.assert_not_called()

        # 1b. Genuinely crashed/stale worker (e_stale=True, exit_code=1 in pool record) -> auto-restart worker e
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=_make_rt(False, a_running=True, e_stale=True, rec_p=crash_rec)),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value=ov_idle),
            mock.patch.object(dispatch_mod, "start_pool_workers", return_value={"ok": True, "workers": [{"worker": "e", "status": "started"}]}) as m_start,
            mock.patch.object(dispatch_mod, "enforce_quota_policy") as m_quota,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_start.assert_called_once_with(self.cfg, "default", workers={"e"})
        m_quota.assert_not_called()
        ev_txt = self.cfg.paths.events_file.read_text(encoding="utf-8")
        self.assertIn("worker_auto_restarted", ev_txt)

        # 2. Intentionally stopped pool (0 running, no stale, no expired cooldown) -> do NOT restart
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=_make_rt(False, a_running=False, e_stale=False)),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value=ov_idle),
            mock.patch.object(dispatch_mod, "start_pool_workers") as m_start2,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_start2.assert_not_called()

        # 3. Real HTTP 429 in dead worker log -> enforce_quota_policy instead of blind restart
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=_make_rt(False, a_running=True, e_stale=True, log_p=quota_log, rec_p=crash_rec)),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value=ov_idle),
            mock.patch.object(dispatch_mod, "start_pool_workers") as m_start3,
            mock.patch.object(dispatch_mod, "enforce_quota_policy", return_value={"ok": True}) as m_quota3,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_start3.assert_not_called()
        m_quota3.assert_called_once()

        # 4. Crash-loop breaker: 3 restarts in 10m -> stops restarting and records worker_crash_loop anomaly
        hyg_st_path = self.cfg.paths.claims_dir / ".hygiene_state.json"
        now_ts = time.time()
        hyg_st = json.loads(hyg_st_path.read_text(encoding="utf-8")) if hyg_st_path.is_file() else {}
        hyg_st["worker_auto_restarts"] = {"default:e": [now_ts - 300.0, now_ts - 180.0, now_ts - 60.0]}
        hyg_st_path.write_text(json.dumps(hyg_st), encoding="utf-8")
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=_make_rt(False, a_running=True, e_stale=True, log_p=clean_log, rec_p=crash_rec)),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value=ov_idle),
            mock.patch.object(dispatch_mod, "start_pool_workers") as m_start4,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_start4.assert_not_called()
        anom_path = self.cfg.paths.claims_dir / dev_telemetry.DEV_ANOMALIES_NAME
        self.assertTrue(anom_path.is_file())
        self.assertIn("worker_crash_loop", anom_path.read_text(encoding="utf-8"))

    def test_hygiene_auto_recycles_hung_cli_worker_and_dispatch_worker_filter(self) -> None:
        from datetime import datetime, timezone
        from lts_fleet import hygiene
        from lts_fleet.harnesses import dispatch as dispatch_mod

        # 1. stop_pool_workers(..., workers={"a"}) targets only worker "a" and skips "b"
        daemons_dir = self.cfg.paths.daemons_dir
        daemons_dir.mkdir(parents=True, exist_ok=True)
        rec_a = daemons_dir / "pool_default_a.json"
        rec_b = daemons_dir / "pool_default_b.json"
        rec_a.write_text(json.dumps({"pool": "default", "worker": "a", "pid": 999991}), encoding="utf-8")
        rec_b.write_text(json.dumps({"pool": "default", "worker": "b", "pid": 999992}), encoding="utf-8")
        with mock.patch.object(dispatch_mod, "_classify_stop_record", return_value=("stale", 999991, "dead")):
            sres = dispatch_mod.stop_pool_workers(self.cfg, "default", workers={"a"}, timeout_sec=1.0)
        self.assertTrue(sres["ok"])
        self.assertEqual([w["worker"] for w in sres["workers"]], ["a"])
        self.assertFalse(rec_a.exists())
        self.assertTrue(rec_b.exists())
        rec_b.unlink(missing_ok=True)

        # 2. _worker_hung_silent_sec uses 10m threshold (600s) and requires ALL signals stale >= 10m
        self.assertEqual(hygiene._HUNG_WORKER_RECYCLE_SEC, 600.0)
        now = time.time()
        old_iso = datetime.fromtimestamp(now - 3600.0, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        fresh_iso = datetime.fromtimestamp(now - 300.0, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        log_old = self.cfg.paths.root / "hung_a.log"
        log_old.write_text("silence\n", encoding="utf-8")
        os.utime(log_old, (now - 660.0, now - 660.0))
        log_7m = self.cfg.paths.root / "silent_7m.log"
        log_7m.write_text("thinking\n", encoding="utf-8")
        os.utime(log_7m, (now - 420.0, now - 420.0))
        log_fresh = self.cfg.paths.root / "fresh_b.log"
        log_fresh.write_text("active\n", encoding="utf-8")

        hb_dir = self.cfg.paths.heartbeats_dir
        hb_dir.mkdir(parents=True, exist_ok=True)
        hb_a = hb_dir / "a.json"
        hb_a.write_text("{}", encoding="utf-8")
        os.utime(hb_a, (now - 660.0, now - 660.0))

        we_hung = {"worker": "a", "running": True, "cooling_down": False, "started_at": old_iso, "log_path": str(log_old)}
        self.assertIsNotNone(hygiene._worker_hung_silent_sec(self.cfg, we_hung, now=now, active_slot_workers=set(), locks_by_worker={}))
        self.assertIsNone(hygiene._worker_hung_silent_sec(self.cfg, {**we_hung, "log_path": str(log_7m)}, now=now, active_slot_workers=set(), locks_by_worker={}))
        self.assertIsNone(hygiene._worker_hung_silent_sec(self.cfg, we_hung, now=now, active_slot_workers={"a"}, locks_by_worker={}))
        self.assertIsNone(hygiene._worker_hung_silent_sec(self.cfg, {**we_hung, "started_at": fresh_iso}, now=now, active_slot_workers=set(), locks_by_worker={}))
        self.assertIsNone(hygiene._worker_hung_silent_sec(self.cfg, {**we_hung, "log_path": str(log_fresh)}, now=now, active_slot_workers=set(), locks_by_worker={}))
        self.assertIsNone(hygiene._worker_hung_silent_sec(self.cfg, we_hung, now=now, active_slot_workers=set(), locks_by_worker={"a": [{"heartbeat_age_min": 5.0, "age_min": 40.0}]}))
        os.utime(hb_a, (now - 60.0, now - 60.0))
        self.assertIsNone(hygiene._worker_hung_silent_sec(self.cfg, we_hung, now=now, active_slot_workers=set(), locks_by_worker={}))
        os.utime(hb_a, (now - 660.0, now - 660.0))

        # 3. run_hygiene_tick stops and restarts ONLY hung worker "a", leaving fresh worker "b" untouched
        rt_payload = {
            "pools": [
                {
                    "name": "default",
                    "harness": "codex",
                    "paused": False,
                    "cooling_down": False,
                    "binary_available": True,
                    "running_count": 2,
                    "workers": [
                        we_hung,
                        {"worker": "b", "running": True, "cooling_down": False, "started_at": old_iso, "log_path": str(log_fresh)},
                    ],
                }
            ]
        }
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt_payload),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value={"overseers": []}),
            mock.patch.object(dispatch_mod, "stop_pool_workers", return_value={"ok": True, "stopped_count": 1, "workers": [{"worker": "a", "status": "stopped"}]}) as m_stop,
            mock.patch.object(dispatch_mod, "start_pool_workers", return_value={"ok": True, "workers": [{"worker": "a", "status": "started"}]}) as m_start,
        ):
            snap = hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_stop.assert_called_once_with(self.cfg, "default", workers={"a"}, timeout_sec=5.0)
        m_start.assert_called_once_with(self.cfg, "default", workers={"a"})
        self.assertEqual(snap["hygiene"].get("auto_recycled_hung_workers"), ["a"])
        self.assertIn("worker_auto_recycled_hung", self.cfg.paths.events_file.read_text(encoding="utf-8"))

        # 4. Breaker: 3 restarts in 10m blocks another recycle
        hyg_st_path = self.cfg.paths.claims_dir / ".hygiene_state.json"
        hyg_st = json.loads(hyg_st_path.read_text(encoding="utf-8")) if hyg_st_path.is_file() else {}
        hyg_st["worker_auto_restarts"] = {"default:a": [now - 300.0, now - 180.0, now - 60.0]}
        hyg_st_path.write_text(json.dumps(hyg_st), encoding="utf-8")
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt_payload),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value={"overseers": []}),
            mock.patch.object(dispatch_mod, "stop_pool_workers") as m_stop2,
            mock.patch.object(dispatch_mod, "start_pool_workers") as m_start2,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_stop2.assert_not_called()
        m_start2.assert_not_called()

    def test_hygiene_crash_loop_backoff_auto_rescue_and_healthy_reset(self) -> None:
        from lts_fleet import hygiene
        from lts_fleet.harnesses import dispatch as dispatch_mod

        clean_log = self.cfg.paths.root / "clean_rescue.log"
        clean_log.write_text("idle\n", encoding="utf-8")
        now_ts = time.time()
        hyg_st_path = self.cfg.paths.claims_dir / ".hygiene_state.json"
        hyg_st_path.parent.mkdir(parents=True, exist_ok=True)
        hyg_st_path.write_text(
            json.dumps(
                {
                    "worker_auto_restarts": {
                        "default:e": [now_ts - 300.0, now_ts - 200.0, now_ts - 125.0],
                        "default:a": [now_ts - 500.0, now_ts - 400.0, now_ts - 310.0],
                        "default:b": [now_ts - 300.0, now_ts - 200.0, now_ts - 130.0],
                    }
                }
            ),
            encoding="utf-8",
        )
        rt = {
            "pools": [
                {
                    "name": "default",
                    "harness": "codex",
                    "paused": False,
                    "cooling_down": False,
                    "binary_available": True,
                    "running_count": 1,
                    "workers": [
                        {"worker": "a", "running": True, "cooling_down": False, "log_path": str(clean_log)},
                        {"worker": "b", "running": True, "cooling_down": False, "log_path": str(clean_log)},
                        {"worker": "e", "running": False, "cooling_down": False, "stale": True, "log_path": str(clean_log)},
                    ],
                }
            ]
        }
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value={"overseers": []}),
            mock.patch.object(
                dispatch_mod,
                "start_pool_workers",
                return_value={"ok": True, "workers": [{"worker": "e", "status": "started"}]},
            ) as m_start,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_start.assert_called_once_with(self.cfg, "default", workers={"e"})
        persisted = json.loads(hyg_st_path.read_text(encoding="utf-8"))
        self.assertNotIn("default:a", persisted.get("worker_auto_restarts", {}))
        self.assertIn("default:b", persisted.get("worker_auto_restarts", {}))

    def test_hygiene_remote_compile_blackout_trips_and_recovers(self) -> None:
        from types import SimpleNamespace
        from lts_fleet import backend as backend_mod
        from lts_fleet import hygiene

        self.cfg.data["backend"] = {"provider": "ssh", "fallback_local": False, "nodes": []}
        self.cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        now_ts = time.time()
        ev_lines = [
            json.dumps({"ts_epoch": now_ts - (60 - i), "kind": "compile", "worker": "a", "rc": 75})
            for i in range(6)
        ]
        self.cfg.paths.events_file.write_text("\n".join(ev_lines) + "\n", encoding="utf-8")
        res = hygiene._check_remote_compile_blackout(self.cfg, now=now_ts)
        self.assertEqual(res, "tripped")
        flag_p = self.cfg.paths.blocked_external_flag
        self.assertTrue(flag_p.is_file())
        self.assertTrue(flag_p.read_text(encoding="utf-8").startswith(hygiene._AUTO_COMPILE_BLACKOUT_PREFIX))

        os.utime(flag_p, (now_ts - 200.0, now_ts - 200.0))
        fake_be = mock.Mock()
        fake_be.health_check.return_value = SimpleNamespace(ok=True)
        with (
            mock.patch.object(backend_mod, "load_backend", return_value=fake_be),
            mock.patch("lts_fleet.harnesses.dispatch.wake_harness_overseer"),
        ):
            res2 = hygiene._check_remote_compile_blackout(self.cfg, now=now_ts)
        self.assertEqual(res2, "cleared")
        self.assertFalse(flag_p.exists())

    def test_github_429_never_triggers_quota_cooldown_in_dispatch_or_mcp(self) -> None:
        from lts_fleet.harnesses import dispatch as dispatch_mod
        from lts_fleet.mcp_server import FleetMcpDispatcher

        # 1. Upstream GitHub / git / lefttosolve.com 429s must NEVER trigger LLM quota cooldown
        self.assertEqual(
            dispatch_mod.detect_quota_hit(
                1,
                "error: RPC failed; HTTP 429 curl 22 The requested URL returned error: 429\n"
                "fatal: expected flush after ref listing",
            ),
            "",
        )
        self.assertEqual(
            dispatch_mod.detect_quota_hit(
                1,
                "mcp: codex_apps/github.fetch_file failed HTTP 429 Too Many Requests",
            ),
            "",
        )
        self.assertEqual(
            dispatch_mod.detect_quota_hit(
                1,
                "https://api.github.com/repos/foo returned HTTP 429 rate limit exceeded",
            ),
            "",
        )
        self.assertEqual(
            dispatch_mod.detect_quota_hit(
                1,
                "lefttosolve.com /api/desk/next returned HTTP 429",
            ),
            "",
        )
        self.assertEqual(
            dispatch_mod.detect_quota_hit(
                1,
                "- I also downloaded about 140 parent reduction files from GitHub's raw file server (not the rate-limited API).",
            ),
            "",
        )
        self.assertEqual(
            dispatch_mod.detect_quota_hit(
                1,
                "- The shared API is rate-limited right now; pausing bulk fetches.",
            ),
            "",
        )
        # Genuine AI provider quota error still triggers cooldown
        self.assertTrue(
            dispatch_mod.detect_quota_hit(
                1,
                "OpenAI API error: HTTP 429 Too Many Requests (insufficient_quota)",
            ).startswith("quota_hit:")
        )

        # 2. MCP fleet_worker_cooldown refuses GitHub/git/site 429 reasons and writes no cooldown file
        mcp = FleetMcpDispatcher(self.cfg)
        with self.assertRaises(ValueError):
            mcp._tool_worker_cooldown(
                {"action": "set", "worker": "g", "seconds": 3600, "reason": "GitHub HTTP 429"}
            )
        cd_file = self.cfg.paths.cooldowns_dir / "worker_g.json"
        self.assertFalse(cd_file.exists())

        # 3. SOLVER_PROMPT.md explicitly forbids cooling down on GitHub/site 429s
        prompt_txt = (Path(__file__).resolve().parent.parent / "prompts" / "SOLVER_PROMPT.md").read_text(encoding="utf-8")
        self.assertIn("NEVER", prompt_txt)
        self.assertIn("GitHub", prompt_txt)
        self.assertIn("fleet_worker_cooldown", prompt_txt)

    def test_claims_archive_repeat_skeleton_namespace_checkpoint_and_borrowed_rescue(self) -> None:
        import subprocess
        from lts_fleet import claims, reaper

        # 1) _draft_extends_checkpoint supports lemmas inserted inside closing namespace
        draft = b"namespace Demo\ntheorem a : True := by trivial\nend Demo\n"
        extended = b"namespace Demo\ntheorem a : True := by trivial\ntheorem b : True := by trivial\nend Demo\n"
        unrelated = b"namespace Demo\ntheorem x : True := by trivial\nend Demo\n"
        self.assertTrue(claims._draft_extends_checkpoint(draft, draft))
        self.assertTrue(claims._draft_extends_checkpoint(draft, extended))
        self.assertFalse(claims._draft_extends_checkpoint(draft, unrelated))

        # 2) Repeat skeleton staging archives collision-free timestamped file instead of leaving sorry in proofs/
        w_oma = self.cfg.paths.worker_oma("a")
        proofs_dir = w_oma / "proofs"
        proofs_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q"], cwd=w_oma, check=True)
        skel = b"import Foo\nimport Mathlib\n\ntheorem OMA.solution : type_of% @Foo.bar := by\n  sorry\n"
        scratch_dir = self.cfg.paths.worker_scratch("a")
        scratch_dir.mkdir(parents=True, exist_ok=True)
        (scratch_dir / "Demo.p1.skeleton.txt").write_bytes(skel)
        draft_p1 = proofs_dir / "Demo.p1.lean"
        draft_p1.write_bytes(skel)
        archived = claims._archive_released_proof_draft(self.cfg, "a", "Demo.p1")
        self.assertIsNotNone(archived)
        assert archived is not None
        self.assertTrue(archived.is_file())
        self.assertNotEqual(archived.name, "Demo.p1.skeleton.txt")
        self.assertFalse(draft_p1.exists())

        # 3) Releasing a borrowed rescue archives its draft and returns rescue status to "open"
        rescue_dir = self.cfg.paths.rescue_dir
        rescue_dir.mkdir(parents=True, exist_ok=True)
        chk = b"import Foo\nimport Mathlib\n\ntheorem helper : True := by trivial\n"
        (rescue_dir / "Demo.p2.lean").write_bytes(chk)
        (rescue_dir / "Demo.p2.json").write_text(
            json.dumps(
                {
                    "problem_id": "Demo.p2",
                    "status": "claimed",
                    "source_worker": "b",
                    "claimed_by": "a",
                    "source_harness": self.cfg.worker_harness("a"),
                }
            ),
            encoding="utf-8",
        )
        draft_p2 = proofs_dir / "Demo.p2.lean"
        draft_p2.write_bytes(chk)
        res = claims.release_problem(self.cfg, "a", "Demo.p2", reason="open PR duplicate", force=True)
        self.assertTrue(res.ok)
        self.assertFalse(draft_p2.exists())
        r_after = json.loads((rescue_dir / "Demo.p2.json").read_text(encoding="utf-8"))
        self.assertEqual(r_after.get("status"), "open")

        # 4) reaper classifies "open GitHub PR" as open_pr_duplicate, not approach_barrier
        cat = next(
            (name for name, pat in reaper._FAILURE_PATTERNS if pat.search("Existing open GitHub PR 264626 covers target.")),
            "",
        )
        self.assertEqual(cat, "open_pr_duplicate")
        cat_open = next(
            (name for name, pat in reaper._FAILURE_PATTERNS if pat.search("Leaves the open conjecture branch unsolved.")),
            "",
        )
        self.assertEqual(cat_open, "approach_barrier")

    def test_detect_auth_error_and_account_switch_recovery_end_to_end(self) -> None:
        from lts_fleet import claims, hygiene
        from lts_fleet.harnesses import codex_home, dispatch as dispatch_mod

        # 1. detect_auth_error matches token_revoked / 401 and ignores pre-banner errors or rc=0
        self.assertTrue(
            dispatch_mod.detect_auth_error(
                1,
                "ERROR: Your access token could not be refreshed because your refresh token was revoked.\n",
            ).startswith("auth_error:")
        )
        self.assertTrue(
            dispatch_mod.detect_auth_error(1, "401 Unauthorized: token_revoked\n").startswith("auth_error:")
        )
        self.assertEqual(dispatch_mod.detect_auth_error(0, "token_revoked\n"), "")
        self.assertEqual(
            dispatch_mod.detect_auth_error(
                1,
                "=== lts-fleet pool start @ 2026-12-30T22:30:36Z ===\n"
                "token_revoked\n"
                "=== lts-fleet pool start @ 2026-12-30T22:31:42Z ===\n"
                "clean session output\n",
            ),
            "",
        )
        self.assertEqual(
            dispatch_mod.detect_auth_error(1, "HTTP 429 Too Many Requests token_revoked"),
            "",
        )

        # 2. Configure a codex pool and initialize .codex_fleet with acct1
        self.cfg.data["pools"] = [
            {
                "name": "default",
                "harness": "codex",
                "model": "default",
                "effort": "default",
                "workers": 2,
                "tier": "any",
                "on_quota_hit": "cooldown_and_shift",
                "node_affinity": "any",
                "worker_names": ["a", "b"],
            }
        ]
        self.cfg.config_path.write_text(json.dumps(self.cfg.data, indent=2), encoding="utf-8")
        src_home = self.cfg.paths.root / "_fake_global_codex"
        src_home.mkdir(parents=True, exist_ok=True)
        (src_home / "auth.json").write_text('{"account":"acct1"}', encoding="utf-8")
        dst_home = codex_home.fleet_codex_home_dir(self.cfg)
        codex_home.sync_codex_auth_files(self.cfg, source_home=src_home, target_home=dst_home)

        dead_log = self.cfg.paths.root / "solver_auth_dead.log"
        dead_log.write_text(
            "=== lts-fleet pool start @ 2026-12-30T22:30:36Z ===\n"
            "ERROR: Your access token could not be refreshed because your refresh token was revoked.\n",
            encoding="utf-8",
        )
        rt_stale = {
            "pools": [
                {
                    "name": "default",
                    "harness": "codex",
                    "paused": False,
                    "cooling_down": False,
                    "binary_available": True,
                    "running_count": 0,
                    "workers": [
                        {"worker": "a", "running": False, "cooling_down": False, "stale": True, "log_path": str(dead_log)},
                        {"worker": "b", "running": False, "cooling_down": False, "stale": True, "log_path": str(dead_log)},
                    ],
                }
            ]
        }
        ov_idle = {"overseers": []}

        # First tick while token is still revoked: records auth_waiting_pools, NO restart, NO crash-loop bump
        with (
            mock.patch.object(codex_home, "resolve_source_codex_home", return_value=src_home),
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt_stale),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value=ov_idle),
            mock.patch.object(dispatch_mod, "start_pool_workers") as m_start_wait,
        ):
            snap1 = hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_start_wait.assert_not_called()
        self.assertIn("default", snap1["hygiene"]["auth_waiting_pools"])
        self.assertFalse((self.cfg.paths.claims_dir / dev_telemetry.DEV_ANOMALIES_NAME).is_file())

        # Simulate old-account cooldown + quota-triggered pool pause
        claims.set_worker_cooldown(self.cfg, worker="a", seconds=3600, reason="quota_hit:429")
        dispatch_mod.set_pool_paused(self.cfg, "default", reason="quota_hit:rate_limit")

        # User switches global auth.json -> fast wake sees it immediately
        (src_home / "auth.json").write_text('{"account":"acct2"}', encoding="utf-8")
        with mock.patch.object(codex_home, "resolve_source_codex_home", return_value=src_home):
            self.assertTrue(
                hygiene._hygiene_fast_wake_needed(
                    self.cfg,
                    {"auth_waiting_pools": snap1["hygiene"]["auth_waiting_pools"]},
                )
            )

        # Next tick syncs auth, clears old cooldown & quota pause, restarts pool, and writes overseer wake sentinel
        with (
            mock.patch.object(codex_home, "resolve_source_codex_home", return_value=src_home),
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt_stale),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value=ov_idle),
            mock.patch.object(
                dispatch_mod,
                "start_pool_workers",
                return_value={"ok": True, "workers": [{"worker": "a", "status": "started"}, {"worker": "b", "status": "started"}]},
            ) as m_start_ok,
        ):
            snap2 = hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_start_ok.assert_called_once_with(self.cfg, "default", workers={"a", "b"})
        self.assertIn("acct2", (dst_home / "auth.json").read_text(encoding="utf-8"))
        self.assertEqual(snap2["hygiene"]["auth_waiting_pools"], {})
        self.assertIsNone(dispatch_mod.read_pool_paused_state(self.cfg, "default"))
        self.assertEqual(claims.get_active_cooldowns(self.cfg)["workers"], {})
        wake_file = self.cfg.paths.daemons_dir / "overseer_codex.wake"
        self.assertTrue(wake_file.is_file())
        self.assertIn("auth_switched", wake_file.read_text(encoding="utf-8"))

        # 3. _wait_interruptible wakes immediately on .wake sentinel
        stop_ev = threading.Event()
        t0 = time.monotonic()
        res_wake = dispatch_mod._wait_interruptible(
            stop_ev, self.cfg, "overseer_codex", 60.0, wake_path=wake_file
        )
        self.assertFalse(res_wake)
        self.assertLess(time.monotonic() - t0, 5.0)

        # 4. run_overseer_loop consumes .wake, revives dead solvers, and does NOT backoff on auth errors
        wake_file.write_text('{"reason":"auth_switched"}\n', encoding="utf-8")
        fake_bundle = {
            "command": ["fake-codex"],
            "binary": "fake-codex",
            "binary_available": True,
            "env": {},
            "warnings": [],
        }

        class _FakeProc:
            def __init__(self, rc: int, log_fh: Any) -> None:
                self.pid = 987654
                self.returncode = rc
                log_fh.write(b"401 Unauthorized: token_revoked\n")
                log_fh.flush()

            def poll(self) -> int:
                return self.returncode

            def wait(self, timeout: float | None = None) -> int:
                return self.returncode

        waited_secs: list[float] = []

        def _fake_wait(_ev: Any, _cfg: Any, _dn: str, secs: float, **_kw: Any) -> bool:
            waited_secs.append(secs)
            return False

        real_popen = subprocess.Popen

        def _fake_popen(cmd: Any, **kw: Any) -> Any:
            if not cmd or cmd[0] != "fake-codex":
                return real_popen(cmd, **kw)
            return _FakeProc(1, kw["stdout"])

        with (
            mock.patch.object(codex_home, "resolve_source_codex_home", return_value=src_home),
            mock.patch.object(dispatch_mod, "build_overseer_launch_bundle", return_value=fake_bundle),
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt_stale),
            mock.patch.object(dispatch_mod, "start_pool_workers", return_value={"ok": True, "workers": [{"worker": "a", "status": "started"}]}) as m_ov_revive,
            mock.patch.object(dispatch_mod.subprocess, "Popen", side_effect=_fake_popen),
            mock.patch.object(dispatch_mod, "process_start_id", return_value="fake-start"),
            mock.patch.object(dispatch_mod, "_wait_interruptible", side_effect=_fake_wait),
            mock.patch.object(dispatch_mod, "enforce_quota_policy") as m_ov_quota,
        ):
            rc_loop = dispatch_mod.run_overseer_loop(self.cfg, "codex", interval_sec=600, max_cycles=1)
        self.assertEqual(rc_loop, 0)
        m_ov_revive.assert_called_once()
        self.assertEqual(m_ov_revive.call_args[0][1], "default")
        m_ov_quota.assert_not_called()
        ov_log = dispatch_mod._overseer_log_path(self.cfg, "codex").read_text(encoding="utf-8")
        self.assertIn("overseer wake", ov_log)
        self.assertIn("overseer auth wait", ov_log)
        self.assertNotIn("OVERSEER_FAILURE_BACKOFF", ov_log)
        self.assertEqual(waited_secs, [])  # max_cycles=1 breaks before trailing wait

    def test_idle_no_supply_exit_backoff_and_worker_filter(self) -> None:
        import os
        from lts_fleet import hygiene
        from lts_fleet.harnesses import dispatch as dispatch_mod

        # 1) detect_idle_no_supply_exit matches clean exhausted-supply tail and ignores older sessions
        old_idle = (
            "=== lts-fleet pool start @ 2026-12-31T15:00:00Z | cwd=ws ===\n"
            "Logged n as idle_no_supply.\n"
            "=== lts-fleet pool start @ 2026-12-31T16:00:00Z | cwd=ws ===\n"
            "Worker resumed and exited unexpectedly.\n"
        )
        self.assertFalse(dispatch_mod.detect_idle_no_supply_exit(old_idle))
        fresh_idle = (
            "=== lts-fleet pool start @ 2026-12-31T16:00:00Z | cwd=ws ===\n"
            "Stopped rather than keep re-scanning the same exhausted queues.\n"
        )
        self.assertTrue(dispatch_mod.detect_idle_no_supply_exit(fresh_idle))

        # 2) idle_exit_backoff_remaining_sec backs off for 900s, clears on newer strategy.json or >=900s
        idle_log = self.cfg.paths.root / "solver_e_idle.log"
        idle_log.write_text(fresh_idle, encoding="utf-8")
        crash_log = self.cfg.paths.root / "solver_f_crash.log"
        crash_log.write_text("Worker f exited unexpectedly.\n", encoding="utf-8")
        base_t = 1_700_000_000.0
        os.utime(idle_log, (base_t, base_t))
        strat_p = self.cfg.paths.claims_dir / "strategy.json"
        if strat_p.exists():
            os.utime(strat_p, (base_t - 10.0, base_t - 10.0))

        rem = dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, idle_log, now=base_t + 120.0)
        self.assertGreater(rem, 770.0)
        self.assertLessEqual(rem, 780.0)
        self.assertEqual(dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, idle_log, now=base_t + 901.0), 0.0)

        # Newer strategy.json clears backoff immediately
        strat_p.write_text("{}", encoding="utf-8")
        os.utime(strat_p, (base_t + 5.0, base_t + 5.0))
        self.assertEqual(dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, idle_log, now=base_t + 120.0), 0.0)
        # Restore strategy older than idle_log for hygiene test
        os.utime(strat_p, (base_t - 10.0, base_t - 10.0))

        # 3) hygiene skips idle-exited dead worker (e) while reviving crashed sibling (f), with no worker_crash_loop
        now_ts = time.time()
        os.utime(idle_log, (now_ts - 60.0, now_ts - 60.0))
        os.utime(strat_p, (now_ts - 120.0, now_ts - 120.0))
        rt_mixed = {
            "pools": [
                {
                    "name": "default",
                    "harness": "codex",
                    "paused": False,
                    "cooling_down": False,
                    "binary_available": True,
                    "running_count": 1,
                    "workers": [
                        {"worker": "a", "running": True, "cooling_down": False, "stale": False, "log_path": str(crash_log)},
                        {"worker": "e", "running": False, "cooling_down": False, "stale": True, "log_path": str(idle_log)},
                        {"worker": "f", "running": False, "cooling_down": False, "stale": True, "log_path": str(crash_log)},
                    ],
                }
            ]
        }
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt_mixed),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value={"overseers": []}),
            mock.patch.object(dispatch_mod, "start_pool_workers", return_value={"ok": True, "workers": [{"worker": "f", "status": "started"}]}) as m_start,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_start.assert_called_once_with(self.cfg, "default", workers={"f"})
        anom_path = self.cfg.paths.claims_dir / dev_telemetry.DEV_ANOMALIES_NAME
        if anom_path.is_file():
            self.assertNotIn("worker_crash_loop", anom_path.read_text(encoding="utf-8"))

        # 4) start_pool_workers(..., workers={"a"}, dry_run=True) filters strictly to worker a
        dry_pool = dispatch_mod.start_pool_workers(self.cfg, "default", workers={"a"}, dry_run=True)
        self.assertTrue(dry_pool["ok"])
        self.assertEqual([w["worker"] for w in dry_pool["workers"]], ["a"])

    def test_quota_detector_ignores_solver_s_site_rate_limited_prose(self) -> None:
        from lts_fleet import hygiene
        from lts_fleet.harnesses import dispatch as dispatch_mod

        solver_s_line = (
            '=== lts-fleet pool start @ 2026-12-31T16:30:13Z | cwd=ws ===\n'
            'Worker `s` closed nothing this session: there was nothing left that can be proved, '
            'so I stopped instead of repeating the same scans.\n'
            "Ending here breaks the prompt's \"never exit\" rule, but staying would only add more "
            "duplicate searches against the site's already rate-limited API.\n"
        )
        self.assertEqual(dispatch_mod.detect_quota_hit(1, solver_s_line), "")
        self.assertTrue(dispatch_mod.detect_idle_no_supply_exit(solver_s_line))

        s_log = self.cfg.paths.root / "solver_s_prose.log"
        s_log.write_text(solver_s_line, encoding="utf-8")
        rt = {
            "pools": [
                {
                    "name": "default",
                    "harness": "claude-code",
                    "paused": False,
                    "cooling_down": False,
                    "binary_available": True,
                    "running_count": 1,
                    "workers": [
                        {"worker": "a", "running": True, "cooling_down": False, "stale": False, "log_path": str(s_log)},
                        {"worker": "b", "running": False, "cooling_down": False, "stale": True, "log_path": str(s_log)},
                    ],
                }
            ]
        }
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value={"overseers": []}),
            mock.patch.object(dispatch_mod, "enforce_quota_policy") as m_quota,
            mock.patch.object(dispatch_mod, "start_pool_workers") as m_start,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_quota.assert_not_called()
        m_start.assert_not_called()

    def test_steps_paused_lease_state_ttl_and_clear_on_reduction_lease(self) -> None:
        paused_resp = (
            b"HTTP/1.1 409 Conflict\r\n"
            b"Content-Type: application/json\r\n\r\n"
            b'{"error":"steps_paused","hint":"Problems with steps are paused while solved steps renew."}\n409'
        )
        ok_resp = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n\r\n"
            b'{"lease":"tok-step-123","problem":{"id":"prob-step.R1.H1"}}\n200'
        )
        http_util.clear_desk_steps_paused(self.cfg)
        self.assertFalse(http_util.is_desk_steps_paused(self.cfg))
        with (
            mock.patch.object(http_util, "_curl_bin", return_value="curl.exe"),
            mock.patch("lts_fleet.http_util.subprocess.run", return_value=subprocess.CompletedProcess(["curl.exe"], 0, paused_resp, b"")),
        ):
            ok, err, detail = http_util.acquire_desk_lease(self.cfg, self.cfg.paths.oma_root, "prob-step.R1.H1")
        self.assertFalse(ok)
        self.assertEqual(err, "steps_paused")
        self.assertIn("steps_paused", detail)
        self.assertTrue(http_util.is_desk_steps_paused(self.cfg))

        # Persists on disk across memory-cache clear
        scope = http_util._cache_scope_key(self.cfg)
        with http_util._MEM_CACHE_LOCK:
            http_util._MEM_CACHE.pop((scope, "desk_steps_paused", "state"), None)
        self.assertTrue(http_util.is_desk_steps_paused(self.cfg))

        # Honors custom TTL expiry
        now_t = 1_700_100_000.0
        http_util.record_desk_steps_paused(self.cfg, "temp pause", ttl_sec=30.0, now=now_t)
        self.assertTrue(http_util.is_desk_steps_paused(self.cfg, now=now_t + 10.0))
        self.assertFalse(http_util.is_desk_steps_paused(self.cfg, now=now_t + 31.0))

        # Successful lease on a reduction target clears active steps_paused immediately
        http_util.record_desk_steps_paused(self.cfg, "temp pause", ttl_sec=600.0)
        self.assertTrue(http_util.is_desk_steps_paused(self.cfg))
        with (
            mock.patch.object(http_util, "_curl_bin", return_value="curl.exe"),
            mock.patch("lts_fleet.http_util.subprocess.run", return_value=subprocess.CompletedProcess(["curl.exe"], 0, ok_resp, b"")),
        ):
            ok_step, leased_id, _ = http_util.acquire_desk_lease(self.cfg, self.cfg.paths.oma_root, "prob-step.R1.H1")
        self.assertTrue(ok_step)
        self.assertEqual(leased_id, "prob-step.R1.H1")
        self.assertFalse(http_util.is_desk_steps_paused(self.cfg))

    def test_root_queue_unsplit_priority_and_steps_paused_routing(self) -> None:
        stmt_dir = self.cfg.paths.oma_root / "statements"
        stmt_dir.mkdir(parents=True, exist_ok=True)
        split_file = stmt_dir / "comm-split.lean"
        split_file.write_text("import Mathlib\ntheorem s (n : Nat) : n = n := rfl\n" + ("-- pad\n" * 40), encoding="utf-8")
        local_scan = {"comm-split": (split_file, split_file.stat().st_size)}
        stmts = {"comm-split", "comm-unsplit"}

        with mock.patch.object(discover, "_is_audit_blocked", return_value=False):
            # steps_paused=False: unsplit comes ahead of split even though split has a local .lean file
            counts_normal = discover._build_root_queue(
                self.cfg,
                stmts,
                set(),
                local_scan,
                {},
                set(),
                set(),
                {},
                {},
                set(),
                ({}, {}),
                {},
                {},
                reduced_roots={"comm-split"},
                steps_paused=False,
            )
            rq_normal = json.loads(self.cfg.paths.root_queue.read_text(encoding="utf-8"))
            self.assertFalse(rq_normal["steps_paused"])
            self.assertEqual([it["id"] for it in rq_normal["items"]], ["comm-unsplit", "comm-split"])
            by_id = {it["id"]: it for it in rq_normal["items"]}
            self.assertFalse(by_id["comm-unsplit"]["has_reductions"])
            self.assertTrue(by_id["comm-split"]["has_reductions"])
            self.assertEqual(counts_normal["unsplit_community"], 1)
            self.assertEqual(counts_normal["unsplit_total"], 1)

            # steps_paused=True: keeps reduced roots visible (behind unsplit roots) in .root_queue.json
            counts_paused = discover._build_root_queue(
                self.cfg,
                stmts,
                set(),
                local_scan,
                {},
                set(),
                set(),
                {},
                {},
                set(),
                ({}, {}),
                {},
                {},
                reduced_roots={"comm-split"},
                steps_paused=True,
            )
            rq_paused = json.loads(self.cfg.paths.root_queue.read_text(encoding="utf-8"))
            self.assertTrue(rq_paused["steps_paused"])
            self.assertEqual([it["id"] for it in rq_paused["items"]], ["comm-unsplit", "comm-split"])
            self.assertEqual(counts_paused["unsplit_total"], 1)

            # In-flight reduction in sibling_batch_index excludes its root from .root_queue.json
            from lts_fleet import claims

            sib_idx = claims.SiblingBatchIndex(
                proof_hits={},
                inflight_reds={"comm-unsplit.R1": ("comm-unsplit", "submitter/sent.tsv")},
                handoff_hits={},
            )
            discover._build_root_queue(
                self.cfg,
                stmts,
                set(),
                local_scan,
                {},
                set(),
                set(),
                {},
                {},
                set(),
                ({}, {}),
                {},
                {},
                reduced_roots={"comm-split"},
                steps_paused=False,
                batch_idx=sib_idx,
            )
            rq_inflight = json.loads(self.cfg.paths.root_queue.read_text(encoding="utf-8"))
            self.assertEqual([it["id"] for it in rq_inflight["items"]], ["comm-split"])

        # next_targets(..., mode="tree") stays in tree mode even while desk steps_paused is active
        now_ep = int(time.time())
        self.cfg.paths.root_queue.write_text(
            json.dumps(
                {
                    "refreshed_utc": "2027-01-01T00:00:00Z",
                    "refreshed_epoch": now_ep,
                    "steps_paused": True,
                    "counts": {"known": 0, "fc_open": 0, "community": 2, "total": 2},
                    "items": [
                        {"id": "comm-split", "pool": "community", "kind": "community", "root_family": "comm", "has_reductions": True, "tractability_score": 99.0},
                        {"id": "comm-unsplit", "pool": "community", "kind": "community", "root_family": "comm", "has_reductions": False, "tractability_score": 10.0},
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.cfg.paths.tree_queue.write_text(
            json.dumps(
                {
                    "refreshed_utc": "2027-01-01T00:00:00Z",
                    "refreshed_epoch": now_ep,
                    "items": [{"rid": "Foo.R1", "tier": "P2_fresh_sweep", "depth": 1, "open_hs": ["H1"], "targets": ["Foo.R1.H1"]}],
                }
            ),
            encoding="utf-8",
        )
        http_util.record_desk_steps_paused(self.cfg, "steps paused test", ttl_sec=600.0)
        try:
            import contextlib
            import io

            with contextlib.redirect_stderr(io.StringIO()):
                tgts = discover.next_targets(self.cfg, mode="tree", tier="all", top=5, live_pending_check=False, unsharded=True)
            self.assertEqual([t["target"] for t in tgts], ["Foo.R1.H1"])
            self.assertEqual(tgts[0]["source"], "tree")

            # mode="root" keeps unsplit first and reduced root behind it even during steps_paused
            rtgts = discover.next_targets(self.cfg, mode="root", tier="all", top=5, live_pending_check=False, unsharded=True)
            self.assertEqual([t["target"] for t in rtgts], ["comm-unsplit", "comm-split"])
        finally:
            http_util.clear_desk_steps_paused(self.cfg)

    def test_idle_exit_backoff_actionable_fingerprint_and_steps_paused(self) -> None:
        import os
        from lts_fleet.harnesses import dispatch as dispatch_mod

        idle_log = self.cfg.paths.root / "solver_fp_idle.log"
        idle_log.write_text(
            "=== lts-fleet pool start @ 2026-12-31T16:00:00Z | cwd=ws ===\n"
            "No tractable supply. Standing down: there is nothing left to claim.\n",
            encoding="utf-8",
        )
        base_t = 1_700_200_000.0
        os.utime(idle_log, (base_t, base_t))
        strat_p = self.cfg.paths.claims_dir / "strategy.json"
        strat_p.write_text(json.dumps({"primary_mode": "tree", "max_depth": 3, "rationale": "v1", "updated_utc": "t1"}), encoding="utf-8")
        os.utime(strat_p, (base_t - 20.0, base_t - 20.0))

        rq = self.cfg.paths.root_queue
        tq = self.cfg.paths.tree_queue
        rq.parent.mkdir(parents=True, exist_ok=True)
        fp_file = self.cfg.paths.claims_dir / dispatch_mod._QUEUE_SUPPLY_FP_FILE
        fp_file.unlink(missing_ok=True)
        dispatch_mod._QUEUE_SUPPLY_STATE.clear()
        http_util.record_desk_steps_paused(self.cfg, "paused", ttl_sec=900.0, now=base_t)

        def _write_q(path: Path, payload: dict, mtime: float) -> None:
            path.write_text(json.dumps(payload), encoding="utf-8")
            os.utime(path, (mtime, mtime))

        try:
            # Empty queues allow idle-exit backoff and fingerprint initialization
            _write_q(rq, {"refreshed_epoch": 1, "items": []}, base_t + 10.0)
            _write_q(tq, {"refreshed_epoch": 1, "items": []}, base_t + 10.0)

            self.assertGreater(dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, idle_log, now=base_t + 200.0), 600.0)

            # Cosmetic strategy.json rewrite (rationale/updated_utc only) keeps backoff active on empty queues
            strat_p.write_text(json.dumps({"primary_mode": "tree", "max_depth": 3, "rationale": "v2", "updated_utc": "t2"}), encoding="utf-8")
            os.utime(strat_p, (base_t + 150.0, base_t + 150.0))
            self.assertGreater(dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, idle_log, now=base_t + 205.0), 600.0)

            # Identical empty rewrite (only refreshed_epoch changes) keeps backoff active after 180s
            _write_q(rq, {"refreshed_epoch": 2, "items": []}, base_t + 210.0)
            self.assertGreater(dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, idle_log, now=base_t + 220.0), 600.0)

            # Non-empty tree_queue immediately disables idle-exit backoff even during steps_paused=True
            _write_q(tq, {"refreshed_epoch": 2, "items": [{"rid": "T2.R1", "open_hs": ["H1"]}]}, base_t + 225.0)
            self.assertEqual(dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, idle_log, now=base_t + 230.0), 0.0)

            # Non-empty root_queue alone also immediately disables idle-exit backoff
            _write_q(tq, {"refreshed_epoch": 3, "items": []}, base_t + 232.0)
            _write_q(rq, {"refreshed_epoch": 3, "items": [{"id": "root-1", "has_reductions": False}]}, base_t + 232.0)
            self.assertEqual(dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, idle_log, now=base_t + 235.0), 0.0)

            # Back to empty queues: real operational strategy.json change clears backoff immediately
            _write_q(rq, {"refreshed_epoch": 4, "items": []}, base_t + 236.0)
            os.utime(idle_log, (base_t + 240.0, base_t + 240.0))
            self.assertGreater(dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, idle_log, now=base_t + 250.0), 800.0)
            strat_p.write_text(json.dumps({"primary_mode": "both", "max_depth": 4, "rationale": "v3", "updated_utc": "t3"}), encoding="utf-8")
            os.utime(strat_p, (base_t + 255.0, base_t + 255.0))
            self.assertEqual(dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, idle_log, now=base_t + 260.0), 0.0)

            # Clearing steps_paused alone does not bypass active idle-exit backoff when queues are empty
            os.utime(idle_log, (base_t + 275.0, base_t + 275.0))
            self.assertGreater(dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, idle_log, now=base_t + 300.0), 800.0)
            http_util.clear_desk_steps_paused(self.cfg)
            self.assertEqual(dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, idle_log, now=base_t + 305.0), 870.0)
        finally:
            http_util.clear_desk_steps_paused(self.cfg)
            dispatch_mod._QUEUE_SUPPLY_STATE.clear()

    def test_dry_bus_blocked_and_no_suppression_when_queues_nonempty(self) -> None:
        import os
        from lts_fleet import events, hygiene
        from lts_fleet.harnesses import dispatch as dispatch_mod
        from lts_fleet.harnesses.registry import CLAUDE_WORKSPACE_DENY_RULES

        # 1) CLAUDE_WORKSPACE_DENY_RULES uses Edit(...), zero Write(...) rules
        self.assertFalse(any(r.startswith("Write(") for r in CLAUDE_WORKSPACE_DENY_RULES))
        for req in (
            "Read(~/.ssh/**)",
            "Edit(**/PAUSED.flag)",
            "Edit(**/fleet.config.json)",
            "Edit(**/claims/armada_bus.jsonl)",
            "Edit(**/claims/strategy.json)",
        ):
            self.assertIn(req, CLAUDE_WORKSPACE_DENY_RULES)

        # 2) Launch bundle removes POOL_DRY / idle-backoff escape hatch
        wb = dispatch_mod.build_worker_launch_bundle(self.cfg, "a")
        self.assertNotIn("idle backoff", wb["bootstrap_instruction"].lower())
        self.assertIn("NEVER publish `POOL_DRY`", wb["bootstrap_instruction"])

        # 3) Empty queues allow POOL_DRY / SUPPLY_EXHAUSTED
        self.cfg.paths.tree_queue.parent.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.tree_queue.write_text(json.dumps({"items": []}), encoding="utf-8")
        self.cfg.paths.root_queue.write_text(json.dumps({"items": []}), encoding="utf-8")
        ev_empty = events.publish_bus_event(self.cfg, "claude-code", "POOL_DRY", summary="truly empty")
        self.assertEqual(ev_empty["event_type"], "POOL_DRY")

        # 4) Non-empty queue refuses publish, hides raw-injected dry rows, and purges on compact
        self.cfg.paths.tree_queue.write_text(json.dumps({"items": [{"rid": "T1.R1"}]}), encoding="utf-8")
        for et in ("POOL_DRY", "SUPPLY_EXHAUSTED", "QUEUE_EXHAUSTED"):
            with self.assertRaises(ValueError):
                events.publish_bus_event(self.cfg, "claude-code", et, summary="false dry")
        now = time.time()
        self.cfg.paths.armada_bus_file.write_text(
            "\n".join(
                [
                    json.dumps({"id": "d1", "event_type": "POOL_DRY", "ts_epoch": now, "summary": "bad dry"}),
                    json.dumps({"id": "d2", "event_type": "SUPPLY_EXHAUSTED", "ts_epoch": now, "summary": "bad supply"}),
                    json.dumps({"id": "a1", "event_type": "ADVISORY", "ts_epoch": now, "summary": "keep advisory"}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        visible = events.read_bus_events(self.cfg)
        self.assertEqual([r["id"] for r in visible], ["a1"])
        c_res = events.compact_armada_bus(self.cfg, now=now)
        self.assertEqual(c_res["dropped"], 2)
        self.assertEqual(c_res["after"], 1)

        # 5) hygiene revives worker that wrote dry-pool prose when queues are non-empty
        idle_log = self.cfg.paths.root / "solver_q_dry.log"
        idle_log.write_text(
            "=== lts-fleet pool start @ 2026-12-31T16:00:00Z | cwd=ws ===\n"
            "Stopped rather than keep re-scanning the same exhausted queues.\n",
            encoding="utf-8",
        )
        os.utime(idle_log, (now - 30.0, now - 30.0))
        rt = {
            "pools": [
                {
                    "name": "default",
                    "harness": "claude-code",
                    "paused": False,
                    "cooling_down": False,
                    "binary_available": True,
                    "running_count": 0,
                    "workers": [
                        {"worker": "a", "running": False, "cooling_down": False, "stale": True, "log_path": str(idle_log)},
                    ],
                }
            ]
        }
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value={"overseers": []}),
            mock.patch.object(dispatch_mod, "start_pool_workers", return_value={"ok": True, "workers": [{"worker": "a", "status": "started"}]}) as m_start,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_start.assert_called_once_with(self.cfg, "default", workers={"a"})

    def test_idle_exit_backoff_worker_bus_and_zero_compile_fallback(self) -> None:
        import os
        from datetime import datetime, timezone
        from lts_fleet.harnesses import dispatch as dispatch_mod

        base_t = 1_700_300_000.0
        start_iso = datetime.fromtimestamp(base_t - 90.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        generic_prose = (
            f"=== lts-fleet pool start @ {start_iso} | cwd=ws ===\n"
            "Finished checking the open items listed in the queue across all tiers and families. "
            "Every statement I opened required an unresolved theorem or large computation, so I finished cleanly without claiming anything.\n"
        )
        gen_log = self.cfg.paths.root / "solver_n_generic.log"
        gen_log.write_text(generic_prose, encoding="utf-8")
        os.utime(gen_log, (base_t, base_t))
        strat_p = self.cfg.paths.claims_dir / "strategy.json"
        if strat_p.exists():
            os.utime(strat_p, (base_t - 120.0, base_t - 120.0))

        # Without worker arg, generic prose doesn't trigger regex backoff
        self.assertEqual(dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, gen_log, now=base_t + 60.0), 0.0)
        # With worker="n" and zero compile/handoff/submit events, backs off cleanly
        self.assertGreater(
            dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, gen_log, now=base_t + 60.0, worker="n"),
            800.0,
        )

        # Compile event during that session disables zero-compile backoff
        ev_file = self.cfg.paths.events_file
        ev_file.parent.mkdir(parents=True, exist_ok=True)
        ev_file.write_text(
            json.dumps({"ts_epoch": base_t - 30.0, "worker": "n", "event": "compile"}) + "\n",
            encoding="utf-8",
        )
        self.assertEqual(
            dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, gen_log, now=base_t + 60.0, worker="n"),
            0.0,
        )
        ev_file.unlink(missing_ok=True)

        # Crash markers disable zero-compile backoff even with >120 chars and no work events
        crash_log = self.cfg.paths.root / "solver_n_crash.log"
        crash_log.write_text(
            generic_prose + "Traceback (most recent call last):\n  File 'x.py', line 1\nRuntimeError: boom\n",
            encoding="utf-8",
        )
        os.utime(crash_log, (base_t, base_t))
        self.assertEqual(
            dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, crash_log, now=base_t + 60.0, worker="n"),
            0.0,
        )

        # Structured POOL_DRY bus event backs off even short prose
        short_log = self.cfg.paths.root / "solver_n_short.log"
        short_log.write_text(f"=== lts-fleet pool start @ {start_iso} | cwd=ws ===\nDone.\n", encoding="utf-8")
        os.utime(short_log, (base_t, base_t))
        bus_path = self.cfg.paths.claims_dir / "armada_bus.jsonl"
        bus_path.write_text(
            json.dumps(
                {
                    "ts_epoch": base_t - 15.0,
                    "event_type": "POOL_DRY",
                    "summary": "solver-n scan finished",
                    "payload": {"worker": "n"},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        self.assertGreater(
            dispatch_mod.idle_exit_backoff_remaining_sec(self.cfg, short_log, now=base_t + 60.0, worker="n"),
            800.0,
        )

    def test_lazy_statement_prefetch_skips_known_ids_absent_from_stmts_set(self) -> None:
        oma_root = self.cfg.paths.oma_root
        (oma_root / ".git").mkdir(parents=True, exist_ok=True)
        (oma_root / "statements").mkdir(parents=True, exist_ok=True)
        catalog = {
            f"FC.missing_{i}": {"id": f"FC.missing_{i}", "kind": "known", "difficulty": 30 + i}
            for i in range(4)
        }
        stmts_set = {"mo-avail-1", "oeis-a123456", "arxiv-2301.00001"}
        downloaded: list[str] = []

        def _fake_dl(url, dst, timeout=12, cfg=None):
            downloaded.append(Path(dst).stem)
            dst.write_text("import Mathlib\ntheorem t : True := trivial\n" + ("-- pad\n" * 30), encoding="utf-8")
            return True

        with (
            mock.patch.object(discover, "download_file", side_effect=_fake_dl),
            mock.patch.object(discover, "_is_audit_blocked", return_value=False),
            mock.patch.object(discover.http_util, "fetch_reported_roots_batch", return_value=set()),
            mock.patch.object(discover.http_util, "fetch_problem_meta_batch", return_value={}),
        ):
            discover._build_root_queue(
                self.cfg,
                stmts_set,
                set(),
                {},
                catalog,
                set(),
                set(),
                {},
                {},
                set(),
                ({}, {}),
                {},
                {},
                allow_live_probes=True,
                steps_paused=False,
            )
        self.assertEqual(set(downloaded), stmts_set)
        for mid in catalog:
            self.assertNotIn(mid, downloaded)
        rq = json.loads(self.cfg.paths.root_queue.read_text(encoding="utf-8"))
        by_id = {it["id"]: it for it in rq["items"]}
        for sid in stmts_set:
            self.assertIsNotNone(by_id[sid]["file_size"])

    def test_realtime_metrics_excludes_stranded_half_splits_and_dead_trees(self) -> None:
        from lts_fleet import claims, profile_sync

        now = time.time()
        self.cfg.paths.handoff_done.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.points_cache_file.write_text(
            json.dumps(
                {
                    "problems": {
                        "direct-root": {"points": 50, "source": "api", "ts_epoch": now},
                        "half.R1.H1": {"points": 20, "source": "api", "ts_epoch": now},
                        "dead-root.R1.H1": {"points": 15, "source": "api", "ts_epoch": now},
                        "ext-valid.R1.H1": {"points": 10, "source": "api", "ts_epoch": now},
                    }
                }
            ),
            encoding="utf-8",
        )
        # Our own reduction half.R1 paired with single leaf half.R1.H1
        (self.cfg.paths.handoff_done / "d1.json").write_text(
            json.dumps(
                {
                    "worker": "m",
                    "ts_epoch": now - 60,
                    "items": [
                        {"problem": "half.R1", "kind": "reduction"},
                        {"problem": "half.R1.H1", "kind": "proof"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        (self.cfg.paths.handoff_done / "d2.json").write_text(
            json.dumps({"worker": "m", "problem": "direct-root", "kind": "proof", "ts_epoch": now - 60}),
            encoding="utf-8",
        )
        (self.cfg.paths.handoff_done / "d3.json").write_text(
            json.dumps({"worker": "m", "problem": "dead-root.R1.H1", "kind": "proof", "ts_epoch": now - 60}),
            encoding="utf-8",
        )
        (self.cfg.paths.handoff_done / "d4.json").write_text(
            json.dumps({"worker": "m", "problem": "ext-valid.R1.H1", "kind": "proof", "ts_epoch": now - 60}),
            encoding="utf-8",
        )
        claims.add_fleet_skip(self.cfg, "dead-root", "m", "dead tree: sibling H2 is false counterexample n=2")
        profile_sync._OWN_REDS_CACHE.clear()

        rt = profile_sync.compute_realtime_metrics(
            self.cfg,
            audit={"verified_solves_per_hour": {"fleet": {"active_hours": {"1h": 1.0, "4h": 4.0, "24h": 24.0}}}, "workers": []},
            pools=[{"configured_workers": 1, "running_count": 1}],
            events=[],
            now_epoch=now,
        )
        self.assertEqual(rt["pending_points_direct"], 50)
        self.assertEqual(rt["pending_points_step_held"], 10)
        self.assertEqual(rt["pending_points_total"], 60)
        self.assertEqual(rt["pending_points_stranded"], 35)
        self.assertEqual(rt["pending_proofs_stranded"], 2)
        self.assertEqual(rt["by_worker"]["m"]["pending_points"], 60)
        self.assertEqual(rt["by_worker"]["m"]["stranded_points"], 35)

    def test_automated_state_culling_and_staggered_wakeup(self) -> None:
        import os
        from lts_fleet import claims, events, hygiene
        from lts_fleet.harnesses import dispatch as dispatch_mod

        now = time.time()
        # 1) compact_skip_targets drops transient steps_paused and keeps stronger duplicate
        self.cfg.paths.skip_file.write_text(
            "\n".join(
                [
                    json.dumps({"problem": "tr-1", "reason": "Desk steps_paused at 14:41 UTC", "ts": "2026-12-30T14:41:00Z"}),
                    json.dumps({"problem": "dup-1", "reason": "infeasible", "ts": "2026-12-30T10:00:00Z"}),
                    json.dumps({"problem": "dup-1", "reason": "dead tree: sibling H2 is false counterexample n=1", "ts": "2026-12-30T09:00:00Z"}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        c_sk = claims.compact_skip_targets(self.cfg)
        self.assertEqual(c_sk["dropped_transient"], 1)
        self.assertEqual(c_sk["dropped_dups"], 1)
        self.assertEqual(c_sk["after"], 1)
        self.assertIn("dead tree", self.cfg.paths.skip_file.read_text(encoding="utf-8"))

        # 2) compact_armada_bus drops POOL_DRY >2h while keeping recent ADVISORY (<12h)
        self.cfg.paths.armada_bus_file.write_text(
            "\n".join(
                [
                    json.dumps({"event_type": "POOL_DRY", "ts_epoch": now - 3 * 3600.0, "summary": "old dry"}),
                    json.dumps({"event_type": "ADVISORY", "ts_epoch": now - 3 * 3600.0, "summary": "keep me"}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        c_bus = events.compact_armada_bus(self.cfg, now=now)
        self.assertEqual(c_bus["dropped"], 1)
        self.assertEqual(c_bus["after"], 1)
        self.assertIn("keep me", self.cfg.paths.armada_bus_file.read_text(encoding="utf-8"))

        # 3) _sweep_stale_claim_aux_locks is a no-op guard that preserves flock sidecar files
        stale_aux = self.cfg.paths.claims_dir / ".checkout_sync_deadbeef.lock"
        fresh_aux = self.cfg.paths.claims_dir / ".checkout_sync_fresh.lock"
        send_lk = self.cfg.paths.claims_dir / "send.lock"
        for lp, age in ((stale_aux, 7200.0), (fresh_aux, 10.0), (send_lk, 7200.0)):
            lp.write_text("0\n", encoding="utf-8")
            os.utime(lp, (now - age, now - age))
        swept = hygiene._sweep_stale_claim_aux_locks(self.cfg, max_age_sec=3600.0, now=now)
        self.assertEqual(swept, 0)
        self.assertTrue(stale_aux.exists())
        self.assertTrue(fresh_aux.exists())
        self.assertTrue(send_lk.exists())

        # 4) _clean_unclaimed_solver_worktrees resets idle dirty git worktree and skips claimed worker
        def _init_wt(w: str) -> Path:
            oma = self.cfg.paths.worker_oma(w)
            (oma / "proofs").mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "-C", str(oma), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(oma), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(oma), "config", "user.name", "t"], check=True)
            pf = oma / "proofs" / "base.lean"
            pf.write_text("-- base\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(oma), "add", "."], check=True)
            subprocess.run(["git", "-C", str(oma), "commit", "-q", "-m", "init"], check=True)
            pf.write_text("-- dirty\n", encoding="utf-8")
            os.utime(pf, (now - 600.0, now - 600.0))
            return pf

        self.cfg.data["pools"] = [{"name": "default", "harness": "codex", "workers": 2, "worker_names": ["a", "b"]}]
        pf_a = _init_wt("a")
        pf_b = _init_wt("b")
        wt_res = hygiene._clean_unclaimed_solver_worktrees(
            self.cfg,
            active_claim_workers={"b"},
            active_compile_workers=set(),
            recent_write_guard_sec=300.0,
            now=now,
        )
        self.assertEqual(wt_res["workers_cleaned"], ["a"])
        self.assertEqual(pf_a.read_text(encoding="utf-8"), "-- base\n")
        self.assertEqual(pf_b.read_text(encoding="utf-8"), "-- dirty\n")

        # 5) _quarantine_stale_batch_queue_rows keeps 2h rows (never blindly drops at 1h) and quarantines >6h rows
        bdir = self.cfg.paths.root / "workers" / "submitter" / "open-math-agents" / ".oma" / "batch"
        bdir.mkdir(parents=True, exist_ok=True)
        (bdir / "queue.tsv").write_text(
            "\n".join(
                [
                    f"{int(now - 7200)}\treductions/young.R1.lean\taaa\tyoung\tnone",
                    f"{int(now - 30)}\tproofs/fresh.lean\tccc\tfresh\tnone",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        q_young = hygiene._quarantine_stale_batch_queue_rows(self.cfg, now=now)
        self.assertEqual(q_young["quarantined_rows"], 0)
        (bdir / "queue.tsv").write_text(
            "\n".join(
                [
                    f"{int(now - 8 * 3600)}\treductions/stuck.R1.lean\taaa\tstuck\tnone",
                    f"{int(now - 8 * 3600)}\tproofs/stuck.R1.H1.lean\tbbb\tstuck.R1.H1\tnone",
                    f"{int(now - 30)}\tproofs/fresh.lean\tccc\tfresh\tnone",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        q_res = hygiene._quarantine_stale_batch_queue_rows(self.cfg, now=now)
        self.assertEqual(q_res["quarantined_rows"], 2)
        self.assertIn("fresh.lean", (bdir / "queue.tsv").read_text(encoding="utf-8"))
        self.assertNotIn("stuck.R1", (bdir / "queue.tsv").read_text(encoding="utf-8"))
        self.assertIn("stuck.R1.H1.lean", (bdir / "quarantined.tsv").read_text(encoding="utf-8"))

        # 6) Staggered wakeup caps restarts to <=3 per hygiene tick
        crash_log = self.cfg.paths.root / "crash_stagger.log"
        crash_log.write_text("Worker exited unexpectedly.\n", encoding="utf-8")
        rt_6dead = {
            "pools": [
                {
                    "name": "default",
                    "harness": "codex",
                    "paused": False,
                    "cooling_down": False,
                    "binary_available": True,
                    "running_count": 0,
                    "workers": [
                        {"worker": wid, "running": False, "cooling_down": False, "stale": True, "log_path": str(crash_log)}
                        for wid in ("a", "b", "c", "d", "e", "f")
                    ],
                }
            ]
        }
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt_6dead),
            mock.patch.object(dispatch_mod, "overseer_runtime_status", return_value={"overseers": []}),
            mock.patch.object(dispatch_mod, "start_pool_workers", return_value={"ok": True, "workers": []}) as m_start,
        ):
            hygiene.run_hygiene_tick(self.cfg, force_all=False)
        m_start.assert_called_once()
        started_set = m_start.call_args.kwargs.get("workers")
        self.assertIsNotNone(started_set)
        self.assertEqual(len(started_set), hygiene._MAX_WORKERS_WAKE_PER_TICK)

    def test_extract_fast_tags_strict_finite_bounds(self) -> None:
        from lts_fleet import discover

        bodies = {
            "H1": "∃ g : SimpleGraph (Fin 99), True",
            "H2": "∀ k > 20, ∃ B, k < B",
            "H3": "∀ n : ℕ, n < 2 ^ 50 → n = n",
            "H4": "∀ n : ℕ, n ≤ 10 ^ 18 → n = n",
            "H5": "∀ n : ℕ, 1 < n → n = n",
            "H6": "∀ n : ℕ, n ≤ 50 → n = n",
            "H7": "∀ x : Fin 12, x = x",
        }
        tags = discover.extract_fast_tags("", list(bodies.keys()), bodies)
        for bad in ("H1", "H2", "H3", "H4", "H5"):
            self.assertNotIn("FINITE", tags.get(bad, []), (bad, tags.get(bad)))
        for good in ("H6", "H7"):
            self.assertIn("FINITE", tags.get(good, []), (good, tags.get(good)))

    def test_attempt_notes_routing_cooldown_staging_compaction_and_migration(self) -> None:
        import contextlib
        import io
        from lts_fleet import claims, lean_ops

        # 1) release_problem routes objective defect -> skip_targets, open PR -> raced_cache, barrier -> attempt_notes
        self.assertTrue(claims.claim_problem(self.cfg, "a", "obj-1", skip_remote_check=True).ok)
        r_obj = claims.release_problem(self.cfg, "a", "obj-1", reason="false counterexample n=4")
        self.assertIn("logged skip", r_obj.message)
        self.assertIsNotNone(claims.find_fleet_skip(self.cfg, "obj-1"))

        self.assertTrue(claims.claim_problem(self.cfg, "a", "pr-1", skip_remote_check=True).ok)
        r_pr = claims.release_problem(self.cfg, "a", "pr-1", reason="Existing open GitHub PR 12345")
        self.assertIn("logged raced TTL", r_pr.message)
        self.assertIsNone(claims.find_fleet_skip(self.cfg, "pr-1"))
        self.assertIsNotNone(claims.find_raced_cache(self.cfg, "pr-1"))

        self.assertTrue(claims.claim_problem(self.cfg, "a", "note-1.R1.H1", skip_remote_check=True).ok)
        r_note = claims.release_problem(self.cfg, "a", "note-1.R1.H1", reason="Tried induction; breaks_at: mod 7 carry; salvage: bound k<=6")
        self.assertIn("logged attempt note #1", r_note.message)
        self.assertIsNone(claims.find_fleet_skip(self.cfg, "note-1.R1.H1"))

        # 2) Attempt cooldown blocks immediate re-claim unless force_skip or helper-bearing rescue
        r_cd = claims.claim_problem(self.cfg, "b", "note-1.R1.H1", skip_remote_check=True)
        self.assertFalse(r_cd.ok)
        self.assertEqual(r_cd.exit_code, claims.RC_SKIP_LISTED)
        self.assertIn("ATTEMPT_COOLDOWN", r_cd.message)

        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            r_force = claims.claim_problem(self.cfg, "b", "note-1.R1.H1", force_skip=True, skip_remote_check=True)
        self.assertTrue(r_force.ok)
        self.assertIn("[prior-notes]", err_buf.getvalue())
        self.assertIn("mod 7 carry", err_buf.getvalue())

        # Dangling/undated helper rescue JSON does NOT bypass active cooldown; newer verified rescue with .lean does
        import hashlib

        rdir = self.cfg.paths.rescue_dir
        rdir.mkdir(parents=True, exist_ok=True)
        claims.release_problem(self.cfg, "b", "note-1.R1.H1")
        (rdir / "note-1.R1.H1.json").write_text(
            json.dumps({"problem_id": "note-1.R1.H1", "status": "open", "analysis": {"proven_helper_count": 2}}),
            encoding="utf-8",
        )
        r_undated = claims.claim_problem(self.cfg, "b", "note-1.R1.H1", skip_remote_check=True)
        self.assertFalse(r_undated.ok)
        self.assertEqual(r_undated.exit_code, claims.RC_SKIP_LISTED)
        lean_bytes = b"lemma h1 : True := trivial\nlemma h2 : True := trivial\n"
        (rdir / "note-1.R1.H1.lean").write_bytes(lean_bytes)
        (rdir / "note-1.R1.H1.json").write_text(
            json.dumps(
                {
                    "problem_id": "note-1.R1.H1",
                    "status": "open",
                    "lean_file": "note-1.R1.H1.lean",
                    "sha256": hashlib.sha256(lean_bytes).hexdigest(),
                    "size_bytes": len(lean_bytes),
                    "created_epoch": time.time() + 5.0,
                    "analysis": {"proven_helper_count": 2},
                }
            ),
            encoding="utf-8",
        )
        self.assertTrue(claims.claim_problem(self.cfg, "b", "note-1.R1.H1", skip_remote_check=True).ok)
        claims.release_problem(self.cfg, "b", "note-1.R1.H1")

        # 3) stage_target writes <pid>.fleet_notes.md for worker
        w_oma = self.cfg.paths.worker_oma("b")
        w_fc = self.cfg.paths.worker_fc("b")
        (w_oma / "reductions").mkdir(parents=True, exist_ok=True)
        (w_oma / "reductions" / "note-1.R1.lean").write_text("def H1 : Prop := True\n", encoding="utf-8")
        w_fc.mkdir(parents=True, exist_ok=True)
        with (
            mock.patch.object(lean_ops, "_fetch_agent_brief", return_value=None),
            mock.patch.object(lean_ops, "_generate_proof_skeleton", return_value=None),
            mock.patch.object(lean_ops, "load_backend", return_value=mock.MagicMock(name="local")),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            lean_ops.stage_target(self.cfg, "b", "note-1.R1.H1", compile_oleans=False, fetch_brief=True)
        fn_path = self.cfg.paths.worker_scratch("b") / "note-1.R1.H1.fleet_notes.md"
        self.assertTrue(fn_path.is_file())
        self.assertIn("mod 7 carry", fn_path.read_text(encoding="utf-8"))

        # 4) compact_attempt_notes keeps newest max_per_problem entries
        for i in range(6):
            claims.add_attempt_note(self.cfg, "cap-1", "a", f"attempt {i}", cooldown_sec=0.0, now=1_700_000_000.0 + i)
        comp = claims.compact_attempt_notes(self.cfg, max_per_problem=3)
        self.assertEqual(comp["dropped"], 3)
        notes_left = claims.get_problem_attempt_notes(self.cfg, "cap-1", max_notes=10)
        self.assertEqual(len(notes_left), 3)
        self.assertEqual(notes_left[0]["note"], "attempt 5")

        # 5) migrate_subjective_skips_to_attempt_notes splits skip_targets cleanly
        self.cfg.paths.skip_file.write_text(
            "\n".join(
                [
                    json.dumps({"problem": "m-obj", "solver": "a", "reason": "false counterexample at n=2"}),
                    json.dumps({"problem": "m-pr", "solver": "a", "reason": "Confirmed open PR 99999 covers it"}),
                    json.dumps({"problem": "m-open", "solver": "a", "reason": "open conjecture research barrier"}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        mig = claims.migrate_subjective_skips_to_attempt_notes(self.cfg)
        self.assertEqual(mig["kept_objective"], 1)
        self.assertEqual(mig["migrated_open_pr"], 1)
        self.assertEqual(mig["migrated_attempt_notes"], 1)
        self.assertIsNotNone(claims.find_fleet_skip(self.cfg, "m-obj"))
        self.assertIsNone(claims.find_fleet_skip(self.cfg, "m-pr"))
        self.assertIsNone(claims.find_fleet_skip(self.cfg, "m-open"))
        m_notes = claims.get_problem_attempt_notes(self.cfg, "m-open")
        self.assertEqual(len(m_notes), 1)
        self.assertEqual(m_notes[0]["cooldown_until_epoch"], 0.0)

    def test_submitter_site_hold_resets_on_digest_change(self) -> None:
        import contextlib
        import io
        from lts_fleet import submitter

        sub_oma = self.cfg.paths.submitter_oma("submitter")
        sub_fc = self.cfg.paths.submitter_fc("submitter")
        bdir = sub_oma / ".oma" / "batch"
        bdir.mkdir(parents=True, exist_ok=True)
        sub_fc.mkdir(parents=True, exist_ok=True)
        (bdir / "queue.tsv").write_text("1000\tproofs/held.lean\t" + ("a" * 40) + "\theld\tnone\n", encoding="utf-8")

        # Run 1: held row triggers site_hold_active & 900s+ cooldown.
        # Add a brand-new proof row between sends -> loop MUST reset site_hold_active and flush again within 30s!
        send_calls: list[int] = []
        stop_flag = [False]
        mono_t = [1000.0]

        def _fake_send(*_args, **_kwargs):
            send_calls.append(1)
            if len(send_calls) == 1:
                (bdir / "queue.tsv").write_text(
                    "1000\tproofs/held.lean\t" + ("a" * 40) + "\theld\tnone\n"
                    "1001\tproofs/new_proof.lean\t" + ("b" * 40) + "\tnew_proof\tnone\n",
                    encoding="utf-8",
                )
            else:
                stop_flag[0] = True
            return (0, "waits until 2027-01-01")

        def _fake_mono():
            mono_t[0] += 35.0
            return mono_t[0]

        with (
            mock.patch.object(submitter, "_run_oma_send", side_effect=_fake_send),
            mock.patch.object(submitter, "_acquire_send_lock", return_value="tok"),
            mock.patch.object(submitter, "_release_send_lock", return_value=None),
            mock.patch.object(submitter, "_prune_conflicted_atomic_rows_before_send", return_value=[]),
            mock.patch.object(submitter, "_stop_sentinel_matches_self", side_effect=lambda *_a, **_kw: stop_flag[0]),
            mock.patch("lts_fleet.submitter.time.monotonic", side_effect=_fake_mono),
            mock.patch("lts_fleet.submitter.time.sleep", side_effect=lambda _s: None),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            submitter.run_submitter_daemon(self.cfg, sub_name="submitter", poll_sec=1, once=False)
        self.assertGreaterEqual(len(send_calls), 2, send_calls)

    def test_overseer_daemon_revival_passes_worker_and_staggers(self) -> None:
        from lts_fleet.harnesses import dispatch as dispatch_mod

        self.cfg.data["pools"] = [
            {"name": "default", "harness": "claude-code", "workers": 5, "worker_names": ["m", "n", "o", "p", "q"]}
        ]
        self.cfg.data["overseer"] = {"per_harness": True}
        self.cfg.save()
        lp = self.cfg.paths.root / "worker_m.log"
        lp.write_text("clean exit\n", encoding="utf-8")
        rt_5dead = {
            "pools": [
                {
                    "name": "default",
                    "harness": "claude-code",
                    "paused": False,
                    "cooling_down": False,
                    "binary_available": True,
                    "running_count": 0,
                    "workers": [
                        {"worker": wid, "running": False, "cooling_down": False, "stale": True, "log_path": str(lp)}
                        for wid in ("m", "n", "o", "p", "q")
                    ],
                }
            ]
        }
        seen_workers_arg: list[str] = []

        def _fake_backoff(_cfg, _lp, *, now=None, idle_cooldown_sec=900.0, worker=""):
            seen_workers_arg.append(worker)
            return 0.0

        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=rt_5dead),
            mock.patch.object(dispatch_mod, "idle_exit_backoff_remaining_sec", side_effect=_fake_backoff),
            mock.patch.object(dispatch_mod, "start_pool_workers", return_value={"ok": True, "workers": []}) as m_start,
            mock.patch.object(dispatch_mod, "build_overseer_launch_bundle", return_value={"command": [], "binary_available": False, "env": {}}),
            mock.patch.object(dispatch_mod, "_ensure_claude_workspace_mcp", return_value=None),
        ):
            dispatch_mod.run_overseer_loop(self.cfg, harness="claude-code", max_cycles=1)
        self.assertEqual(seen_workers_arg, ["m", "n", "o", "p", "q"])
        m_start.assert_called_once()
        self.assertEqual(len(m_start.call_args.kwargs.get("workers") or ()), dispatch_mod._MAX_OVERSEER_WAKE_PER_TICK)

    def test_objective_permanent_skip_reason_precision(self) -> None:
        from lts_fleet import claims

        for should_be_note in (
            "No counterexample through n=317 (base-2 test).",
            "No small counterexample found up to 10^6.",
            "No decisive counterexample after 92,500 markets.",
            "A counterexample needs large pseudocharacter.",
            "any distinct-size counterexample must be finite.",
            "For p(false,·)=(.01,1), p(true,·)=(.99,0), a disagreement dies.",
            "Arhangelskii Problem 2 asks for an unconditional ZFC construction.",
            "Exact all-n Landau bound already proved by Deleglise and Nicolas, arXiv:1009.2944.",
            "Check [false, true, true] case.",
        ):
            self.assertFalse(claims.is_objective_permanent_skip_reason(should_be_note), should_be_note)

        for should_be_skip in (
            "False at n=1 since 1 < p <= 1.",
            "False. Choose G p r := True.",
            "Misstatement tracked by upstream issue #161438.",
            "Statement is unfaithful to source problem.",
            "sorryAx_tainted root",
            "ZFC-independent under CH vs MA",
            "OOM at 18 GB RSS during kernel verify",
            "Identical permutation theorem already merged Dec 20 as oeis-a356431.R1.H1",
            "Explicit counterexample at k=7",
            "Disproved by witness n=12",
        ):
            self.assertTrue(claims.is_objective_permanent_skip_reason(should_be_skip), should_be_skip)


if __name__ == "__main__":
    unittest.main()
