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


if __name__ == "__main__":
    unittest.main()
