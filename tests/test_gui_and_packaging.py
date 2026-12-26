"""Offline unit & integration tests for the v0.3.0 local GUI, Setup Wizard, Settings, and portable packager."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_release_bundle as brb
from lts_fleet import __version__
from lts_fleet.config import FleetConfig
from lts_fleet.events import read_inbox
from lts_fleet.gui_server import create_gui_server
from lts_fleet.resources import HostSnapshot, host_boot_id, process_start_id
from lts_fleet.service import FleetService, validate_settings_payload
from lts_fleet.setup_init import collect_doctor_report, ensure_ssh_key

_ENV_KEYS = (
    "OMA_GITHUB_HANDLE",
    "LTS_AGGRESSIVENESS",
    "LTS_FLEET_CONFIG",
    "OMA_SUBMIT",
    "OMA_SUBMIT_KEY",
    "ELAN_HOME",
)


class _NoRedirectClient:
    """Thin stdlib http.client helper preserving exact status codes, headers, and custom Host/Origin."""

    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        try:
            hdrs = dict(headers or {})
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, data
        finally:
            conn.close()


class GuiAndPackagingTests(unittest.TestCase):
    def setUp(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k not in _ENV_KEYS}
        ep = mock.patch.dict(os.environ, clean_env, clear=True)
        ep.start()
        self.addCleanup(ep.stop)

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.ws = Path(self._tmp.name) / "ws"
        self.ws.mkdir()
        self.cfg_path = self.ws / "fleet.config.json"
        self.cfg = FleetConfig(
            {
                "github_handle": "testuser",
                "workspace_dir": str(self.ws),
                "worker_count": 3,
                "worker_names": ["a", "b", "c"],
                "submitter_count": 1,
                "aggressiveness": "balanced",
            },
            self.cfg_path,
        )
        self.cfg.save()
        self.cfg.paths.ensure_runtime_dirs()
        for w in ("a", "b", "c"):
            (self.cfg.paths.worker_oma(w) / "proofs").mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.worker_fc(w)).mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.worker_scratch(w)).mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch").mkdir(parents=True, exist_ok=True)

    def _start_server(self, cfg_path: Path | None = None) -> tuple[object, _NoRedirectClient, str]:
        srv = create_gui_server(cfg_path or self.cfg_path, host="127.0.0.1", port=0, auth_token="test-session-tok-123")
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()

        def _cleanup() -> None:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)

        self.addCleanup(_cleanup)
        return srv, _NoRedirectClient(srv.bound_host, srv.bound_port), srv.auth_token

    # ---------- 1. Settings validation & reload impact ----------

    def test_settings_validation_and_reload_impact(self) -> None:
        base = self.cfg.data
        # Reject invalid fields cleanly
        _, errs = validate_settings_payload(
            {
                "github_handle": "bad handle!",
                "aggressiveness": "turbo",
                "worker_count": 99,
                "submitter_count": True,
                "resources": {
                    "max_concurrent_compiles": 0,
                    "lean_memory_mb": 512,
                    "poll_interval_sec": 0.01,
                },
                "submission": {"mode": "ftp", "ssh_key_path": "bad\x00path"},
                "discovery": {"max_depth": 4, "block_depth_gte": 4},
                "overseer": {
                    "claim_warn_minutes": 40,
                    "claim_stale_minutes": 20,
                    "nudge_command_argv": "echo hi",
                },
            },
            base,
        )
        for key in (
            "github_handle",
            "aggressiveness",
            "worker_count",
            "submitter_count",
            "resources.max_concurrent_compiles",
            "resources.lean_memory_mb",
            "resources.poll_interval_sec",
            "submission.mode",
            "submission.ssh_key_path",
            "discovery.block_depth_gte",
            "overseer.claim_stale_minutes",
            "overseer.nudge_command_argv",
        ):
            self.assertIn(key, errs, f"Expected validation error for {key}, got {errs}")

        # Valid update: resize workers 3 -> 5 (auto-resizes default names), switch mode to quiet, preserve backend
        self.cfg.data["backend"] = {"provider": "custom.mod:Backend", "options": {"k": 1}}
        self.cfg.save()
        svc = FleetService(self.cfg_path)
        res = svc.save_settings(
            {
                "aggressiveness": "quiet",
                "worker_count": 5,
                "worker_names": ["a", "b", "c"],  # unchanged from old defaults -> auto-expands to 5
                "submitter_count": 2,
                "resources": {
                    "max_concurrent_compiles": "auto",
                    "lean_threads": 2,
                    "lean_memory_mb": 6144,
                    "ram_reserve_gb": 5.5,
                },
                "submission": {"mode": "pr"},
                "overseer": {"nudge_command_argv": ["python3", "notify.py"]},
            }
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["config"]["worker_names"], ["a", "b", "c", "d", "e"])
        self.assertEqual(res["config"]["worker_count"], 5)
        self.assertEqual(res["config"]["aggressiveness"], "quiet")
        self.assertEqual(res["config"]["resources"]["lean_threads"], 2)
        self.assertEqual(res["config"]["backend"]["provider"], "custom.mod:Backend")
        self.assertIn("aggressiveness", res["reload_impact"]["hot_reloaded"])
        self.assertIn("resources", res["reload_impact"]["hot_reloaded"])
        self.assertTrue((self.ws / "fleet.config.json.bak").is_file())
        self.assertTrue((self.ws / "submit.env").is_file())
        self.assertIn("OMA_SUBMIT=pr", (self.ws / "submit.env").read_text(encoding="utf-8"))

    # ---------- 2. Local GUI HTTP security (Host, Origin, Token, Static Allowlist) ----------

    def test_gui_http_security_host_origin_token_and_static_allowlist(self) -> None:
        with self.assertRaises(ValueError):
            create_gui_server(self.cfg_path, host="0.0.0.0", port=0)

        srv, client, tok = self._start_server()

        # Health check works unauthenticated
        st, hdrs, body = client.request("GET", "/api/health")
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(body)["ok"])
        self.assertIn("script-src 'self'", hdrs.get("content-security-policy", ""))
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")

        # Root requires token or cookie
        st, _, _ = client.request("GET", "/")
        self.assertEqual(st, 401)
        st, _, _ = client.request("GET", "/?token=wrong")
        self.assertEqual(st, 401)

        # Valid query token sets SameSite=Strict cookie & redirects to /
        st, hdrs, _ = client.request("GET", f"/?token={tok}")
        self.assertEqual(st, 302)
        self.assertEqual(hdrs.get("location"), "/")
        self.assertIn(f"lts_token={tok}", hdrs.get("set-cookie", ""))
        self.assertIn("SameSite=Strict", hdrs.get("set-cookie", ""))

        # Root with cookie serves index.html
        st, hdrs, body = client.request("GET", "/", headers={"Cookie": f"lts_token={tok}"})
        self.assertEqual(st, 200)
        self.assertIn(b"LeftToSolve Fleet", body)
        self.assertIn(b"Built-In Active Overseer", body)

        # API rejects missing token & bad Host (DNS rebinding)
        st, _, _ = client.request("GET", "/api/overview")
        self.assertEqual(st, 401)
        st, _, _ = client.request(
            "GET",
            "/api/overview",
            headers={"Host": f"evil.example:{srv.bound_port}", "X-LTS-Token": tok},
        )
        self.assertEqual(st, 403)

        # POST rejects cookie-only auth (CSRF defense) and cross-origin Origin header
        st, _, _ = client.request(
            "POST",
            "/api/fleet/pause",
            headers={"Cookie": f"lts_token={tok}", "Content-Type": "application/json"},
            body=b"{}",
        )
        self.assertEqual(st, 401)

        st, _, _ = client.request(
            "POST",
            "/api/fleet/pause",
            headers={
                "X-LTS-Token": tok,
                "Origin": "http://evil.example",
                "Content-Type": "application/json",
            },
            body=b"{}",
        )
        self.assertEqual(st, 403)

        # Static allowlist blocks path traversal and serves bundled assets
        st, _, _ = client.request("GET", "/static/../config.py")
        self.assertEqual(st, 404)
        for asset in ("app.css", "app.js", "favicon.svg"):
            st, _, abody = client.request("GET", f"/static/{asset}")
            self.assertEqual(st, 200, asset)
            self.assertGreater(len(abody), 100)

    # ---------- 3. End-to-end GUI API (Overview, Gate, Overseer, Prompts, Controls, Settings) ----------

    def test_gui_overview_overseer_prompts_and_controls_end_to_end(self) -> None:
        # Place a live compile slot lock + wait ticket so Overview gate snapshot renders both
        slot_lock = self.cfg.paths.slots_dir / "slot_00.lock"
        slot_lock.write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "boot_id": host_boot_id(),
                    "proc_start": process_start_id(os.getpid()),
                    "token": "abc",
                    "label": "compile:a",
                    "ts": time.time() - 5.0,
                }
            ),
            encoding="utf-8",
        )
        wait_ticket = self.cfg.paths.slots_dir / "wait_1000_1_abc.ticket"
        wait_ticket.write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "boot_id": host_boot_id(),
                    "proc_start": process_start_id(os.getpid()),
                    "label": "compile:b",
                    "ts": time.time() - 2.0,
                }
            ),
            encoding="utf-8",
        )
        # Write a flagged proof for spot-check and an aged scratch file for prune
        bad_proof = self.cfg.paths.worker_oma("a") / "proofs" / "demo-1.lean"
        bad_proof.write_text("theorem OMA.solution : True := by native_decide\n", encoding="utf-8")
        old_scr = self.cfg.paths.worker_scratch("a") / "stale.lean"
        old_scr.write_text("-- old", encoding="utf-8")
        old_ts = time.time() - 72 * 3600
        os.utime(old_scr, (old_ts, old_ts))
        (self.cfg.paths.daemon_logs_dir / "refresher.log").write_text("line1\nline2\n", encoding="utf-8")

        fake_snap = HostSnapshot("linux", 16, 64.0, 42.0, 22.0, 34.4, load_1m=1.25)
        with mock.patch("lts_fleet.service.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=fake_snap):
            srv, client, tok = self._start_server()
            auth_h = {"X-LTS-Token": tok, "Content-Type": "application/json", "Origin": srv.base_url}

            # Overview
            st, _, raw = client.request("GET", "/api/overview", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            ov = json.loads(raw)
            self.assertEqual(ov["version"], __version__)
            self.assertEqual(ov["compile_gate"]["active_count"], 1)
            self.assertEqual(ov["compile_gate"]["waiting_count"], 1)
            self.assertEqual(ov["compile_gate"]["active_slots"][0]["label"], "compile:a")
            self.assertEqual(len(ov["profiles"]), 3)

            # Speed mode switch
            st, _, raw = client.request("POST", "/api/fleet/speed", headers=auth_h, body=json.dumps({"aggressiveness": "quiet"}).encode())
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["config"]["aggressiveness"], "quiet")

            # Pause & Resume
            st, _, _ = client.request("POST", "/api/fleet/pause", headers=auth_h, body=json.dumps({"reason": "ui_test"}).encode())
            self.assertEqual(st, 200)
            self.assertTrue(self.cfg.paths.paused_flag.is_file())
            st, _, _ = client.request("POST", "/api/fleet/resume", headers=auth_h, body=b"{}")
            self.assertEqual(st, 200)
            self.assertFalse(self.cfg.paths.paused_flag.is_file())

            # Spot-check catches native_decide
            st, _, raw = client.request("POST", "/api/overseer/spot-check", headers=auth_h, body=json.dumps({"recent_minutes": 60}).encode())
            self.assertEqual(st, 200)
            sc = json.loads(raw)
            self.assertGreaterEqual(sc["flagged_files"], 1)

            # Nudge worker a & reject unknown worker
            st, _, _ = client.request(
                "POST",
                "/api/overseer/nudge",
                headers=auth_h,
                body=json.dumps({"worker": "a", "severity": "urgent", "message": "Remove native_decide"}).encode(),
            )
            self.assertEqual(st, 200)
            self.assertEqual(len(read_inbox(self.cfg, "a", unread_only=True)), 1)

            st, _, _ = client.request(
                "POST",
                "/api/overseer/nudge",
                headers=auth_h,
                body=json.dumps({"worker": "zz", "severity": "warn", "message": "bad"}).encode(),
            )
            self.assertEqual(st, 400)

            # Prune scratch via API
            st, _, raw = client.request("POST", "/api/overseer/prune-scratch", headers=auth_h, body=json.dumps({"older_than_hours": 24}).encode())
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["files"], 1)

            # Prompts API (Required Pillar #1 Overseer + per-worker Solvers)
            st, _, raw = client.request("GET", "/api/prompts?regenerate=1", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            pr = json.loads(raw)
            self.assertTrue(pr["overseer"]["required"])
            self.assertTrue(pr["overseer"]["exists"])
            self.assertIn("Active Fleet Overseer", pr["overseer"]["content"])
            self.assertEqual(len(pr["solvers"]), 3)
            self.assertNotIn("<WORKER_ID>", pr["solvers"][0]["content"])

            # Daemon log tail & traversal block
            st, _, raw = client.request("GET", "/api/daemons/log?name=refresher", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["lines"], ["line1", "line2"])
            st, _, _ = client.request("GET", "/api/daemons/log?name=../secret", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 400)

    # ---------- 4. Cold-start workspace safety, Doctor, SSH key, and Wizard Provision Job ----------

    def test_wizard_cold_start_doctor_ssh_key_and_background_provision(self) -> None:
        fresh_ws = Path(self._tmp.name) / "brand_new_ws"
        fresh_ws.mkdir()
        srv, client, tok = self._start_server(fresh_ws / "fleet.config.json")
        auth_h = {"X-LTS-Token": tok, "Content-Type": "application/json", "Origin": srv.base_url}

        # Cold-start overview must NOT create claims/ or fleet.config.json prematurely
        st, _, raw = client.request("GET", "/api/overview", headers={"X-LTS-Token": tok})
        self.assertEqual(st, 200)
        ov = json.loads(raw)
        self.assertFalse(ov["has_config"])
        self.assertFalse(ov["initialized"])
        self.assertFalse((fresh_ws / "claims").exists())

        # Structured doctor report
        fake_snap = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.service.probe_host", return_value=fake_snap):
            rep = collect_doctor_report(FleetConfig({}, fresh_ws / "fleet.config.json"))
            self.assertIn("checks", rep)
            self.assertIn("prerequisites_ok", rep)
            self.assertFalse(rep["has_config"])

            # Background wizard provision with skip_clone=True
            st, _, raw = client.request(
                "POST",
                "/api/wizard/provision",
                headers=auth_h,
                body=json.dumps(
                    {
                        "workspace_dir": str(fresh_ws),
                        "github_handle": "wizarduser",
                        "aggressiveness": "balanced",
                        "worker_count": 4,
                        "submitter_count": 1,
                        "submission_mode": "site",
                        "skip_clone": True,
                    }
                ).encode(),
            )
            self.assertEqual(st, 202)
            deadline = time.monotonic() + 10.0
            final_job = {}
            while time.monotonic() < deadline:
                st2, _, raw2 = client.request("GET", "/api/wizard/provision?since=0", headers={"X-LTS-Token": tok})
                self.assertEqual(st2, 200)
                final_job = json.loads(raw2)
                if final_job["status"] in ("done", "error"):
                    break
                time.sleep(0.05)
            self.assertEqual(final_job.get("status"), "done", final_job)
            self.assertTrue((fresh_ws / "fleet.config.json").is_file())
            self.assertTrue((fresh_ws / "prompts" / "ready" / "overseer.md").is_file())
            self.assertTrue((fresh_ws / "prompts" / "ready" / "solver-d.md").is_file())

        # ensure_ssh_key creates & reloads cleanly using mocked ssh-keygen
        key_p = Path(self._tmp.name) / "ssh_test" / "oma_test_ed25519"

        def _fake_run(cmd, **_kwargs):
            key_p.parent.mkdir(parents=True, exist_ok=True)
            key_p.write_text("MOCK_KEY_DATA\n", encoding="utf-8")
            Path(str(key_p) + ".pub").write_text("ssh-ed25519 AAAAC3NzaTest wizarduser\n", encoding="utf-8")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(self.cfg, "resolve_ssh_keygen", return_value="ssh-keygen"), \
             mock.patch("lts_fleet.setup_init._run", side_effect=_fake_run):
            k1 = ensure_ssh_key(self.cfg, "wizarduser", key_p, create=True)
            self.assertTrue(k1["ok"])
            self.assertTrue(k1["created"])
            self.assertIn("ssh-ed25519", k1["public_key"])
            k2 = ensure_ssh_key(self.cfg, "wizarduser", key_p, create=True)
            self.assertTrue(k2["ok"])
            self.assertFalse(k2["created"])

    # ---------- 5. Cross-OS Portable Release Bundle Packager & SHA256SUMS ----------

    def test_release_bundle_builder_cross_os_layouts_and_checksums(self) -> None:
        out_dir = Path(self._tmp.name) / "dist_out"
        wheel_p = Path(self._tmp.name) / f"lefttosolve_fleet-{__version__}-py3-none-any.whl"
        with zipfile.ZipFile(wheel_p, "w") as zf:
            zf.writestr("lts_fleet/__init__.py", f'__version__ = "{__version__}"\n')
            zf.writestr("lts_fleet/web/index.html", "<!doctype html><html></html>\n")
            zf.writestr(
                f"lefttosolve_fleet-{__version__}.data/data/share/lefttosolve-fleet/prompts/OVERSEER_PROMPT.md",
                "# Overseer\n",
            )

        # Build mock Windows CPython root (including Lib/test to confirm pruning)
        win_py = Path(self._tmp.name) / "py_win"
        (win_py / "Lib" / "test").mkdir(parents=True)
        (win_py / "Lib" / "test" / "big_test.py").write_text("x = 1\n", encoding="utf-8")
        (win_py / "Lib" / "site-packages").mkdir(parents=True)
        (win_py / "python.exe").write_bytes(b"MZ")

        win_zip = brb.build_bundle(
            target="windows-x64",
            wheel_path=wheel_p,
            python_dir=win_py,
            out_dir=out_dir,
            version=__version__,
        )
        self.assertEqual(win_zip.name, f"lefttosolve-fleet-v{__version__}-windows-x64.zip")
        with zipfile.ZipFile(win_zip, "r") as zf:
            names = set(zf.namelist())
        prefix = f"lefttosolve-fleet-v{__version__}-windows-x64"
        self.assertIn(f"{prefix}/LeftToSolve Fleet.cmd", names)
        self.assertIn(f"{prefix}/bin/lts-fleet.cmd", names)
        self.assertIn(f"{prefix}/bin/lts-fleet", names)
        self.assertIn(f"{prefix}/runtime/Lib/site-packages/lts_fleet/web/index.html", names)
        self.assertIn(f"{prefix}/runtime/share/lefttosolve-fleet/prompts/OVERSEER_PROMPT.md", names)
        self.assertFalse(any("/Lib/test/" in n for n in names), "Lib/test should be pruned")

        # Build mock POSIX CPython root for macOS & Linux
        posix_py = Path(self._tmp.name) / "py_posix"
        (posix_py / "bin").mkdir(parents=True)
        (posix_py / "bin" / "python3").write_text("#!/bin/sh\n", encoding="utf-8")
        (posix_py / "lib" / "python3.12" / "site-packages").mkdir(parents=True)
        (posix_py / "lib" / "python3.12" / "test").mkdir(parents=True)
        (posix_py / "lib" / "python3.12" / "test" / "dummy.py").write_text("x=1\n", encoding="utf-8")

        for mac_target in ("macos-arm64", "macos-x64"):
            mac_tgz = brb.build_bundle(
                target=mac_target,
                wheel_path=wheel_p,
                python_dir=posix_py,
                out_dir=out_dir,
                version=__version__,
            )
            with tarfile.open(mac_tgz, "r:gz") as tf:
                members = {m.name: m for m in tf.getmembers()}
            mp = f"lefttosolve-fleet-v{__version__}-{mac_target}"
            self.assertIn(f"{mp}/LeftToSolve Fleet.app/Contents/Info.plist", members)
            app_exec = members[f"{mp}/LeftToSolve Fleet.app/Contents/MacOS/LeftToSolve Fleet"]
            self.assertTrue(bool(app_exec.mode & 0o111))
            self.assertTrue(bool(members[f"{mp}/bin/lts-fleet"].mode & 0o111))
            self.assertIn(f"{mp}/runtime/share/lefttosolve-fleet/prompts/OVERSEER_PROMPT.md", members)
            self.assertFalse(any("/test/" in n for n in members))

        lin_tgz = brb.build_bundle(
            target="linux-x64",
            wheel_path=wheel_p,
            python_dir=posix_py,
            out_dir=out_dir,
            version=__version__,
        )
        with tarfile.open(lin_tgz, "r:gz") as tf:
            members = {m.name: m for m in tf.getmembers()}
        lp = f"lefttosolve-fleet-v{__version__}-linux-x64"
        self.assertTrue(bool(members[f"{lp}/lefttosolve-fleet-gui"].mode & 0o111))
        self.assertTrue(bool(members[f"{lp}/install-desktop-entry.sh"].mode & 0o111))
        self.assertTrue(bool(members[f"{lp}/bin/lts-fleet"].mode & 0o111))

        # Verify SHA256SUMS.txt matches every generated archive
        sums_path = brb.write_sha256sums(out_dir)
        lines = [ln for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 4)
        for line in lines:
            digest, fname = line.split("  ", 1)
            actual = hashlib.sha256((out_dir / fname).read_bytes()).hexdigest()
            self.assertEqual(digest, actual)


if __name__ == "__main__":
    unittest.main(verbosity=2)
