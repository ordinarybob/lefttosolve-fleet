"""Offline unit & integration tests for the v0.4.0 local GUI, Setup Wizard, Settings, remote backends, release hygiene, and portable packager."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import io
import json
import os
import plistlib
import re
import shutil
import socket
import stat
import subprocess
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
from lts_fleet import cli
from lts_fleet.backend import (
    BackendHealth,
    CompileRequest,
    CompileResult,
    QueueRefreshRequest,
    QueueRefreshResult,
    VerifyRequest,
    VerifyResult,
)
from lts_fleet.backends import (
    CompileWorkerServer,
    HTTPCompileBackend,
    HybridBackend,
    SSHCompileBackend,
    compute_remote_slots,
    has_functional_local_lake,
    inject_transfer_batch_blobs,
    is_oma_tree_fresh,
    strip_lean_guillemets,
    write_if_changed,
)
from lts_fleet.config import FleetConfig
from lts_fleet.events import log_event, read_inbox
from lts_fleet.gui_server import _API_ROUTE_METHODS, _FleetGuiHandler, create_gui_server
from lts_fleet.rescue import create_rescue_bundle
from lts_fleet.resources import HostSnapshot, host_boot_id, process_start_id
from lts_fleet.service import FleetService, validate_settings_payload
from lts_fleet.setup_init import collect_doctor_report, ensure_ssh_key
from lts_fleet.systematize import log_sys_nudge

_ENV_KEYS = (
    "OMA_GITHUB_HANDLE",
    "LTS_AGGRESSIVENESS",
    "LTS_FLEET_CONFIG",
    "OMA_SUBMIT",
    "OMA_SUBMIT_KEY",
    "ELAN_HOME",
    "LTS_WORKER_TOKEN",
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
        # On Windows loopback, an early server rejection (401/403/405/503) that closes the
        # socket before draining a non-empty POST body can emit TCP RST before getresponse()
        # reads the buffered status line; retry transiently on that specific loopback race.
        max_attempts = 3 if (sys.platform == "win32" and body) else 1
        for attempt in range(max_attempts):
            conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
            try:
                hdrs = dict(headers or {})
                conn.request(method, path, body=body, headers=hdrs)
                resp = conn.getresponse()
                data = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                return resp.status, resp_headers, data
            except (ConnectionAbortedError, ConnectionResetError):
                if attempt + 1 >= max_attempts:
                    raise
                time.sleep(0.01)
            finally:
                conn.close()
        raise AssertionError("unreachable")

    def raw_request(self, raw_bytes: bytes) -> tuple[int, dict[str, str], bytes]:
        """Send exact HTTP/1.1 bytes over TCP and parse status, lowercase headers, and body."""
        with socket.create_connection((self.host, self.port), timeout=10) as sock:
            sock.sendall(raw_bytes)
            chunks: list[bytes] = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        raw_resp = b"".join(chunks)
        head, _, body = raw_resp.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1").split("\r\n")
        status = int(lines[0].split(" ", 2)[1])
        hdrs: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return status, hdrs, body


class _StubRemoteBackend:
    """Minimal ComputeBackend stub exposing remote resource_status() telemetry."""

    name = "remote_stub"

    def __init__(self, active: int = 3, max_slots: int = 9):
        self._active = active
        self._max_slots = max_slots

    def compile(self, req: CompileRequest) -> CompileResult:
        return CompileResult(0, 0.1, 0.0, "ok", [], backend_name=self.name)

    def verify(self, req: VerifyRequest) -> VerifyResult:
        return VerifyResult(0, 0.1, 0.0, "ok", backend_name=self.name)

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        return QueueRefreshResult({}, {}, 0.1, backend_name=self.name)

    def resource_status(self) -> dict[str, int]:
        return {
            "compile_slots_active": self._active,
            "compile_slots_max": self._max_slots,
        }


def _ipv6_loopback_available() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::1", 0))
            return True
    except OSError:
        return False


def _is_crlf_only(data: bytes) -> bool:
    return b"\r\n" in data and b"\n" not in data.replace(b"\r\n", b"")


def _is_lf_only(data: bytes) -> bool:
    return b"\n" in data and b"\r\n" not in data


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
                "schema_version": 2,
                "github_handle": "testuser",
                "workspace_dir": str(self.ws),
                "pools": [
                    {
                        "name": "default",
                        "harness": "antigravity",
                        "model": "default",
                        "workers": 3,
                        "worker_names": ["a", "b", "c"],
                        "tier": "any",
                    }
                ],
                "submission": {"mode": "site", "submitters": 1},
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

    def _start_server(
        self,
        cfg_path: Path | None = None,
        *,
        host: str = "127.0.0.1",
        auth_token: str | None = "test-session-tok-123",
    ) -> tuple[object, _NoRedirectClient, str]:
        srv = create_gui_server(cfg_path or self.cfg_path, host=host, port=0, auth_token=auth_token)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()

        def _cleanup() -> None:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)
            srv.service.shutdown()
            srv.cleanup_redirect_dirs(final=True)

        self.addCleanup(_cleanup)
        return srv, _NoRedirectClient(srv.bound_host, srv.bound_port), srv.auth_token

    def _wait_for_provision(
        self,
        client: _NoRedirectClient,
        tok: str,
        *,
        timeout: float = 10.0,
    ) -> dict[str, object]:
        deadline = time.monotonic() + timeout
        final_job: dict[str, object] = {}
        while time.monotonic() < deadline:
            st, _, raw = client.request("GET", "/api/wizard/provision?since=0", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            final_job = json.loads(raw)
            if final_job.get("status") in ("done", "error"):
                return final_job
            time.sleep(0.05)
        return final_job

    # ---------- 1. Settings validation & reload impact ----------

    def test_settings_validation_and_reload_impact(self) -> None:
        base = self.cfg.data
        # Reject invalid fields and legacy v1 keys cleanly
        _, errs = validate_settings_payload(
            {
                "github_handle": "bad handle!",
                "aggressiveness": "turbo",
                "worker_count": 99,
                "worker_names": ["a", "b"],
                "submitter_count": True,
                "pools": [{"name": "bad pool!", "harness": "unknown", "workers": 99}],
                "resources": {
                    "max_concurrent_compiles": 0,
                    "lean_memory_mb": 512,
                    "poll_interval_sec": 0.01,
                },
                "submission": {"mode": "ftp", "submitters": True, "ssh_key_path": "bad\x00path"},
                "discovery": {"max_depth": 4, "block_depth_gte": 4},
                "hygiene": {"enabled": "yes", "interval_sec": 1},
                "overseer": {
                    "claim_warn_minutes": 40,
                    "claim_stale_minutes": 20,
                    "nudge_command_argv": "echo hi",
                },
                "backend": {
                    "provider": "bad provider!",
                    "fallback_local": "yes",
                    "nodes": [{"id": "", "transport": "carrier_pigeon"}],
                },
            },
            base,
        )
        for key in (
            "github_handle",
            "aggressiveness",
            "worker_count",
            "worker_names",
            "submitter_count",
            "pools",
            "resources.max_concurrent_compiles",
            "resources.lean_memory_mb",
            "resources.poll_interval_sec",
            "submission.mode",
            "submission.submitters",
            "submission.ssh_key_path",
            "discovery.block_depth_gte",
            "hygiene.enabled",
            "hygiene.interval_sec",
            "overseer.claim_stale_minutes",
            "overseer.nudge_command_argv",
            "backend.provider",
            "backend.fallback_local",
            "backend.nodes",
        ):
            self.assertIn(key, errs, f"Expected validation error for {key}, got {errs}")

        # Valid schema_version 2 update on default `local` backend: hot_reloaded includes aggressiveness, resources, overseer & hygiene
        svc = FleetService(self.cfg_path)
        res_local = svc.save_settings(
            {
                "aggressiveness": "quiet",
                "pools": [
                    {
                        "name": "default",
                        "harness": "antigravity",
                        "model": "default",
                        "workers": 5,
                        "tier": "any",
                    }
                ],
                "resources": {
                    "max_concurrent_compiles": "auto",
                    "lean_threads": 2,
                    "lean_memory_mb": 6144,
                    "ram_reserve_gb": 5.5,
                },
                "submission": {"mode": "pr", "submitters": 2},
                "hygiene": {"interval_sec": 45},
                "overseer": {"nudge_command_argv": ["python3", "notify.py"]},
            }
        )
        self.assertTrue(res_local["ok"], res_local)
        self.assertEqual(res_local["config"]["schema_version"], 2)
        self.assertEqual(res_local["config"]["pools"][0]["worker_names"], ["a", "b", "c", "d", "e"])
        self.assertEqual(res_local["config"]["pools"][0]["workers"], 5)
        self.assertEqual(res_local["config"]["submission"]["submitters"], 2)
        self.assertEqual(res_local["config"]["aggressiveness"], "quiet")
        self.assertEqual(res_local["config"]["resources"]["lean_threads"], 2)
        self.assertEqual(res_local["config"]["hygiene"]["interval_sec"], 45)
        self.assertEqual(res_local["config"]["backend"]["provider"], "local")
        self.assertIn("aggressiveness", res_local["reload_impact"]["hot_reloaded"])
        self.assertIn("resources", res_local["reload_impact"]["hot_reloaded"])
        self.assertIn("overseer", res_local["reload_impact"]["hot_reloaded"])
        self.assertIn("hygiene", res_local["reload_impact"]["hot_reloaded"])
        self.assertTrue((self.ws / "fleet.config.json.bak").is_file())
        self.assertTrue((self.ws / "submit.env").is_file())
        self.assertIn("OMA_SUBMIT=pr", (self.ws / "submit.env").read_text(encoding="utf-8"))

        # Editable & validated `backend` (`provider`, `fallback_local`, `nodes`)
        res_backend = svc.save_settings(
            {
                "backend": {
                    "provider": "hybrid",
                    "fallback_local": False,
                    "nodes": [
                        {"id": "local", "transport": "local", "tags": ["default"]},
                        {"id": "worker-1", "transport": "http", "url": "http://127.0.0.1:8742", "tags": ["fast"]},
                    ],
                }
            }
        )
        self.assertTrue(res_backend["ok"], res_backend)
        self.assertEqual(res_backend["config"]["backend"]["provider"], "hybrid")
        self.assertFalse(res_backend["config"]["backend"]["fallback_local"])
        self.assertEqual([n["id"] for n in res_backend["config"]["backend"]["nodes"]], ["local", "worker-1"])
        self.assertTrue(res_backend["reload_impact"]["restart_required"])

        # Non-local backend: aggressiveness & resources require restart (not hot_reloaded), overseer still hot-reloads
        res_remote = svc.save_settings(
            {
                "aggressiveness": "max",
                "resources": {"lean_threads": 3},
                "overseer": {"idle_warn_minutes": 30},
            }
        )
        self.assertTrue(res_remote["ok"], res_remote)
        self.assertEqual(res_remote["config"]["aggressiveness"], "max")
        self.assertNotIn("aggressiveness", res_remote["reload_impact"]["hot_reloaded"])
        self.assertNotIn("resources", res_remote["reload_impact"]["hot_reloaded"])
        self.assertIn("overseer", res_remote["reload_impact"]["hot_reloaded"])
        self.assertTrue(res_remote["reload_impact"]["restart_required"])

        # HTTP POST /api/settings rejects legacy v1 keys and invalid backend specs with 400
        srv, client, tok = self._start_server()
        auth_h = {"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"}
        for bad_payload, expected_err_key in (
            ({"worker_count": 4}, "worker_count"),
            ({"submitter_count": 2}, "submitter_count"),
            ({"worker_names": ["a", "b"]}, "worker_names"),
            ({"backend": {"provider": "invalid!!", "nodes": [{"id": "n1", "transport": "ftp"}]}}, "backend.provider"),
            ({"backend": {"nodes": [{"id": "dup", "transport": "local"}, {"id": "dup", "transport": "http"}]}}, "backend.nodes"),
        ):
            st, _, raw = client.request("POST", "/api/settings", headers=auth_h, body=json.dumps(bad_payload).encode())
            self.assertEqual(st, 400, f"Expected 400 for {bad_payload!r}, got {st} ({raw!r})")
            self.assertIn(expected_err_key, json.loads(raw).get("errors", {}))

    # ---------- 2. Local GUI HTTP security (Host, Origin, Token, Static Allowlist) ----------

    def test_gui_http_security_host_origin_token_and_static_allowlist(self) -> None:
        with self.assertRaises(ValueError):
            create_gui_server(self.cfg_path, host="0.0.0.0", port=0)

        srv, client, tok = self._start_server()
        bootstrap_nonce = srv.bootstrap_token
        self.assertNotEqual(bootstrap_nonce, tok)

        # Health check works unauthenticated with strict security headers
        st, hdrs, body = client.request("GET", "/api/health")
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(body)["ok"])
        self.assertIn("script-src 'self'", hdrs.get("content-security-policy", ""))
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
        self.assertEqual(hdrs.get("cache-control"), "no-store")

        # GET / serves static workspace-free index.html HTTP 200 with zero Set-Cookie (never mints cookies!)
        for root_path in ("/", "/index.html", "/?token=wrong", f"/?token={tok}"):
            st, hdrs, body = client.request("GET", root_path)
            self.assertEqual(st, 200, root_path)
            self.assertNotIn("set-cookie", hdrs, f"Unexpected Set-Cookie on {root_path}")
            self.assertIn(b"LeftToSolve Fleet", body)
            self.assertIn(b"Built-In Active Overseer", body)
            self.assertNotIn(str(self.ws).encode("utf-8"), body)
            self.assertNotIn(tok.encode("utf-8"), body)
            self.assertNotIn(bootstrap_nonce.encode("utf-8"), body)

        # ALL protected /api/* routes strictly require X-LTS-Token (reject missing, cookie-only, and bootstrap nonce)
        exempt_auth_routes = {"/api/health", "/api/auth/exchange", "/api/auth/relaunch"}
        checked_routes: set[str] = set()
        for route, methods in sorted(_API_ROUTE_METHODS.items()):
            if route in exempt_auth_routes:
                continue
            checked_routes.add(route)
            req_path = route
            if route == "/api/daemons/log":
                req_path = "/api/daemons/log?name=refresher"
            elif route == "/api/overseer/inbox":
                req_path = "/api/overseer/inbox?worker=a"
            for method in methods:
                body = b"{}" if method == "POST" else None
                base_hdrs = {"Content-Type": "application/json"} if method == "POST" else {}
                st, _, _ = client.request(method, req_path, headers=base_hdrs, body=body)
                self.assertEqual(st, 401, f"Expected 401 without token on {method} {route}")
                st, _, _ = client.request(
                    method,
                    req_path,
                    headers={**base_hdrs, "Cookie": f"lts_token={tok}"},
                    body=body,
                )
                self.assertEqual(st, 401, f"Expected 401 with cookie-only on {method} {route}")
                st, _, _ = client.request(
                    method,
                    req_path,
                    headers={**base_hdrs, "X-LTS-Token": bootstrap_nonce},
                    body=body,
                )
                self.assertEqual(st, 401, f"Expected 401 with bootstrap nonce on {method} {route}")
        self.assertGreaterEqual(len(checked_routes), 28)

        # Utilitarian GUI contract: manual micromanagement controls & stale Cursor strings must be absent from index.html & app.js
        _, _, html_raw = client.request("GET", "/")
        _, _, js_raw = client.request("GET", "/static/app.js")
        html_txt = html_raw.decode("utf-8")
        js_txt = js_raw.decode("utf-8")
        removed_controls = (
            "btn-run-spot-check",
            "btn-run-race-check",
            "chk-race-auto-nudge",
            "modal-nudge",
            "btn-open-nudge",
        )
        for ctrl_id in removed_controls:
            self.assertNotIn(ctrl_id, html_txt, f"Removed control {ctrl_id!r} must be absent from index.html")
            self.assertNotIn(ctrl_id, js_txt, f"Removed control {ctrl_id!r} must be absent from app.js")
        self.assertNotIn("Cursor", html_txt)
        self.assertNotIn("Cursor", js_txt)
        self.assertNotIn("cursor", html_txt.lower())
        self.assertNotIn("cursor", js_txt.lower())

        # POST /api/auth/exchange rejects bad nonce, redeems valid single-use bootstrap_token once, rejects replay
        st, _, _ = client.request(
            "POST",
            "/api/auth/exchange",
            headers={"Content-Type": "application/json", "Origin": srv.base_url},
            body=json.dumps({"bootstrap_token": "not-a-valid-nonce"}).encode(),
        )
        self.assertEqual(st, 401)

        st, hdrs, raw = client.request(
            "POST",
            "/api/auth/exchange",
            headers={"Content-Type": "application/json", "Origin": srv.base_url},
            body=json.dumps({"bootstrap_token": bootstrap_nonce}).encode(),
        )
        self.assertEqual(st, 200)
        self.assertNotIn("set-cookie", hdrs)
        exchanged = json.loads(raw)
        self.assertTrue(exchanged["ok"])
        self.assertEqual(exchanged["token"], tok)

        # Redeemed token authenticates /api/bootstrap cleanly
        st, _, raw = client.request("GET", "/api/bootstrap", headers={"X-LTS-Token": exchanged["token"]})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["version"], __version__)

        # Replaying the exact same bootstrap_token MUST fail with 401
        st, _, _ = client.request(
            "POST",
            "/api/auth/exchange",
            headers={"Content-Type": "application/json", "Origin": srv.base_url},
            body=json.dumps({"bootstrap_token": bootstrap_nonce}).encode(),
        )
        self.assertEqual(st, 401)

        # Bad Host header (DNS rebinding) & cross-origin Origin header rejected with 403
        st, _, _ = client.request(
            "GET",
            "/api/overview",
            headers={"Host": f"evil.example:{srv.bound_port}", "X-LTS-Token": tok},
        )
        self.assertEqual(st, 403)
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
        (self.cfg.paths.daemon_logs_dir / "hygiene.log").write_text("hygiene-tick-1\n", encoding="utf-8")

        fake_snap = HostSnapshot("linux", 16, 64.0, 42.0, 22.0, 34.4, load_1m=1.25)
        with mock.patch("lts_fleet.service.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=fake_snap):
            srv, client, tok = self._start_server()
            auth_h = {"X-LTS-Token": tok, "Content-Type": "application/json", "Origin": srv.base_url}

            # Overview (includes refresher, submitter, and hygiene daemons)
            st, _, raw = client.request("GET", "/api/overview", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            ov = json.loads(raw)
            self.assertEqual(ov["version"], __version__)
            self.assertEqual(ov["compile_gate"]["active_count"], 1)
            self.assertEqual(ov["compile_gate"]["waiting_count"], 1)
            self.assertEqual(ov["compile_gate"]["active_slots"][0]["label"], "compile:a")
            self.assertEqual(len(ov["profiles"]), 3)
            daemon_names = {d["name"] for d in ov["daemons"]["daemons"]}
            self.assertEqual(daemon_names, {"refresher", "submitter", "hygiene"})
            self.assertEqual(len(ov["daemons"]["daemons"]), 3)
            self.assertIn("hygiene", ov)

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

            # Prompts API: GET /api/prompts?regenerate=1 is strictly read-only (neither creates nor overwrites!)
            overseer_md = self.cfg.paths.ready_prompts_dir / "overseer.md"
            self.assertFalse(overseer_md.exists())
            st, _, raw = client.request("GET", "/api/prompts?regenerate=1", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            pr_ro = json.loads(raw)
            self.assertTrue(pr_ro["overseer"]["required"])
            self.assertFalse(pr_ro["overseer"]["exists"])
            self.assertFalse(overseer_md.exists())

            # Existing overseer.md sentinel must NOT be overwritten by GET /api/prompts?regenerate=1
            overseer_md.parent.mkdir(parents=True, exist_ok=True)
            overseer_md.write_text("SENTINEL_READONLY_GUARD\n", encoding="utf-8")
            st, _, raw = client.request("GET", "/api/prompts?regenerate=1", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["overseer"]["content"], "SENTINEL_READONLY_GUARD\n")
            self.assertEqual(overseer_md.read_text(encoding="utf-8"), "SENTINEL_READONLY_GUARD\n")

            # POST /api/prompts/regenerate with X-LTS-Token + loopback Origin regenerates prompts cleanly
            st, _, raw = client.request("POST", "/api/prompts/regenerate", headers=auth_h, body=b"{}")
            self.assertEqual(st, 200)
            pr = json.loads(raw)
            self.assertTrue(pr["ok"])
            self.assertTrue(pr["overseer"]["required"])
            self.assertTrue(pr["overseer"]["exists"])
            self.assertIn("Active Fleet Overseer", pr["overseer"]["content"])
            self.assertIn("Active Fleet Overseer", overseer_md.read_text(encoding="utf-8"))
            self.assertEqual(len(pr["solvers"]), 3)
            self.assertNotIn("<WORKER_ID>", pr["solvers"][0]["content"])

            # Daemon log tail (refresher + hygiene) & traversal block
            st, _, raw = client.request("GET", "/api/daemons/log?name=refresher", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["lines"], ["line1", "line2"])
            st, _, raw = client.request("GET", "/api/daemons/log?name=hygiene", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["lines"], ["hygiene-tick-1"])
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

            # Background wizard provision with skip_clone=True (schema_version: 2)
            st, _, _ = client.request(
                "POST",
                "/api/wizard/provision",
                headers=auth_h,
                body=json.dumps(
                    {
                        "workspace_dir": str(fresh_ws),
                        "github_handle": "wizarduser",
                        "aggressiveness": "balanced",
                        "workers": 4,
                        "submitters": 1,
                        "harness": "antigravity",
                        "model": "default",
                        "tier": "any",
                        "submission_mode": "site",
                        "skip_clone": True,
                    }
                ).encode(),
            )
            self.assertEqual(st, 202)
            final_job = self._wait_for_provision(client, tok)
            self.assertEqual(final_job.get("status"), "done", final_job)
            self.assertTrue((fresh_ws / "fleet.config.json").is_file())
            prov_cfg = json.loads((fresh_ws / "fleet.config.json").read_text(encoding="utf-8"))
            self.assertEqual(prov_cfg["schema_version"], 2)
            self.assertEqual(prov_cfg["pools"][0]["workers"], 4)
            self.assertEqual(prov_cfg["submission"]["submitters"], 1)
            self.assertTrue((fresh_ws / "prompts" / "ready" / "overseer.md").is_file())
            self.assertTrue((fresh_ws / "prompts" / "ready" / "overseer-antigravity.md").is_file())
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
            zf.writestr(
                f"lefttosolve_fleet-{__version__}.dist-info/METADATA",
                f"Metadata-Version: 2.1\nName: lefttosolve-fleet\nVersion: {__version__}\n",
            )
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
        prefix = f"lefttosolve-fleet-v{__version__}-windows-x64"
        with zipfile.ZipFile(win_zip, "r") as zf:
            names = set(zf.namelist())
            self.assertIn(f"{prefix}/LeftToSolve Fleet.cmd", names)
            self.assertIn(f"{prefix}/bin/lts-fleet.cmd", names)
            self.assertIn(f"{prefix}/bin/lts-fleet-gui.cmd", names)
            self.assertIn(f"{prefix}/bin/lts-fleet", names)
            self.assertIn(f"{prefix}/bin/lts-fleet-gui", names)
            self.assertIn(f"{prefix}/runtime/Lib/site-packages/lts_fleet/web/index.html", names)
            self.assertIn(f"{prefix}/runtime/share/lefttosolve-fleet/prompts/OVERSEER_PROMPT.md", names)
            self.assertFalse(any("/Lib/test/" in n for n in names), "Lib/test should be pruned")
            # Windows .cmd files MUST use CRLF; Git Bash wrappers MUST use LF and dereference symlinks
            for cmd_rel in ("LeftToSolve Fleet.cmd", "bin/lts-fleet.cmd", "bin/lts-fleet-gui.cmd"):
                self.assertTrue(_is_crlf_only(zf.read(f"{prefix}/{cmd_rel}")), f"{cmd_rel} must use CRLF")
            for sh_rel in ("bin/lts-fleet", "bin/lts-fleet-gui"):
                sh_bytes = zf.read(f"{prefix}/{sh_rel}")
                self.assertTrue(_is_lf_only(sh_bytes), f"{sh_rel} must use LF")
                self.assertIn(b"readlink", sh_bytes, f"{sh_rel} must dereference symlinks")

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
            mp = f"lefttosolve-fleet-v{__version__}-{mac_target}"
            mac_rt = f"{mp}/LeftToSolve Fleet.app/Contents/Resources/runtime"
            with tarfile.open(mac_tgz, "r:gz") as tf:
                members = {m.name: m for m in tf.getmembers()}
                self.assertIn(f"{mp}/LeftToSolve Fleet.app/Contents/Info.plist", members)
                plist_raw = tf.extractfile(members[f"{mp}/LeftToSolve Fleet.app/Contents/Info.plist"])
                assert plist_raw is not None
                plist = plistlib.loads(plist_raw.read())
                self.assertEqual(plist["CFBundleName"], "LeftToSolve Fleet")
                self.assertEqual(plist["CFBundleIdentifier"], "com.lefttosolve.fleet")
                self.assertEqual(plist["CFBundleVersion"], __version__)
                self.assertEqual(plist["CFBundleShortVersionString"], __version__)
                self.assertEqual(plist["CFBundleExecutable"], "LeftToSolve Fleet")
                self.assertEqual(plist["CFBundlePackageType"], "APPL")
                self.assertTrue(plist["NSHighResolutionCapable"])

                # Runtime lives strictly inside LeftToSolve Fleet.app/Contents/Resources/runtime
                self.assertIn(f"{mac_rt}/share/lefttosolve-fleet/prompts/OVERSEER_PROMPT.md", members)
                self.assertIn(f"{mac_rt}/lib/python3.12/site-packages/lts_fleet/web/index.html", members)
                self.assertFalse(any(n.startswith(f"{mp}/runtime/") for n in members))
                self.assertFalse(any("/test/" in n for n in members))

                for launcher_rel in (
                    "LeftToSolve Fleet.app/Contents/MacOS/LeftToSolve Fleet",
                    "LeftToSolve Fleet.command",
                    "bin/lts-fleet",
                    "bin/lts-fleet-gui",
                ):
                    m = members[f"{mp}/{launcher_rel}"]
                    self.assertTrue(bool(m.mode & 0o111), f"{launcher_rel} must be executable")
                    fh = tf.extractfile(m)
                    assert fh is not None
                    raw_sh = fh.read()
                    self.assertTrue(_is_lf_only(raw_sh), f"{launcher_rel} must use LF")
                    self.assertIn(b"readlink", raw_sh, f"{launcher_rel} must dereference symlinks")

        lin_tgz = brb.build_bundle(
            target="linux-x64",
            wheel_path=wheel_p,
            python_dir=posix_py,
            out_dir=out_dir,
            version=__version__,
        )
        lp = f"lefttosolve-fleet-v{__version__}-linux-x64"
        with tarfile.open(lin_tgz, "r:gz") as tf:
            members = {m.name: m for m in tf.getmembers()}
            for launcher_rel in ("lefttosolve-fleet-gui", "install-desktop-entry.sh", "bin/lts-fleet", "bin/lts-fleet-gui"):
                m = members[f"{lp}/{launcher_rel}"]
                self.assertTrue(bool(m.mode & 0o111), f"{launcher_rel} must be executable")
                fh = tf.extractfile(m)
                assert fh is not None
                raw_sh = fh.read()
                self.assertTrue(_is_lf_only(raw_sh), f"{launcher_rel} must use LF")
                self.assertIn(b"readlink", raw_sh, f"{launcher_rel} must dereference symlinks")

        # Verify SHA256SUMS.txt matches every generated archive
        sums_path = brb.write_sha256sums(out_dir)
        lines = [ln for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 4)
        for line in lines:
            digest, fname = line.split("  ", 1)
            actual = hashlib.sha256((out_dir / fname).read_bytes()).hexdigest()
            self.assertEqual(digest, actual)

    # ---------- 6. Windows SO_EXCLUSIVEADDRUSE duplicate port bind rejection ----------

    def test_windows_exclusive_bind_rejects_duplicate_port(self) -> None:
        srv1 = create_gui_server(self.cfg_path, host="127.0.0.1", port=0)
        self.addCleanup(srv1.server_close)
        if sys.platform == "win32":
            self.assertFalse(srv1.allow_reuse_address)
        with self.assertRaises(OSError):
            srv2 = create_gui_server(self.cfg_path, host="127.0.0.1", port=srv1.bound_port)
            srv2.server_close()

    # ---------- 7. HTTP hardening, framing, methods, IPv6, CSP ----------

    def test_gui_http_hardening_framing_methods_ipv6_and_csp(self) -> None:
        # Default auth_token=None generates distinct cryptographic random secrets
        s_a = create_gui_server(self.cfg_path, host="127.0.0.1", port=0, auth_token=None)
        self.addCleanup(s_a.server_close)
        s_b = create_gui_server(self.cfg_path, host="127.0.0.1", port=0, auth_token=None)
        self.addCleanup(s_b.server_close)
        self.assertGreaterEqual(len(s_a.auth_token), 32)
        self.assertNotEqual(s_a.auth_token, s_b.auth_token)
        self.assertNotEqual(s_a.auth_token, s_a.bootstrap_token)

        srv, client, tok = self._start_server()
        port = srv.bound_port
        wrong_port = port + 1 if port < 65535 else port - 1

        # Host rejection on GET, POST, wrong port, and unsupported verb (DELETE)
        for method, path, body in (
            ("GET", "/api/overview", None),
            ("GET", "/api/health", None),
            ("POST", "/api/fleet/pause", b"{}"),
            ("DELETE", "/api/overview", None),
        ):
            for bad_host in (f"evil.example:{port}", f"127.0.0.1:{wrong_port}"):
                st, _, _ = client.request(
                    method,
                    path,
                    headers={"Host": bad_host, "X-LTS-Token": tok, "Content-Type": "application/json"},
                    body=body,
                )
                self.assertEqual(st, 403, f"Expected 403 for {method} {path} Host={bad_host}")

        # Origin: null and cross-port / mismatched loopback Origin rejected on POST
        for bad_origin in ("null", f"http://127.0.0.1:{wrong_port}", f"http://localhost:{port}"):
            st, _, _ = client.request(
                "POST",
                "/api/fleet/pause",
                headers={"X-LTS-Token": tok, "Origin": bad_origin, "Content-Type": "application/json"},
                body=b"{}",
            )
            self.assertEqual(st, 403, f"Expected 403 for POST Origin={bad_origin!r}")

        # Transfer-Encoding: chunked rejected with 501 (or 411) on POST and GET
        chunked_post = (
            f"POST /api/fleet/pause HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"X-LTS-Token: {tok}\r\n"
            f"Origin: {srv.base_url}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: close\r\n\r\n"
            f"2\r\n{{}}\r\n0\r\n\r\n"
        ).encode("ascii")
        st, _, _ = client.raw_request(chunked_post)
        self.assertIn(st, (501, 411))

        chunked_get = (
            f"GET /api/overview HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"X-LTS-Token: {tok}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        st, _, _ = client.raw_request(chunked_get)
        self.assertIn(st, (501, 411))

        # Request body > 1 MiB rejected immediately with 413
        oversized_req = (
            f"POST /api/settings HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"X-LTS-Token: {tok}\r\n"
            f"Origin: {srv.base_url}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {1024 * 1024 + 1}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        st, _, _ = client.raw_request(oversized_req)
        self.assertEqual(st, 413)

        # Malformed JSON & non-object JSON rejected with 400
        auth_h = {"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"}
        for bad_body in (b"{not-valid-json", b"[1, 2, 3]", b'"string"', b"42"):
            st, _, _ = client.request("POST", "/api/settings", headers=auth_h, body=bad_body)
            self.assertEqual(st, 400, f"Expected 400 for body={bad_body!r}")

        # Invalid X-LTS-Token rejected with 401 on GET and POST
        st, _, _ = client.request("GET", "/api/overview", headers={"X-LTS-Token": "wrong-token"})
        self.assertEqual(st, 401)
        st, _, _ = client.request(
            "POST",
            "/api/fleet/pause",
            headers={"X-LTS-Token": "wrong-token", "Origin": srv.base_url, "Content-Type": "application/json"},
            body=b"{}",
        )
        self.assertEqual(st, 401)

        # 405 Method Not Allowed with Allow header + HEAD /api/prompts -> 405
        st, hdrs, _ = client.request("GET", "/api/fleet/pause", headers={"X-LTS-Token": tok})
        self.assertEqual(st, 405)
        self.assertEqual(hdrs.get("allow"), "POST")

        st, hdrs, _ = client.request("POST", "/api/overview", headers=auth_h, body=b"{}")
        self.assertEqual(st, 405)
        self.assertEqual(hdrs.get("allow"), "GET")

        st, hdrs, _ = client.request("DELETE", "/api/settings", headers={"X-LTS-Token": tok})
        self.assertEqual(st, 405)
        self.assertEqual(hdrs.get("allow"), "GET, POST")

        st, hdrs, _ = client.request("HEAD", "/api/prompts", headers={"X-LTS-Token": tok})
        self.assertEqual(st, 405)
        self.assertEqual(hdrs.get("allow"), "GET")

        st, _, hbody = client.request("HEAD", "/api/health")
        self.assertEqual(st, 200)
        self.assertEqual(hbody, b"")

        # 401 unauthorized HTML template must have zero inline style= attribute (CSP style-src 'self')
        captured: dict[str, object] = {}

        class _FakeHandler:
            def _send_bytes(self, status, body, *, content_type, close_connection=False):
                captured["status"] = status
                captured["body"] = body
                captured["content_type"] = content_type
                captured["close_connection"] = close_connection

        _FleetGuiHandler._serve_unauthorized_page(_FakeHandler())  # type: ignore[arg-type]
        self.assertEqual(captured["status"], 401)
        self.assertEqual(captured["content_type"], "text/html; charset=utf-8")
        html_lower = captured["body"].decode("utf-8").lower()  # type: ignore[union-attr]
        self.assertNotIn("style=", html_lower)
        self.assertIn("/static/app.css", html_lower)

        # IPv6 loopback host="::1" bind when supported by host OS
        if _ipv6_loopback_available():
            srv6, client6, _ = self._start_server(host="::1")
            self.assertEqual(srv6.address_family, socket.AF_INET6)
            self.assertTrue(srv6.base_url.startswith("http://[::1]:"))
            st6, _, body6 = client6.request("GET", "/api/health")
            self.assertEqual(st6, 200)
            self.assertTrue(json.loads(body6)["ok"])

    # ---------- 8. POST /api/shutdown and POST /api/auth/relaunch ----------

    def test_gui_shutdown_and_auth_relaunch_routes(self) -> None:
        srv, client, tok = self._start_server()
        auth_h = {"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"}

        # /api/auth/relaunch rejects invalid/missing/non-string secret
        st, _, _ = client.request(
            "POST",
            "/api/auth/relaunch",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"relaunch_secret": "wrong"}).encode(),
        )
        self.assertEqual(st, 401)
        st, _, _ = client.request(
            "POST",
            "/api/auth/relaunch",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"relaunch_secret": 12345}).encode(),
        )
        self.assertEqual(st, 400)

        # Valid relaunch_secret mints fresh single-use bootstrap nonce
        st, _, raw = client.request(
            "POST",
            "/api/auth/relaunch",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"relaunch_secret": srv.relaunch_secret}).encode(),
        )
        self.assertEqual(st, 200)
        rel = json.loads(raw)
        self.assertTrue(rel["ok"])
        fresh_nonce = rel["bootstrap_token"]
        self.assertTrue(fresh_nonce)
        self.assertNotEqual(fresh_nonce, tok)
        self.assertNotEqual(fresh_nonce, srv.bootstrap_token)

        # Fresh nonce exchanges once and rejects replay
        st, _, raw = client.request(
            "POST",
            "/api/auth/exchange",
            headers={"Content-Type": "application/json", "Origin": srv.base_url},
            body=json.dumps({"bootstrap_token": fresh_nonce}).encode(),
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["token"], tok)

        st, _, _ = client.request(
            "POST",
            "/api/auth/exchange",
            headers={"Content-Type": "application/json", "Origin": srv.base_url},
            body=json.dumps({"bootstrap_token": fresh_nonce}).encode(),
        )
        self.assertEqual(st, 401)

        # /api/shutdown requires valid token and sets stop_event cleanly
        st, _, _ = client.request("POST", "/api/shutdown", headers={"Content-Type": "application/json"}, body=b"{}")
        self.assertEqual(st, 401)
        self.assertFalse(srv.stop_event.is_set())

        st, _, raw = client.request("POST", "/api/shutdown", headers=auth_h, body=b"{}")
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw)["stopping"])
        self.assertTrue(srv.stop_event.is_set())

    # ---------- 9. gui_main CLI flags & workspace/config precedence ----------

    def test_gui_cli_flags_and_config_precedence(self) -> None:
        # gui_main(["--version"]) prints version and exits 0
        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf):
            with self.assertRaises(SystemExit) as cm:
                cli.gui_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out_buf.getvalue().strip(), f"lefttosolve-fleet {__version__}")

        # lts-fleet-gui --config passes explicit config_path to run_gui_server
        with mock.patch("lts_fleet.cli.run_gui_server", return_value=0) as m_run:
            rc = cli.gui_main(["--config", str(self.cfg_path), "--no-browser"])
        self.assertEqual(rc, 0)
        self.assertEqual(Path(m_run.call_args.kwargs["config_path"]).resolve(), self.cfg_path.resolve())

        # --config + --workspace conflict exits 2
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = cli.gui_main(["--config", str(self.cfg_path), "--workspace", str(self.ws)])
        self.assertEqual(rc, 2)
        self.assertIn("--config", err_buf.getvalue())

        # Regular non-config file passed to --workspace exits 2
        regular_file = Path(self._tmp.name) / "not_a_config.txt"
        regular_file.write_text("hello\n", encoding="utf-8")
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = cli.gui_main(["--workspace", str(regular_file)])
        self.assertEqual(rc, 2)
        self.assertIn("fleet.config.json", err_buf.getvalue())

        # Explicit fleet.config.json passed to --workspace IS accepted
        with mock.patch("lts_fleet.cli.run_gui_server", return_value=0) as m_run:
            rc = cli.gui_main(["--workspace", str(self.cfg_path), "--no-browser"])
        self.assertEqual(rc, 0)
        self.assertEqual(Path(m_run.call_args.kwargs["config_path"]).resolve(), self.cfg_path.resolve())

        # --default-workspace yields to LTS_FLEET_CONFIG and ancestor fleet.config.json, else falls back
        default_ws = Path(self._tmp.name) / "default_ws_fallback"
        env_cfg = Path(self._tmp.name) / "env_ws" / "fleet.config.json"
        env_cfg.parent.mkdir()
        FleetConfig({"schema_version": 2, "github_handle": "envuser"}, env_cfg).save()

        orig_cwd = Path.cwd()
        self.addCleanup(os.chdir, orig_cwd)

        # 1) Yields to LTS_FLEET_CONFIG
        with mock.patch.dict(os.environ, {"LTS_FLEET_CONFIG": str(env_cfg)}), \
             mock.patch("lts_fleet.cli.run_gui_server", return_value=0) as m_run:
            rc = cli.gui_main(["--default-workspace", str(default_ws), "--no-browser"])
        self.assertEqual(rc, 0)
        self.assertEqual(Path(m_run.call_args.kwargs["config_path"]).resolve(), env_cfg.resolve())

        # 2) Yields to ancestor fleet.config.json when LTS_FLEET_CONFIG is unset
        nested_sub = self.ws / "nested" / "deep"
        nested_sub.mkdir(parents=True)
        os.chdir(nested_sub)
        with mock.patch("lts_fleet.cli.run_gui_server", return_value=0) as m_run:
            rc = cli.gui_main(["--default-workspace", str(default_ws), "--no-browser"])
        self.assertEqual(rc, 0)
        self.assertEqual(Path(m_run.call_args.kwargs["config_path"]).resolve(), self.cfg_path.resolve())

        # 3) Falls back to --default-workspace when neither env nor ancestor config exists
        isolated_dir = Path(self._tmp.name) / "isolated_no_config"
        isolated_dir.mkdir()
        os.chdir(isolated_dir)
        with mock.patch("lts_fleet.cli.run_gui_server", return_value=0) as m_run:
            rc = cli.gui_main(["--default-workspace", str(default_ws), "--no-browser"])
        self.assertEqual(rc, 0)
        self.assertEqual(
            Path(m_run.call_args.kwargs["config_path"]).resolve(),
            (default_ws / "fleet.config.json").resolve(),
        )

    # ---------- 10. High-timeout CompileSlotGate survival & remote resource_status ----------

    def test_high_timeout_compile_gate_and_remote_backend_resource_status(self) -> None:
        self.cfg.data["resources"]["slot_wait_timeout_sec"] = 3600
        self.cfg.data["resources"]["compile_timeout_sec"] = 5400
        self.cfg.data["resources"]["poll_interval_sec"] = 30
        self.cfg.save()

        now = time.time()
        # Age exceeds defaults (3600s slot / 960s ticket / 60s mtime) but is valid under high timeouts
        slot_lock = self.cfg.paths.slots_dir / "slot_00.lock"
        slot_lock.write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "boot_id": host_boot_id(),
                    "proc_start": process_start_id(os.getpid()),
                    "token": "long-compile-tok",
                    "label": "compile:a",
                    "ts": now - 4000.0,
                }
            ),
            encoding="utf-8",
        )
        wait_ticket = self.cfg.paths.slots_dir / "wait_1000_1_long.ticket"
        wait_ticket.write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "boot_id": host_boot_id(),
                    "proc_start": process_start_id(os.getpid()),
                    "label": "compile:b",
                    "ts": now - 2000.0,
                }
            ),
            encoding="utf-8",
        )
        os.utime(wait_ticket, (now - 100.0, now - 100.0))

        fake_snap = HostSnapshot("linux", 16, 64.0, 48.0, 16.0, 25.0)
        with mock.patch("lts_fleet.service.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=fake_snap):
            _, client, tok = self._start_server()

            # Local overview must keep both live files untouched and count both
            st, _, raw = client.request("GET", "/api/overview", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            ov = json.loads(raw)
            self.assertTrue(slot_lock.is_file(), "Live high-timeout slot lock must survive GET /api/overview")
            self.assertTrue(wait_ticket.is_file(), "Live high-timeout wait ticket must survive GET /api/overview")
            self.assertEqual(ov["compile_gate"]["source"], "local")
            self.assertEqual(ov["compile_gate"]["active_count"], 1)
            self.assertEqual(ov["compile_gate"]["waiting_count"], 1)

            # Stub remote ComputeBackend.resource_status() updates compile_gate with source == "remote"
            with mock.patch("lts_fleet.overseer.load_backend", return_value=_StubRemoteBackend(active=3, max_slots=9)):
                st, _, raw = client.request("GET", "/api/overview", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            ov_rem = json.loads(raw)
            self.assertEqual(ov_rem["audit"]["backend"], "remote_stub")
            self.assertEqual(ov_rem["compile_gate"]["source"], "remote")
            self.assertEqual(ov_rem["compile_gate"]["active_count"], 3)
            self.assertEqual(ov_rem["compile_gate"]["max_slots"], 9)

    # ---------- 11. NaN / Inf rejection in Settings and Prune endpoints ----------

    def test_nan_and_inf_rejected_in_settings_and_prune_routes(self) -> None:
        base = self.cfg.data
        for bad_val in ("nan", "inf", "-inf", "NaN", "Infinity", float("nan"), float("inf")):
            _, errs = validate_settings_payload(
                {
                    "resources": {
                        "ram_reserve_gb": bad_val,
                        "poll_interval_sec": bad_val,
                    }
                },
                base,
            )
            self.assertIn("resources.ram_reserve_gb", errs, f"Expected error for ram_reserve_gb={bad_val!r}")
            self.assertIn("resources.poll_interval_sec", errs, f"Expected error for poll_interval_sec={bad_val!r}")

        orig_cfg_text = self.cfg_path.read_text(encoding="utf-8")
        srv, client, tok = self._start_server()
        auth_h = {"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"}

        # POST /api/settings rejects string "nan"/"inf" and non-standard JSON NaN/Infinity
        for raw_payload in (
            json.dumps({"resources": {"ram_reserve_gb": "nan"}}).encode(),
            json.dumps({"resources": {"poll_interval_sec": "inf"}}).encode(),
            b'{"resources": {"ram_reserve_gb": NaN}}',
            b'{"resources": {"poll_interval_sec": Infinity}}',
        ):
            st, _, _ = client.request("POST", "/api/settings", headers=auth_h, body=raw_payload)
            self.assertEqual(st, 400, f"Expected 400 for settings payload {raw_payload!r}")
            # Config on disk must remain untouched and strictly valid JSON
            cur_text = self.cfg_path.read_text(encoding="utf-8")
            self.assertEqual(cur_text, orig_cfg_text)
            json.loads(cur_text)

        # POST /api/overseer/prune-scratch & prune-artifacts reject NaN/Inf/string non-finite/non-positive
        for endpoint in ("/api/overseer/prune-scratch", "/api/overseer/prune-artifacts"):
            for raw_payload in (
                json.dumps({"older_than_hours": "nan"}).encode(),
                json.dumps({"older_than_hours": "inf"}).encode(),
                b'{"older_than_hours": NaN}',
                b'{"older_than_hours": Infinity}',
                b'{"older_than_hours": -Infinity}',
                b'{"older_than_hours": 0}',
                b'{"older_than_hours": -5}',
            ):
                st, _, _ = client.request("POST", endpoint, headers=auth_h, body=raw_payload)
                self.assertEqual(st, 400, f"Expected 400 for {endpoint} payload {raw_payload!r}")

    # ---------- 12. Cold-start read-only chain & uninitialized speed rejection ----------

    def test_cold_start_readonly_sequence_and_uninitialized_speed_rejection(self) -> None:
        cold_ws = Path(self._tmp.name) / "cold_empty_ws"
        cold_ws.mkdir()
        fake_snap = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        fake_ok = subprocess.CompletedProcess(args=["stub"], returncode=0, stdout="ok\n", stderr="")

        with mock.patch("lts_fleet.service.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.setup_init.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.setup_init._doctor_probe_run", return_value=(fake_ok, "")), \
             mock.patch("lts_fleet.service.detect_gh_handle", return_value="colduser"):
            srv, client, tok = self._start_server(cold_ws / "fleet.config.json")
            auth_h = {"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"}

            # Full cold-start read chain must create ZERO files or directories inside cold_ws
            for path in (
                "/api/bootstrap",
                "/api/overview",
                "/api/doctor",
                "/api/harnesses",
                "/api/pools/status",
                "/api/backend/health",
                "/api/overview",
            ):
                st, _, raw = client.request("GET", path, headers={"X-LTS-Token": tok})
                self.assertEqual(st, 200, f"Cold-start GET {path} failed: {raw!r}")
                self.assertFalse((cold_ws / "claims").exists(), f"GET {path} created claims/")
                self.assertEqual(list(cold_ws.iterdir()), [], f"GET {path} mutated cold workspace")

            # POST /api/fleet/speed on uninitialized workspace -> HTTP 400 without creating fleet.config.json
            st, _, raw = client.request(
                "POST",
                "/api/fleet/speed",
                headers=auth_h,
                body=json.dumps({"aggressiveness": "quiet"}).encode(),
            )
            self.assertEqual(st, 400)
            self.assertFalse(json.loads(raw).get("ok", True))
            self.assertFalse((cold_ws / "fleet.config.json").exists())
            self.assertFalse((cold_ws / "claims").exists())

    # ---------- 13. Config safety, custom workers, conflicts & concurrency ----------

    def test_config_safety_conflicts_custom_workers_concurrency_and_provision_guards(self) -> None:
        fake_snap = HostSnapshot("linux", 16, 64.0, 48.0, 16.0, 25.0)
        with mock.patch("lts_fleet.service.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=fake_snap):
            srv, client, tok = self._start_server()
            auth_h = {"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"}

            # 1) Corrupt fleet.config.json refusal on POST /api/fleet/speed & POST /api/settings (preserving .json.bak)
            corrupt_ws = Path(self._tmp.name) / "corrupt_ws"
            corrupt_ws.mkdir()
            corrupt_cfg = corrupt_ws / "fleet.config.json"
            corrupt_bak = corrupt_ws / "fleet.config.json.bak"
            bak_sentinel = (
                '{"schema_version": 2, "github_handle": "backup_owner", '
                '"pools": [{"name": "default", "harness": "antigravity", "model": "default", "workers": 2, "tier": "any"}], '
                '"submission": {"mode": "site", "submitters": 1}}\n'
            )
            corrupt_bak.write_text(bak_sentinel, encoding="utf-8")
            corrupt_cfg.write_text("{corrupt json!!!", encoding="utf-8")

            c_srv, c_client, c_tok = self._start_server(corrupt_cfg)
            c_auth_h = {"X-LTS-Token": c_tok, "Origin": c_srv.base_url, "Content-Type": "application/json"}
            for ep, payload in (
                ("/api/fleet/speed", {"aggressiveness": "quiet"}),
                ("/api/settings", {"aggressiveness": "quiet"}),
            ):
                st, _, _ = c_client.request("POST", ep, headers=c_auth_h, body=json.dumps(payload).encode())
                self.assertEqual(st, 400, f"Expected corrupt config refusal on {ep}")
                self.assertEqual(corrupt_cfg.read_text(encoding="utf-8"), "{corrupt json!!!")
                self.assertEqual(corrupt_bak.read_text(encoding="utf-8"), bak_sentinel)

            # 2) Reserved worker IDs rejected in validate_settings_payload, POST /api/settings, and POST /api/wizard/provision
            for reserved in ("fleet", "overseer", "refresher", "daemon_ctl", "hygiene", "submitter", "submitter-2"):
                bad_pool_payload = {
                    "pools": [
                        {
                            "name": "default",
                            "harness": "antigravity",
                            "model": "default",
                            "workers": 2,
                            "worker_names": ["a", reserved],
                            "tier": "any",
                        }
                    ]
                }
                _, errs = validate_settings_payload(bad_pool_payload, self.cfg.data)
                self.assertIn("pools", errs, f"Reserved ID {reserved!r} must be rejected")

                st, _, raw = client.request(
                    "POST",
                    "/api/settings",
                    headers=auth_h,
                    body=json.dumps(bad_pool_payload).encode(),
                )
                self.assertEqual(st, 400, f"POST /api/settings must reject reserved worker ID {reserved!r}")
                self.assertIn("pools", json.loads(raw).get("errors", {}))

                st, _, _ = client.request(
                    "POST",
                    "/api/wizard/provision",
                    headers=auth_h,
                    body=json.dumps(
                        {
                            "github_handle": "testuser",
                            "pools": bad_pool_payload["pools"],
                            "skip_clone": True,
                        }
                    ).encode(),
                )
                self.assertEqual(st, 400, f"POST /api/wizard/provision must reject reserved worker ID {reserved!r}")

            # 3) Custom worker_names preserved across Settings pool resize & POST /api/wizard/provision
            st, _, raw = client.request(
                "POST",
                "/api/settings",
                headers=auth_h,
                body=json.dumps(
                    {
                        "pools": [
                            {
                                "name": "default",
                                "harness": "antigravity",
                                "model": "default",
                                "workers": 3,
                                "worker_names": ["alpha", "beta", "gamma"],
                                "tier": "any",
                            }
                        ]
                    }
                ).encode(),
            )
            self.assertEqual(st, 200, raw)
            self.assertEqual(json.loads(raw)["config"]["pools"][0]["worker_names"], ["alpha", "beta", "gamma"])

            # Changing pool workers without matching custom worker_names MUST fail (never clobber custom names)
            st, _, raw = client.request(
                "POST",
                "/api/settings",
                headers=auth_h,
                body=json.dumps(
                    {
                        "pools": [
                            {
                                "name": "default",
                                "harness": "antigravity",
                                "model": "default",
                                "workers": 4,
                                "worker_names": ["alpha", "beta", "gamma"],
                                "tier": "any",
                            }
                        ]
                    }
                ).encode(),
            )
            self.assertEqual(st, 400)
            self.assertIn("pools", json.loads(raw).get("errors", {}))
            self.assertEqual(FleetConfig.load(explicit_path=self.cfg_path).worker_names, ["alpha", "beta", "gamma"])

            # Updating both workers & custom worker_names succeeds
            st, _, raw = client.request(
                "POST",
                "/api/settings",
                headers=auth_h,
                body=json.dumps(
                    {
                        "pools": [
                            {
                                "name": "default",
                                "harness": "antigravity",
                                "model": "default",
                                "workers": 4,
                                "worker_names": ["alpha", "beta", "gamma", "delta"],
                                "tier": "any",
                            }
                        ]
                    }
                ).encode(),
            )
            self.assertEqual(st, 200)
            self.assertEqual(
                json.loads(raw)["config"]["pools"][0]["worker_names"], ["alpha", "beta", "gamma", "delta"]
            )

            # POST /api/wizard/provision omitting worker_names preserves matching-length custom worker_names
            st, _, _ = client.request(
                "POST",
                "/api/wizard/provision",
                headers=auth_h,
                body=json.dumps(
                    {
                        "github_handle": "testuser",
                        "workers": 4,
                        "submitters": 1,
                        "submission_mode": "site",
                        "skip_clone": True,
                    }
                ).encode(),
            )
            self.assertEqual(st, 202)
            pjob = self._wait_for_provision(client, tok)
            self.assertEqual(pjob.get("status"), "done", pjob)
            self.assertEqual(
                FleetConfig.load(explicit_path=self.cfg_path).worker_names,
                ["alpha", "beta", "gamma", "delta"],
            )
            self.assertTrue((self.ws / "prompts" / "ready" / "solver-alpha.md").is_file())
            self.assertTrue((self.ws / "prompts" / "ready" / "solver-delta.md").is_file())
            self.assertFalse((self.ws / "prompts" / "ready" / "solver-a.md").exists())

            # 4) X-LTS-Workspace mismatch -> HTTP 409 workspace_mismatch; matching header -> 200
            other_ws = Path(self._tmp.name) / "some_other_ws"
            other_ws.mkdir()
            st, _, raw = client.request(
                "POST",
                "/api/fleet/pause",
                headers={**auth_h, "X-LTS-Workspace": str(other_ws)},
                body=json.dumps({"reason": "mismatch_test"}).encode(),
            )
            self.assertEqual(st, 409)
            body_409 = json.loads(raw)
            self.assertEqual(body_409["code"], "workspace_mismatch")
            self.assertEqual(Path(body_409["active_workspace"]).resolve(), self.ws.resolve())

            st, _, _ = client.request(
                "POST",
                "/api/fleet/pause",
                headers={**auth_h, "X-LTS-Workspace": str(self.ws)},
                body=json.dumps({"reason": "match_test"}).encode(),
            )
            self.assertEqual(st, 200)
            st, _, _ = client.request("POST", "/api/fleet/resume", headers=auth_h, body=b"{}")
            self.assertEqual(st, 200)

            # 5) Stale config_version -> HTTP 409 config_conflict
            st, _, raw = client.request("GET", "/api/settings", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            v1 = json.loads(raw)["config_version"]

            st, _, raw = client.request(
                "POST",
                "/api/settings",
                headers=auth_h,
                body=json.dumps({"config_version": v1, "overseer": {"idle_warn_minutes": 28}}).encode(),
            )
            self.assertEqual(st, 200)
            v2 = json.loads(raw)["config_version"]
            self.assertNotEqual(v1, v2)

            st, _, raw = client.request(
                "POST",
                "/api/settings",
                headers=auth_h,
                body=json.dumps({"config_version": v1, "overseer": {"idle_warn_minutes": 35}}).encode(),
            )
            self.assertEqual(st, 409)
            c409 = json.loads(raw)
            self.assertEqual(c409["code"], "config_conflict")
            self.assertEqual(c409["config_version"], v2)

            # 6) Concurrent save_settings + set_aggressiveness preserves BOTH edits
            svc_conc = FleetService(self.cfg_path)
            for round_idx, (mode, warn_mins) in enumerate((("max", 31), ("quiet", 22), ("balanced", 27))):
                barrier = threading.Barrier(2)
                results: list[dict[str, object]] = []
                errors_t: list[BaseException] = []

                def _t_settings(wm: int = warn_mins) -> None:
                    try:
                        barrier.wait(timeout=5)
                        results.append(
                            svc_conc.save_settings({"overseer": {"claim_warn_minutes": wm}}, auto_regen_prompts=False)
                        )
                    except BaseException as exc:
                        errors_t.append(exc)

                def _t_speed(m: str = mode) -> None:
                    try:
                        barrier.wait(timeout=5)
                        results.append(svc_conc.set_aggressiveness(m))
                    except BaseException as exc:
                        errors_t.append(exc)

                t1 = threading.Thread(target=_t_settings)
                t2 = threading.Thread(target=_t_speed)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)
                self.assertEqual(errors_t, [], f"Concurrent error in round {round_idx}: {errors_t}")
                self.assertEqual(len(results), 2)
                self.assertTrue(all(r.get("ok") for r in results), results)
                reloaded = FleetConfig.load(explicit_path=self.cfg_path)
                self.assertEqual(reloaded.aggressiveness, mode)
                self.assertEqual(reloaded.data["overseer"]["claim_warn_minutes"], warn_mins)

            # 7) Rejected POST /api/wizard/provision (invalid handle OR 409 running) does NOT mutate config_path or create dirs
            orig_cfg_path = srv.service.config_path
            never_dir_1 = Path(self._tmp.name) / "must_not_exist_bad_handle"
            st, _, _ = client.request(
                "POST",
                "/api/wizard/provision",
                headers=auth_h,
                body=json.dumps(
                    {
                        "workspace_dir": str(never_dir_1),
                        "github_handle": "invalid handle!!",
                        "skip_clone": True,
                    }
                ).encode(),
            )
            self.assertEqual(st, 400)
            self.assertFalse(never_dir_1.exists())
            self.assertEqual(srv.service.config_path, orig_cfg_path)

            # Hold job 1 running, attempt job 2 targeting nonexistent never_dir_2 -> 409 without side effects
            started_ev = threading.Event()
            release_ev = threading.Event()

            def _blocking_provision(cfg, **_kwargs):
                started_ev.set()
                release_ev.wait(timeout=10)
                return {"ok": True, "warnings": []}

            never_dir_2 = Path(self._tmp.name) / "must_not_exist_409_running"
            with mock.patch("lts_fleet.service.provision_workspace", side_effect=_blocking_provision):
                st1, _, _ = client.request(
                    "POST",
                    "/api/wizard/provision",
                    headers=auth_h,
                    body=json.dumps({"github_handle": "testuser", "skip_clone": True}).encode(),
                )
                self.assertEqual(st1, 202)
                self.assertTrue(started_ev.wait(timeout=5), "First provision job did not enter running state")

                try:
                    st2, _, raw2 = client.request(
                        "POST",
                        "/api/wizard/provision",
                        headers=auth_h,
                        body=json.dumps(
                            {
                                "workspace_dir": str(never_dir_2),
                                "github_handle": "testuser",
                                "skip_clone": True,
                            }
                        ).encode(),
                    )
                    self.assertEqual(st2, 409)
                    self.assertEqual(json.loads(raw2)["code"], "provision_running")
                    self.assertFalse(never_dir_2.exists())
                    self.assertEqual(srv.service.config_path, orig_cfg_path)
                finally:
                    release_ev.set()
                done_job = self._wait_for_provision(client, tok)
                self.assertEqual(done_job.get("status"), "done")

    # ---------- 14. PROJECT_PAUSED, 2500-line streaming, pr ssh clear, all routes ----------

    def test_project_paused_streaming_pr_mode_and_all_remaining_http_routes(self) -> None:
        fake_snap = HostSnapshot("linux", 16, 64.0, 48.0, 16.0, 25.0)
        fake_ok = subprocess.CompletedProcess(args=["stub"], returncode=0, stdout="ok\n", stderr="")

        with mock.patch("lts_fleet.service.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.setup_init.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.setup_init._doctor_probe_run", return_value=(fake_ok, "")), \
             mock.patch("lts_fleet.service.detect_gh_handle", return_value="testuser"):
            srv, client, tok = self._start_server()
            auth_h = {"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"}

            # 1) PROJECT_PAUSED.flag detection & selective vs project_wide resume
            st, _, raw = client.request(
                "POST",
                "/api/fleet/pause",
                headers=auth_h,
                body=json.dumps({"reason": "project_maint", "project_wide": True}).encode(),
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["paused"], "PROJECT_PAUSED.flag")
            self.assertTrue(self.cfg.paths.project_paused_flag.is_file())

            st, _, raw = client.request("GET", "/api/overview", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            ov_p = json.loads(raw)
            self.assertTrue(ov_p["audit"]["paused"])
            self.assertEqual(ov_p["audit"]["paused_flag"], "PROJECT_PAUSED.flag")

            # Local resume preserves PROJECT_PAUSED.flag and reports project_paused_remaining=True
            st, _, raw = client.request("POST", "/api/fleet/resume", headers=auth_h, body=b"{}")
            self.assertEqual(st, 200)
            self.assertTrue(json.loads(raw)["project_paused_remaining"])
            self.assertTrue(self.cfg.paths.project_paused_flag.is_file())

            # project_wide=True clears PROJECT_PAUSED.flag cleanly
            st, _, raw = client.request(
                "POST",
                "/api/fleet/resume",
                headers=auth_h,
                body=json.dumps({"project_wide": True}).encode(),
            )
            self.assertEqual(st, 200)
            res_r = json.loads(raw)
            self.assertFalse(res_r["project_paused_remaining"])
            self.assertIn("PROJECT_PAUSED.flag", res_r["removed"])
            self.assertFalse(self.cfg.paths.project_paused_flag.is_file())

            st, _, raw = client.request("GET", "/api/overview", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            self.assertFalse(json.loads(raw)["audit"]["paused"])
            self.assertEqual(json.loads(raw)["audit"]["paused_flag"], "")

            # 2) 2,500-line monotonic get_provision_job(since=...) streaming
            def _emit_2500(cfg, *, log_cb=None, **_kwargs):
                for i in range(2500):
                    if log_cb is not None:
                        log_cb(f"prov-line-{i}")
                return {"ok": True, "warnings": []}

            with mock.patch("lts_fleet.service.provision_workspace", side_effect=_emit_2500):
                st, _, _ = client.request(
                    "POST",
                    "/api/wizard/provision",
                    headers=auth_h,
                    body=json.dumps({"github_handle": "testuser", "skip_clone": True}).encode(),
                )
                self.assertEqual(st, 202)
                j0 = self._wait_for_provision(client, tok)
            self.assertEqual(j0["status"], "done")
            self.assertEqual(j0["total_lines"], 2501)  # 1 initial header line + 2500 emitted lines
            self.assertEqual(len(j0["logs"]), 2000)
            self.assertEqual(j0["dropped_lines"], 501)
            self.assertEqual(j0["logs"][0], "prov-line-500")
            self.assertEqual(j0["logs"][-1], "prov-line-2499")

            st, _, raw = client.request("GET", "/api/wizard/provision?since=2495", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            j_tail = json.loads(raw)
            self.assertEqual(j_tail["dropped_lines"], 0)
            self.assertEqual(j_tail["logs"], [f"prov-line-{i}" for i in range(2494, 2500)])

            st, _, raw = client.request("GET", "/api/wizard/provision?since=2501", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["logs"], [])
            self.assertEqual(json.loads(raw)["dropped_lines"], 0)

            # 3) `pr` mode clears ssh_key_path in wizard provision
            cfg_cur = FleetConfig.load(explicit_path=self.cfg_path)
            cfg_cur.data["submission"]["mode"] = "site"
            cfg_cur.data["submission"]["ssh_key_path"] = str(self.cfg_path.parent / "nonexistent_old_key")
            cfg_cur.save()

            st, _, _ = client.request(
                "POST",
                "/api/wizard/provision",
                headers=auth_h,
                body=json.dumps(
                    {
                        "github_handle": "testuser",
                        "submission_mode": "pr",
                        "ssh_key_path": str(self.cfg_path.parent / "should_be_cleared"),
                        "skip_clone": True,
                    }
                ).encode(),
            )
            self.assertEqual(st, 202)
            j_pr = self._wait_for_provision(client, tok)
            self.assertEqual(j_pr["status"], "done", j_pr)
            reloaded_pr = FleetConfig.load(explicit_path=self.cfg_path)
            self.assertEqual(reloaded_pr.data["submission"]["mode"], "pr")
            self.assertEqual(reloaded_pr.data["submission"]["ssh_key_path"], "")

            # 4) HTTP round-trips for EVERY remaining GUI route
            # GET /api/bootstrap
            st, _, raw = client.request("GET", "/api/bootstrap", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            boot = json.loads(raw)
            self.assertEqual(boot["version"], __version__)
            self.assertEqual(boot["schema_version"], 2)
            self.assertTrue(boot["has_config"])
            self.assertEqual(boot["github_handle"], "testuser")
            self.assertIn("pools", boot)
            self.assertIn("blocked_external", boot)

            # GET /api/doctor
            st, _, raw = client.request("GET", "/api/doctor", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            doc = json.loads(raw)
            self.assertIn("checks", doc)
            self.assertIn("prerequisites_ok", doc)
            self.assertEqual(doc["detected_gh_handle"], "testuser")

            # GET /api/settings & POST /api/settings
            st, _, raw = client.request("GET", "/api/settings", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            s_get = json.loads(raw)
            self.assertIn("config_version", s_get)
            self.assertIn("backend_readonly", s_get)
            st, _, raw = client.request(
                "POST",
                "/api/settings",
                headers=auth_h,
                body=json.dumps({"overseer": {"idle_warn_minutes": 33}}).encode(),
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["config"]["overseer"]["idle_warn_minutes"], 33)

            # GET /api/overseer/inbox (unread & all + invalid worker)
            st, _, _ = client.request(
                "POST",
                "/api/overseer/nudge",
                headers=auth_h,
                body=json.dumps({"worker": "a", "severity": "info", "message": "Check inbox"}).encode(),
            )
            self.assertEqual(st, 200)
            st, _, raw = client.request("GET", "/api/overseer/inbox?worker=a&unread=1", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            ib = json.loads(raw)
            self.assertEqual(ib["worker"], "a")
            self.assertGreaterEqual(len(ib["messages"]), 1)
            self.assertEqual(ib["messages"][-1]["message"], "Check inbox")
            st, _, _ = client.request("GET", "/api/overseer/inbox?worker=../bad", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 400)

            # POST /api/daemons/{up,down,restart} (including hygiene target; mocked cleanly; success 200 and failure 500)
            ok_daemon = {"ok": True, "daemons": [{"name": "refresher", "ok": True, "status": "started", "pid": 1234}]}
            fail_daemon = {"ok": False, "error": "refresher crashed", "daemons": []}
            with mock.patch("lts_fleet.service.up_fleet", return_value=ok_daemon) as m_up, \
                 mock.patch("lts_fleet.service.down_fleet", return_value=ok_daemon) as m_dn, \
                 mock.patch("lts_fleet.service.restart_fleet", return_value=ok_daemon) as m_rs:
                st, _, raw = client.request(
                    "POST", "/api/daemons/up", headers=auth_h, body=json.dumps({"only": "refresher"}).encode()
                )
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(raw)["ok"])

                st, _, raw = client.request(
                    "POST", "/api/daemons/up", headers=auth_h, body=json.dumps({"only": "hygiene"}).encode()
                )
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(raw)["ok"])
                self.assertEqual(m_up.call_count, 2)
                self.assertEqual(m_up.call_args.kwargs["only"], "hygiene")

                st, _, raw = client.request(
                    "POST",
                    "/api/daemons/down",
                    headers=auth_h,
                    body=json.dumps({"only": "all", "timeout_sec": 3.5}).encode(),
                )
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(raw)["ok"])
                self.assertEqual(m_dn.call_args.kwargs["timeout_sec"], 3.5)

                st, _, raw = client.request(
                    "POST", "/api/daemons/restart", headers=auth_h, body=json.dumps({"only": "submitter"}).encode()
                )
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(raw)["ok"])
                m_rs.assert_called_once()

            with mock.patch("lts_fleet.service.up_fleet", return_value=fail_daemon):
                st, _, raw = client.request("POST", "/api/daemons/up", headers=auth_h, body=b"{}")
                self.assertEqual(st, 500)
                self.assertFalse(json.loads(raw)["ok"])

            # POST /api/overseer/race-check (offline)
            with mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")):
                st, _, raw = client.request(
                    "POST",
                    "/api/overseer/race-check",
                    headers=auth_h,
                    body=json.dumps({"auto_nudge": False, "touch_unraced": False}).encode(),
                )
            self.assertEqual(st, 200)
            rc_res = json.loads(raw)
            self.assertTrue(rc_res["ok"])
            self.assertEqual(rc_res["active_locks"], 0)

            # POST /api/overseer/prune-artifacts (dry_run=True preserves file; dry_run=False removes it)
            self.cfg.paths.handoff_done.mkdir(parents=True, exist_ok=True)
            aged_art = self.cfg.paths.handoff_done / "demo-old.lean"
            aged_art.write_text("-- aged proof\n", encoding="utf-8")
            old_ts = time.time() - 72 * 3600
            os.utime(aged_art, (old_ts, old_ts))

            st, _, raw = client.request(
                "POST",
                "/api/overseer/prune-artifacts",
                headers=auth_h,
                body=json.dumps({"older_than_hours": 48, "dry_run": True}).encode(),
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["files"], 1)
            self.assertTrue(aged_art.is_file())

            st, _, raw = client.request(
                "POST",
                "/api/overseer/prune-artifacts",
                headers=auth_h,
                body=json.dumps({"older_than_hours": 48, "dry_run": False}).encode(),
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["files"], 1)
            self.assertFalse(aged_art.exists())

            # POST /api/wizard/ssh-key
            key_p = Path(self._tmp.name) / "http_ssh" / "oma_http_ed25519"

            def _fake_ssh_run(cmd, **_kwargs):
                key_p.parent.mkdir(parents=True, exist_ok=True)
                key_p.write_text("MOCK_KEY\n", encoding="utf-8")
                Path(str(key_p) + ".pub").write_text("ssh-ed25519 AAAAC3NzaHttp testuser\n", encoding="utf-8")
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(FleetConfig, "resolve_ssh_keygen", return_value="ssh-keygen"), \
                 mock.patch("lts_fleet.setup_init._run", side_effect=_fake_ssh_run):
                st, _, raw = client.request(
                    "POST",
                    "/api/wizard/ssh-key",
                    headers=auth_h,
                    body=json.dumps({"handle": "testuser", "key_path": str(key_p)}).encode(),
                )
            self.assertEqual(st, 200)
            ssh_res = json.loads(raw)
            self.assertTrue(ssh_res["ok"])
            self.assertTrue(ssh_res["created"])
            self.assertIn("ssh-ed25519", ssh_res["public_key"])

            # POST /api/prompts/regenerate
            st, _, raw = client.request("POST", "/api/prompts/regenerate", headers=auth_h, body=b"{}")
            self.assertEqual(st, 200)
            self.assertTrue(json.loads(raw)["ok"])
            self.assertTrue(json.loads(raw)["overseer"]["exists"])

            # POST /api/workspace/switch (rejects nonexistent without create_dir, creates with create_dir=True, switches back)
            ws2 = Path(self._tmp.name) / "ws_switched"
            st, _, _ = client.request(
                "POST",
                "/api/workspace/switch",
                headers=auth_h,
                body=json.dumps({"workspace_dir": str(ws2), "create_dir": False}).encode(),
            )
            self.assertEqual(st, 400)
            self.assertFalse(ws2.exists())

            st, _, raw = client.request(
                "POST",
                "/api/workspace/switch",
                headers=auth_h,
                body=json.dumps({"workspace_dir": str(ws2), "create_dir": True}).encode(),
            )
            self.assertEqual(st, 200)
            self.assertEqual(Path(json.loads(raw)["workspace_root"]).resolve(), ws2.resolve())
            self.assertTrue(ws2.is_dir())

            st, _, raw = client.request(
                "POST",
                "/api/workspace/switch",
                headers=auth_h,
                body=json.dumps({"workspace_dir": str(self.ws)}).encode(),
            )
            self.assertEqual(st, 200)
            self.assertEqual(Path(json.loads(raw)["workspace_root"]).resolve(), self.ws.resolve())

    # ---------- 15. Packager security, version, checksums, targets, site-packages ----------

    def test_packager_security_edge_cases_and_helpers(self) -> None:
        # read_package_version() matches lts_fleet.__version__
        self.assertEqual(brb.read_package_version(), __version__)

        # install_pure_wheel_into_runtime() rejects escaping/anchored wheel members
        rt_dir = Path(self._tmp.name) / "rt_sec"
        (rt_dir / "lib" / "python3.12" / "site-packages").mkdir(parents=True)
        for idx, bad_member in enumerate(("/tmp/escape", "C:/escape", "pkg.data/data/C:/escape", "../escape")):
            bad_whl = Path(self._tmp.name) / f"bad_{idx}.whl"
            with zipfile.ZipFile(bad_whl, "w") as zf:
                zf.writestr(bad_member, "evil\n")
            with self.assertRaises(ValueError, msg=f"Wheel member {bad_member!r} must be rejected"):
                brb.install_pure_wheel_into_runtime(bad_whl, rt_dir, "linux-x64")

        # _archive_bundle() rejects escaping symlinks (real symlink if OS permits, else mocked lstat/readlink)
        bundle_dir = Path(self._tmp.name) / f"lefttosolve-fleet-v{__version__}-linux-x64"
        (bundle_dir / "bin").mkdir(parents=True)
        (bundle_dir / "bin" / "ok").write_text("ok\n", encoding="utf-8")
        out_dir = Path(self._tmp.name) / "escape_out"
        esc_link = bundle_dir / "bin" / "escape_link"

        created_real_symlink = False
        try:
            esc_link.symlink_to("../../outside_secret")
            created_real_symlink = True
        except OSError:
            esc_link.write_text("placeholder", encoding="utf-8")

        if created_real_symlink:
            for tgt in ("linux-x64", "windows-x64"):
                with self.assertRaises(ValueError, msg=f"_archive_bundle({tgt}) must reject escaping symlink"):
                    brb._archive_bundle(bundle_dir, out_dir, tgt, [])
        else:
            real_lstat = os.lstat

            def _fake_lstat(p, *args, **kwargs):
                st_res = real_lstat(p, *args, **kwargs)
                if Path(p) == esc_link:
                    return mock.Mock(st_mode=stat.S_IFLNK | 0o777)
                return st_res

            with mock.patch("build_release_bundle.os.lstat", side_effect=_fake_lstat), \
                 mock.patch("build_release_bundle.os.readlink", return_value="../../outside_secret"):
                for tgt in ("linux-x64", "windows-x64"):
                    with self.assertRaises(ValueError, msg=f"_archive_bundle({tgt}) must reject escaping symlink"):
                        brb._archive_bundle(bundle_dir, out_dir, tgt, [])

        # write_sha256sums() fails on an empty directory without writing SHA256SUMS.txt
        empty_dist = Path(self._tmp.name) / "empty_dist"
        empty_dist.mkdir()
        with self.assertRaises(RuntimeError):
            brb.write_sha256sums(empty_dist)
        self.assertFalse((empty_dist / "SHA256SUMS.txt").exists())

        # detect_host_target() rejects ARM64 Linux and ARM64 Windows while accepting supported targets
        for plat, mach in (("linux", "aarch64"), ("linux", "arm64"), ("win32", "ARM64")):
            with mock.patch.object(brb.sys, "platform", plat), \
                 mock.patch.object(brb.platform, "machine", return_value=mach):
                with self.assertRaises(RuntimeError, msg=f"detect_host_target() must reject {plat}/{mach}"):
                    brb.detect_host_target()

        for plat, mach, expected in (
            ("win32", "AMD64", "windows-x64"),
            ("darwin", "arm64", "macos-arm64"),
            ("darwin", "x86_64", "macos-x64"),
            ("linux", "x86_64", "linux-x64"),
        ):
            with mock.patch.object(brb.sys, "platform", plat), \
                 mock.patch.object(brb.platform, "machine", return_value=mach):
                self.assertEqual(brb.detect_host_target(), expected)

        # _detect_site_packages() ignores non-dir lib/python3.0-marker file
        sp_rt = Path(self._tmp.name) / "rt_marker"
        (sp_rt / "lib" / "python3.12" / "site-packages").mkdir(parents=True)
        (sp_rt / "lib" / "python3.0-marker").write_text("marker\n", encoding="utf-8")
        detected_sp = brb._detect_site_packages(sp_rt, "linux-x64")
        self.assertEqual(detected_sp.resolve(), (sp_rt / "lib" / "python3.12" / "site-packages").resolve())

    # ---------- 16. v0.4.0 GUI routes: harnesses, pools, backend health & external blocker ----------

    def test_v040_gui_routes_harnesses_pools_backend_health_and_external_blocker(self) -> None:
        # Configure a multi-pool schema_version 2 workspace with IDE + CLI harnesses
        self.cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "testuser",
                "workspace_dir": str(self.ws),
                "pools": [
                    {
                        "name": "ag-main",
                        "harness": "antigravity",
                        "model": "default",
                        "workers": 2,
                        "worker_names": ["a", "b"],
                        "tier": "roots_and_leaves",
                    },
                    {
                        "name": "cli-rescue",
                        "harness": "claude-code",
                        "model": "sonnet",
                        "workers": 1,
                        "worker_names": ["c"],
                        "tier": "rescue_only",
                    },
                ],
                "submission": {"mode": "site", "submitters": 1},
                "aggressiveness": "balanced",
            },
            self.cfg_path,
        )
        self.cfg.save()
        self.cfg.paths.ensure_runtime_dirs()

        # Populate a verified rescue bundle + systematization nudge + solve event so Overview exposes rich v0.4.0 telemetry
        partial_lean = self.cfg.paths.worker_scratch("a") / "demo-rescue.lean"
        partial_lean.parent.mkdir(parents=True, exist_ok=True)
        partial_lean.write_text(
            "lemma helper_ok : 1 + 1 = 2 := rfl\ntheorem OMA.solution : True := by sorry\n",
            encoding="utf-8",
        )
        r_res = create_rescue_bundle(self.cfg, "a", "demo-rescue", partial_lean, ["goal failed"])
        self.assertTrue(r_res["ok"], r_res)
        log_sys_nudge(self.cfg, "stale_claim", "a", "First nudge")
        log_sys_nudge(self.cfg, "stale_claim", "b", "Second nudge triggering Rule-of-Two")
        log_event(self.cfg, "a", "submit_ok", problem="demo-solved-1")

        fake_home = Path(self._tmp.name) / "fake_home"
        fake_home.mkdir()
        other_ws = Path(self._tmp.name) / "other_ws_mismatch"
        other_ws.mkdir()
        fake_snap = HostSnapshot("linux", 16, 64.0, 48.0, 16.0, 25.0)

        with mock.patch("lts_fleet.service.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.harnesses.registry.Path.home", return_value=fake_home), \
             mock.patch("lts_fleet.harnesses.registry.shutil.which", return_value=None), \
             mock.patch("lts_fleet.harnesses.dispatch.shutil.which", return_value=None):
            srv, client, tok = self._start_server()
            auth_h = {"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"}

            new_get_routes = ("/api/harnesses", "/api/backend/health", "/api/pools/status")
            new_post_routes = (
                "/api/harnesses/register",
                "/api/pools/start",
                "/api/pools/stop",
                "/api/fleet/block",
                "/api/fleet/unblock",
            )

            # Security matrix across all 8 new routes: 401 unauth, 403 bad origin, 405 Allow, 409 workspace_mismatch
            for route in new_get_routes:
                st, _, _ = client.request("GET", route)
                self.assertEqual(st, 401, f"Expected 401 without token on GET {route}")
                st, hdrs, _ = client.request("POST", route, headers=auth_h, body=b"{}")
                self.assertEqual(st, 405, f"Expected 405 on POST {route}")
                self.assertEqual(hdrs.get("allow"), "GET")
                st, hdrs, _ = client.request("HEAD", route, headers={"X-LTS-Token": tok})
                self.assertEqual(st, 405, f"Expected 405 on HEAD {route}")
                self.assertEqual(hdrs.get("allow"), "GET")

            for route in new_post_routes:
                st, _, _ = client.request("POST", route, headers={"Content-Type": "application/json"}, body=b"{}")
                self.assertEqual(st, 401, f"Expected 401 without token on POST {route}")
                st, _, _ = client.request(
                    "POST",
                    route,
                    headers={"X-LTS-Token": tok, "Origin": "http://evil.example", "Content-Type": "application/json"},
                    body=b"{}",
                )
                self.assertEqual(st, 403, f"Expected 403 bad Origin on POST {route}")
                st, hdrs, _ = client.request("GET", route, headers={"X-LTS-Token": tok})
                self.assertEqual(st, 405, f"Expected 405 on GET {route}")
                self.assertEqual(hdrs.get("allow"), "POST")
                st, _, raw = client.request(
                    "POST",
                    route,
                    headers={**auth_h, "X-LTS-Workspace": str(other_ws)},
                    body=b"{}",
                )
                self.assertEqual(st, 409, f"Expected 409 workspace_mismatch on POST {route}")
                self.assertEqual(json.loads(raw)["code"], "workspace_mismatch")

            # 1) GET /api/harnesses
            st, _, raw = client.request("GET", "/api/harnesses", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200, raw)
            h_res = json.loads(raw)
            self.assertEqual(h_res["active_harnesses"], ["antigravity", "claude-code"])
            h_ids = {h["id"] for h in h_res["harnesses"]}
            self.assertEqual(h_ids, {"antigravity", "claude-code", "codex", "gemini-cli", "grok-build"})

            # 2) POST /api/harnesses/register (dry-run vs workspace write)
            st, _, _ = client.request(
                "POST", "/api/harnesses/register", headers=auth_h, body=json.dumps({"harness": "not-real"}).encode()
            )
            self.assertEqual(st, 400)

            st, _, raw = client.request(
                "POST",
                "/api/harnesses/register",
                headers=auth_h,
                body=json.dumps({"harness": "claude-code", "scope": "workspace", "dry_run": True}).encode(),
            )
            self.assertEqual(st, 200, raw)
            reg_dry = json.loads(raw)
            self.assertTrue(reg_dry["ok"])
            self.assertTrue(reg_dry["dry_run"])
            self.assertFalse(reg_dry["written"])
            self.assertIn("lefttosolve-fleet", reg_dry["preview"])
            self.assertFalse((self.ws / ".mcp.json").exists())

            st, _, raw = client.request(
                "POST",
                "/api/harnesses/register",
                headers=auth_h,
                body=json.dumps({"harness": "claude-code", "scope": "workspace", "dry_run": False}).encode(),
            )
            self.assertEqual(st, 200, raw)
            reg_wr = json.loads(raw)
            self.assertTrue(reg_wr["ok"])
            self.assertTrue(reg_wr["written"])
            self.assertTrue((self.ws / ".mcp.json").is_file())
            mcp_doc = json.loads((self.ws / ".mcp.json").read_text(encoding="utf-8"))
            self.assertIn("lefttosolve-fleet", mcp_doc["mcpServers"])

            st, _, raw = client.request("GET", "/api/harnesses", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            claude_entry = next(h for h in json.loads(raw)["harnesses"] if h["id"] == "claude-code")
            self.assertTrue(claude_entry["mcp_registered"])
            self.assertEqual(claude_entry["registered_scope"], "workspace")

            # 3) GET /api/backend/health
            st, _, raw = client.request("GET", "/api/backend/health?force=1", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200, raw)
            bh = json.loads(raw)
            self.assertEqual(bh["backend_name"], "local")
            self.assertIn("ok", bh)
            self.assertIn("total_slots", bh)
            self.assertIn("free_slots", bh)
            self.assertTrue(isinstance(bh["nodes"], list) and len(bh["nodes"]) >= 1)

            # 4) GET /api/pools/status
            st, _, raw = client.request("GET", "/api/pools/status", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200, raw)
            ps = json.loads(raw)
            self.assertEqual(ps["total_pools"], 2)
            self.assertEqual(ps["total_workers"], 3)
            by_name = {p["name"]: p for p in ps["pools"]}
            self.assertEqual(by_name["ag-main"]["mode"], "mcp_attached")
            self.assertEqual(by_name["cli-rescue"]["mode"], "cli_dispatch")

            st, _, raw = client.request("GET", "/api/pools/status?pool=ag-main", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200, raw)
            self.assertEqual(json.loads(raw)["total_pools"], 1)
            st, _, _ = client.request("GET", "/api/pools/status?pool=missing", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 400)

            # 5) POST /api/pools/start & POST /api/pools/stop
            st, _, raw = client.request(
                "POST", "/api/pools/start", headers=auth_h, body=json.dumps({"pool": "ag-main"}).encode()
            )
            self.assertEqual(st, 200, raw)
            sp_ide = json.loads(raw)
            self.assertTrue(sp_ide["ok"])
            self.assertEqual(sp_ide["mode"], "mcp_attached")
            self.assertEqual([b["mcp_prompt_name"] for b in sp_ide["bundles"]], ["solver-a", "solver-b"])

            st, _, raw = client.request(
                "POST",
                "/api/pools/start",
                headers=auth_h,
                body=json.dumps({"pool": "cli-rescue", "dry_run": True}).encode(),
            )
            self.assertEqual(st, 200, raw)
            sp_cli = json.loads(raw)
            self.assertTrue(sp_cli["ok"])
            self.assertEqual(sp_cli["mode"], "cli_dispatch")
            self.assertTrue(sp_cli["dry_run"])
            self.assertEqual(sp_cli["workers"][0]["status"], "planned")

            st, _, _ = client.request(
                "POST", "/api/pools/start", headers=auth_h, body=json.dumps({"pool": "unknown"}).encode()
            )
            self.assertEqual(st, 400)

            # Write a stale PID record and confirm POST /api/pools/stop reaps it safely
            stale_rec = self.cfg.paths.daemons_dir / "pool_cli-rescue_c.json"
            stale_rec.write_text(
                json.dumps({"pool": "cli-rescue", "worker": "c", "pid": 999999999, "boot_id": "stale-boot"}),
                encoding="utf-8",
            )
            st, _, raw = client.request(
                "POST",
                "/api/pools/stop",
                headers=auth_h,
                body=json.dumps({"pool": "cli-rescue", "timeout_sec": 2.0}).encode(),
            )
            self.assertEqual(st, 200, raw)
            stop_res = json.loads(raw)
            self.assertTrue(stop_res["ok"])
            self.assertEqual(stop_res["already_stopped_count"], 1)
            self.assertFalse(stale_rec.exists())

            # 6) POST /api/fleet/block & POST /api/fleet/unblock + GET /api/overview v0.4.0 fields
            st, _, _ = client.request(
                "POST", "/api/fleet/block", headers=auth_h, body=json.dumps({"reason": "   "}).encode()
            )
            self.assertEqual(st, 400)

            st, _, raw = client.request(
                "POST",
                "/api/fleet/block",
                headers=auth_h,
                body=json.dumps({"reason": "upstream_api_503_outage"}).encode(),
            )
            self.assertEqual(st, 200, raw)
            blk = json.loads(raw)
            self.assertTrue(blk["ok"])
            self.assertEqual(blk["flag"], "BLOCKED_EXTERNAL.flag")
            self.assertIn("upstream_api_503_outage", blk["blocked_external"])
            self.assertTrue(self.cfg.paths.blocked_external_flag.is_file())

            st, _, raw = client.request("GET", "/api/overview", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200, raw)
            ov = json.loads(raw)
            for field in (
                "verified_solves_per_hour",
                "pools",
                "backend_health",
                "hygiene",
                "rescue_count",
                "systematization",
                "blocked_external",
            ):
                self.assertIn(field, ov, f"GET /api/overview missing v0.4.0 field {field!r}")
            self.assertIsInstance(ov["verified_solves_per_hour"], dict)
            self.assertEqual(ov["verified_solves_per_hour"].get("metric"), "verified_solves_per_hour")
            self.assertGreaterEqual(ov["verified_solves_per_hour"]["fleet"]["total_verified"], 1)
            self.assertEqual(len(ov["pools"]), 2)
            self.assertEqual(ov["backend_health"]["backend_name"], "local")
            self.assertIn("status", ov["hygiene"])
            self.assertGreaterEqual(ov["rescue_count"], 1)
            self.assertGreaterEqual(ov["systematization"].get("total_nudges", 0), 2)
            self.assertIn("upstream_api_503_outage", ov["blocked_external"])

            st, _, raw = client.request("POST", "/api/fleet/unblock", headers=auth_h, body=b"{}")
            self.assertEqual(st, 200, raw)
            unblk = json.loads(raw)
            self.assertTrue(unblk["ok"])
            self.assertTrue(unblk["removed"])
            self.assertIsNone(unblk["blocked_external"])
            self.assertFalse(self.cfg.paths.blocked_external_flag.exists())

            st, _, raw = client.request("GET", "/api/overview", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            self.assertIsNone(json.loads(raw)["blocked_external"])

    # ---------- 17. Remote compile backends: HTTP worker, SSH, Hybrid routing & shared utilities ----------

    def test_remote_compile_backends_http_worker_ssh_and_hybrid_routing(self) -> None:
        # 1) Shared backend utility helpers
        self.assertEqual(
            strip_lean_guillemets("FormalConjectures.ErdosProblems.«123».Solution"),
            "FormalConjectures.ErdosProblems.123.Solution",
        )
        self.assertEqual(strip_lean_guillemets("Plain.Module"), "Plain.Module")

        self.assertEqual(compute_remote_slots(6.0), 1)
        self.assertEqual(compute_remote_slots(14.5), 1)
        self.assertEqual(compute_remote_slots(23.0), 2)
        self.assertEqual(compute_remote_slots(64.0), 6)
        self.assertEqual(compute_remote_slots(float("nan")), 1)
        self.assertEqual(compute_remote_slots(16.0, max_slots_override=5), 5)
        self.assertEqual(compute_remote_slots(23.0, max_slots_override=True), 2)  # type: ignore[arg-type]

        # write_if_changed preserves mtime on unchanged bytes and updates on content change
        wic_file = Path(self._tmp.name) / "wic_test.lean"
        self.assertTrue(write_if_changed(wic_file, b"theorem t : True := trivial\n"))
        old_ts = time.time() - 120.0
        os.utime(wic_file, (old_ts, old_ts))
        saved_mtime_ns = wic_file.stat().st_mtime_ns
        self.assertFalse(write_if_changed(wic_file, b"theorem t : True := trivial\n"))
        self.assertEqual(wic_file.stat().st_mtime_ns, saved_mtime_ns)
        self.assertTrue(write_if_changed(wic_file, b"theorem t : 1 = 1 := rfl\n"))
        self.assertEqual(wic_file.read_bytes(), b"theorem t : 1 = 1 := rfl\n")

        # is_oma_tree_fresh checks non-empty .olean + .trace mtime >= .lean source (with guillemets)
        fresh_fc = Path(self._tmp.name) / "fresh_fc"
        src_rel = Path("OMAStatements/S_42.lean")
        src_abs = fresh_fc / src_rel
        src_abs.parent.mkdir(parents=True, exist_ok=True)
        src_abs.write_text("-- statement\n", encoding="utf-8")
        src_old = time.time() - 60.0
        os.utime(src_abs, (src_old, src_old))
        self.assertFalse(is_oma_tree_fresh(fresh_fc, src_rel))

        build_lib = fresh_fc / ".lake" / "build" / "lib" / "lean" / "OMAStatements"
        build_lib.mkdir(parents=True, exist_ok=True)
        ol_p = build_lib / "S_42.olean"
        tr_p = build_lib / "S_42.trace"
        ol_p.write_bytes(b"")  # empty -> stale
        tr_p.write_bytes(b'{"src_sha256":"abc"}\n')
        self.assertFalse(is_oma_tree_fresh(fresh_fc, src_rel))
        ol_p.write_bytes(b"OLEAN_BYTES")
        self.assertTrue(is_oma_tree_fresh(fresh_fc, src_rel))
        self.assertTrue(is_oma_tree_fresh(fresh_fc, Path("OMAStatements/«S_42».lean")))
        # Newer source invalidates cache
        future_ts = time.time() + 60.0
        os.utime(src_abs, (future_ts, future_ts))
        self.assertFalse(is_oma_tree_fresh(fresh_fc, src_rel))
        self.assertFalse(is_oma_tree_fresh(fresh_fc, Path("../escape.lean")))

        # has_functional_local_lake
        empty_fc = Path(self._tmp.name) / "empty_fc"
        empty_fc.mkdir()
        self.assertFalse(has_functional_local_lake(empty_fc))
        (empty_fc / "lakefile.toml").write_text('name = "fc"\n', encoding="utf-8")
        self.assertTrue(has_functional_local_lake(empty_fc))

        # inject_transfer_batch_blobs writes git object, mirrors .oma/batch/files/<sha>, merges queue.tsv & validates SHA
        git_bin = shutil.which("git")
        self.assertIsNotNone(git_bin, "git binary required for inject_transfer_batch_blobs test")
        assert git_bin is not None
        oma_git = Path(self._tmp.name) / "oma_git_repo"
        oma_git.mkdir()
        subprocess.run([git_bin, "init", "-q"], cwd=str(oma_git), check=True)
        blob_bytes = b"theorem OMA.solution : True := trivial\n"
        expected_sha = hashlib.sha1(f"blob {len(blob_bytes)}\x00".encode("ascii") + blob_bytes).hexdigest()
        q_row = f"1700000000\tproofs/demo-42.lean\t{expected_sha}\tdemo-42\tnone"
        batch_payload = {
            "problem_id": "demo-42",
            "blobs": {expected_sha: base64.b64encode(blob_bytes).decode("ascii")},
            "queue_rows": [q_row],
        }
        injected = inject_transfer_batch_blobs(oma_git, batch_payload, git_bin=git_bin)
        self.assertEqual(injected, 1)
        cat_proc = subprocess.run(
            [git_bin, "-C", str(oma_git), "cat-file", "blob", expected_sha],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        self.assertEqual(cat_proc.stdout, blob_bytes)
        self.assertTrue((oma_git / ".oma" / "batch" / "files" / expected_sha).is_file())
        q_lines = (oma_git / ".oma" / "batch" / "queue.tsv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(q_lines, [q_row])
        # Re-injecting identical row deduplicates cleanly
        inject_transfer_batch_blobs(oma_git, batch_payload, git_bin=git_bin)
        self.assertEqual(len((oma_git / ".oma" / "batch" / "queue.tsv").read_text(encoding="utf-8").splitlines()), 1)
        # Mismatched SHA raises ValueError
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(
                oma_git,
                {"blobs": {"0" * 40: base64.b64encode(blob_bytes).decode("ascii")}},
                git_bin=git_bin,
            )

        # 2) Live loopback CompileWorkerServer (`127.0.0.1:0`) & HTTPCompileBackend.health_check()
        worker_fc = Path(self._tmp.name) / "worker_fc"
        worker_oma = Path(self._tmp.name) / "worker_oma"
        worker_fc.mkdir()
        worker_oma.mkdir()
        (worker_fc / "lakefile.toml").write_text('name = "fc"\n', encoding="utf-8")
        (worker_fc / "lean-toolchain").write_text("leanprover/lean4:v4.16.0\n", encoding="utf-8")
        self.cfg.paths.fc_root.mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.fc_root / "lean-toolchain").write_text("leanprover/lean4:v4.16.0\n", encoding="utf-8")

        worker_tok = "worker-secret-token-xyz"
        w_srv = CompileWorkerServer(
            ("127.0.0.1", 0),
            self.cfg,
            token=worker_tok,
            node_id="http-worker-1",
            fc_dir=worker_fc,
            oma_dir=worker_oma,
            max_slots=4,
        )
        w_thread = threading.Thread(target=w_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        w_thread.start()

        def _stop_worker() -> None:
            w_srv.shutdown()
            w_srv.server_close()
            w_thread.join(timeout=3)

        self.addCleanup(_stop_worker)
        w_client = _NoRedirectClient(w_srv.bound_host, w_srv.bound_port)
        w_auth = {"X-LTS-Worker-Token": worker_tok, "Content-Type": "application/json"}

        # Bearer/token auth 401
        st, _, _ = w_client.request("GET", "/v1/health")
        self.assertEqual(st, 401)
        st, _, _ = w_client.request("GET", "/v1/health", headers={"X-LTS-Worker-Token": "wrong-token"})
        self.assertEqual(st, 401)
        st, _, _ = w_client.request("POST", "/v1/stage", headers={"Content-Type": "application/json"}, body=b"{}")
        self.assertEqual(st, 401)

        # GET /v1/health -> 200
        st, _, raw = w_client.request("GET", "/v1/health", headers={"X-LTS-Worker-Token": worker_tok})
        self.assertEqual(st, 200, raw)
        h_json = json.loads(raw)
        self.assertTrue(h_json["ok"])
        self.assertEqual(h_json["node_id"], "http-worker-1")
        self.assertEqual(h_json["max_slots"], 4)
        self.assertEqual(h_json["free_slots"], 4)
        self.assertFalse(h_json["maintenance"])

        # POST /v1/stage writes file first time and reports unchanged second time
        stage_body = json.dumps(
            {
                "prereqs": [
                    {
                        "rel": "OMAStatements/S_stage.lean",
                        "b64": base64.b64encode(b"-- staged prereq\n").decode("ascii"),
                    }
                ],
                "build_missing": False,
            }
        ).encode("utf-8")
        st, _, raw = w_client.request("POST", "/v1/stage", headers=w_auth, body=stage_body)
        self.assertEqual(st, 200, raw)
        st1 = json.loads(raw)
        self.assertTrue(st1["ok"])
        self.assertIn("OMAStatements/S_stage.lean", st1["written"])
        self.assertTrue((worker_fc / "OMAStatements" / "S_stage.lean").is_file())

        st, _, raw = w_client.request("POST", "/v1/stage", headers=w_auth, body=stage_body)
        self.assertEqual(st, 200, raw)
        self.assertIn("OMAStatements/S_stage.lean", json.loads(raw)["unchanged"])

        # NaN / Infinity rejected with 400
        for bad_json in (b'{"prereqs": [], "timeout_sec": NaN}', b'{"prereqs": [], "timeout_sec": Infinity}'):
            st, _, _ = w_client.request("POST", "/v1/stage", headers=w_auth, body=bad_json)
            self.assertEqual(st, 400, f"Expected 400 for {bad_json!r}")

        # > 16 MiB body rejected immediately with 413
        oversized_worker_req = (
            f"POST /v1/stage HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{w_srv.bound_port}\r\n"
            f"X-LTS-Worker-Token: {worker_tok}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {16 * 1024 * 1024 + 1}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        st, _, _ = w_client.raw_request(oversized_worker_req)
        self.assertEqual(st, 413)

        # HTTPCompileBackend.health_check() against live worker (healthy + toolchain mismatch + maintenance 503)
        http_be = HTTPCompileBackend(
            self.cfg,
            node_cfg={
                "id": "http-worker-1",
                "transport": "http",
                "url": w_srv.base_url,
                "token": worker_tok,
                "tags": ["fast"],
            },
        )
        hc = http_be.health_check()
        self.assertTrue(hc.ok, hc.message)
        self.assertEqual(hc.backend_name, "http")
        self.assertEqual(hc.total_slots, 4)
        self.assertEqual(hc.free_slots, 4)
        self.assertTrue(hc.nodes[0]["toolchain_match"])

        # Toolchain mismatch causes HTTPCompileBackend.health_check() to report ok=False
        (worker_fc / "lean-toolchain").write_text("leanprover/lean4:v4.99.0\n", encoding="utf-8")
        hc_mismatch = http_be.health_check()
        self.assertFalse(hc_mismatch.ok)
        self.assertIn("mismatch", hc_mismatch.message.lower())
        (worker_fc / "lean-toolchain").write_text("leanprover/lean4:v4.16.0\n", encoding="utf-8")

        # Maintenance mode -> 503 on health and stage, and HTTPCompileBackend.health_check() reports ok=False
        w_srv.set_maintenance(True)
        st, _, raw = w_client.request("GET", "/v1/health", headers={"X-LTS-Worker-Token": worker_tok})
        self.assertEqual(st, 503)
        self.assertTrue(json.loads(raw)["maintenance"])
        st, _, _ = w_client.request("POST", "/v1/stage", headers=w_auth, body=stage_body)
        self.assertEqual(st, 503)
        hc_maint = http_be.health_check()
        self.assertFalse(hc_maint.ok)
        self.assertIn("maintenance", hc_maint.message.lower())
        w_srv.set_maintenance(False)
        self.assertTrue(http_be.health_check().ok)

        # 3) SSHCompileBackend REMOTE_UNAVAILABLE (75) & local fallback gating (has_functional_local_lake)
        ssh_fc = Path(self._tmp.name) / "ssh_fc"
        ssh_oma = Path(self._tmp.name) / "ssh_oma"
        ssh_fc.mkdir()
        ssh_oma.mkdir()
        target_lean = ssh_fc / "Demo.lean"
        target_lean.write_text("theorem demo : True := trivial\n", encoding="utf-8")
        creq = CompileRequest(worker="a", file_path=target_lean, fc_dir=ssh_fc, oma_dir=ssh_oma, timeout_sec=30)

        ssh_fail = subprocess.CompletedProcess(args=["ssh"], returncode=255, stdout=b"", stderr=b"Connection refused")

        # 3a) fallback_local=True but NO lakefile -> gated by has_functional_local_lake, returns 75 REMOTE_UNAVAILABLE
        ssh_be = SSHCompileBackend(
            self.cfg,
            node_cfg={
                "id": "ssh-node-1",
                "transport": "ssh",
                "host": "127.0.0.1",
                "remote_fc_dir": "/remote/fc",
                "retries": 0,
                "fallback_local": True,
            },
        )
        with mock.patch("lts_fleet.backends.ssh_offload.subprocess.run", return_value=ssh_fail), \
             mock.patch("lts_fleet.backends.ssh_offload.LocalBackend.compile") as m_local_compile:
            res_no_lake = ssh_be.compile(creq)
        self.assertEqual(res_no_lake.exit_code, 75)
        self.assertIn("REMOTE_UNAVAILABLE", res_no_lake.output)
        self.assertEqual(res_no_lake.node_id, "ssh-node-1")
        m_local_compile.assert_not_called()

        # 3b) Functional lakefile present, but fallback_local=False -> still returns 75 REMOTE_UNAVAILABLE
        (ssh_fc / "lakefile.toml").write_text('name = "fc"\n', encoding="utf-8")
        self.assertTrue(has_functional_local_lake(ssh_fc))
        ssh_no_fb = SSHCompileBackend(
            self.cfg,
            node_cfg={
                "id": "ssh-node-1",
                "transport": "ssh",
                "host": "127.0.0.1",
                "remote_fc_dir": "/remote/fc",
                "retries": 0,
                "fallback_local": False,
            },
        )
        with mock.patch("lts_fleet.backends.ssh_offload.subprocess.run", return_value=ssh_fail), \
             mock.patch("lts_fleet.backends.ssh_offload.LocalBackend.compile") as m_local_compile:
            res_no_fb = ssh_no_fb.compile(creq)
        self.assertEqual(res_no_fb.exit_code, 75)
        self.assertIn("REMOTE_UNAVAILABLE", res_no_fb.output)
        m_local_compile.assert_not_called()

        # 3c) Functional lakefile present AND fallback_local=True -> falls back to LocalBackend.compile
        local_ok = CompileResult(0, 0.05, 0.0, "local fallback ok", [], backend_name="local", node_id="local")
        with mock.patch("lts_fleet.backends.ssh_offload.subprocess.run", return_value=ssh_fail), \
             mock.patch("lts_fleet.backends.ssh_offload.LocalBackend.compile", return_value=local_ok) as m_local_compile:
            res_fb = ssh_be.compile(creq)
        self.assertEqual(res_fb.exit_code, 0)
        self.assertEqual(res_fb.backend_name, "local")
        m_local_compile.assert_called_once()

        # 4) HybridBackend affinity, warm-root, lowest-latency & cooldown failover routing
        hyb_cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "testuser",
                "workspace_dir": str(self.ws),
                "pools": [
                    {
                        "name": "gpu-pool",
                        "harness": "antigravity",
                        "model": "default",
                        "workers": 1,
                        "worker_names": ["a"],
                        "tier": "any",
                        "node_affinity": "gpu",
                    },
                    {
                        "name": "any-pool",
                        "harness": "antigravity",
                        "model": "default",
                        "workers": 1,
                        "worker_names": ["b"],
                        "tier": "any",
                        "node_affinity": "any",
                    },
                ],
                "submission": {"mode": "site", "submitters": 1},
                "backend": {
                    "provider": "hybrid",
                    "fallback_local": False,
                    "nodes": [
                        {"id": "node-gpu", "transport": "http", "url": "http://127.0.0.1:19991", "tags": ["gpu"], "max_slots": 4},
                        {"id": "node-cpu", "transport": "ssh", "host": "127.0.0.1", "tags": ["cpu"], "max_slots": 4},
                        {"id": "local", "transport": "local", "tags": ["default"], "max_slots": 2},
                    ],
                },
            },
            self.cfg_path,
        )
        hyb = HybridBackend(hyb_cfg, options={"dead_node_cooldown_sec": 60.0})

        class _NodeStub:
            def __init__(self, nid: str, *, fail_unavail: bool = False):
                self.nid = nid
                self.fail_unavail = fail_unavail
                self.calls: list[str] = []

            def compile(self, req: CompileRequest) -> CompileResult:
                self.calls.append(req.file_path.name)
                if self.fail_unavail:
                    return CompileResult(75, 0.01, 0.0, f"REMOTE_UNAVAILABLE ({self.nid}): down", [], "stub", self.nid)
                return CompileResult(0, 0.01, 0.0, "ok", [], "stub", self.nid)

            def health_check(self) -> BackendHealth:
                ok = not self.fail_unavail
                return BackendHealth(
                    ok=ok,
                    backend_name="stub",
                    message="ok" if ok else "down",
                    latency_ms=10.0,
                    total_slots=4 if ok else 0,
                    free_slots=4 if ok else 0,
                    nodes=[{"id": self.nid, "ok": ok, "max_slots": 4, "free_slots": 4 if ok else 0}],
                )

        stubs: dict[str, _NodeStub] = {}
        now_mono = time.monotonic()
        for entry in hyb._nodes:
            st_obj = _NodeStub(entry.node_id)
            stubs[entry.node_id] = st_obj
            entry.backend = st_obj
            entry.latency_ms = {"node-gpu": 25.0, "node-cpu": 10.0, "local": 50.0}[entry.node_id]
            entry.last_health_at = now_mono

        hyb_fc = ssh_fc  # already has lakefile.toml
        f_p100_h1 = hyb_fc / "P100.R1.H1.lean"
        f_p100_h2 = hyb_fc / "P100.R1.H2.lean"
        f_p200 = hyb_fc / "P200.lean"
        for fp in (f_p100_h1, f_p100_h2, f_p200):
            fp.write_text("theorem t : True := trivial\n", encoding="utf-8")

        # 4a) Worker 'a' has node_affinity="gpu" -> routes to node-gpu despite node-cpu having lower latency
        r1 = hyb.compile(CompileRequest(worker="a", file_path=f_p100_h1, fc_dir=hyb_fc, oma_dir=ssh_oma))
        self.assertEqual(r1.exit_code, 0)
        self.assertEqual(r1.node_id, "node-gpu")

        # 4b) Worker 'b' (affinity="any") compiles sibling P100.R1.H2 -> warm-root affinity routes to node-gpu
        r2 = hyb.compile(CompileRequest(worker="b", file_path=f_p100_h2, fc_dir=hyb_fc, oma_dir=ssh_oma))
        self.assertEqual(r2.exit_code, 0)
        self.assertEqual(r2.node_id, "node-gpu")

        # 4c) Cold root P200 for worker 'b' -> lowest-latency healthy node (node-cpu)
        r3 = hyb.compile(CompileRequest(worker="b", file_path=f_p200, fc_dir=hyb_fc, oma_dir=ssh_oma))
        self.assertEqual(r3.exit_code, 0)
        self.assertEqual(r3.node_id, "node-cpu")

        # 4d) Cooldown failover: node-gpu fails with 75 REMOTE_UNAVAILABLE -> fails over to node-cpu and skips node-gpu during cooldown
        stubs["node-gpu"].fail_unavail = True
        gpu_calls_before = len(stubs["node-gpu"].calls)
        r4 = hyb.compile(CompileRequest(worker="a", file_path=f_p100_h1, fc_dir=hyb_fc, oma_dir=ssh_oma))
        self.assertEqual(r4.exit_code, 0)
        self.assertEqual(r4.node_id, "node-cpu")
        self.assertEqual(len(stubs["node-gpu"].calls), gpu_calls_before + 1)

        # Next call for worker 'a' must bypass cooled-down node-gpu without calling it again
        r5 = hyb.compile(CompileRequest(worker="a", file_path=f_p100_h2, fc_dir=hyb_fc, oma_dir=ssh_oma))
        self.assertEqual(r5.exit_code, 0)
        self.assertEqual(r5.node_id, "node-cpu")
        self.assertEqual(len(stubs["node-gpu"].calls), gpu_calls_before + 1)

        # Aggregated health_check reports degraded (2/3 healthy)
        hyb_health = hyb.health_check()
        self.assertTrue(hyb_health.ok)
        self.assertEqual(hyb_health.backend_name, "hybrid")
        self.assertEqual(len(hyb_health.nodes), 3)
        gpu_h = next(n for n in hyb_health.nodes if n["id"] == "node-gpu")
        self.assertFalse(gpu_h["ok"])
        self.assertGreater(gpu_h["cooldown_remaining_sec"], 0.0)

    # ---------- 18. Release notes v0.4.0 & release workflow enforcement ----------

    def test_release_notes_v040_and_workflow_enforcement(self) -> None:
        notes_path = REPO_ROOT / "docs" / "releases" / f"v{__version__}.md"
        self.assertTrue(notes_path.is_file(), f"Missing curated release notes: {notes_path}")
        self.assertEqual(notes_path.name, f"v{__version__}.md")
        notes_text = notes_path.read_text(encoding="utf-8")
        self.assertTrue(notes_text.strip(), "Release notes file must be non-empty")

        # Expected public sections are present
        for required_phrase in (f"LeftToSolve Fleet v{__version__}", "What's New", "Quick Install", "SHA256SUMS.txt"):
            self.assertIn(required_phrase, notes_text)

        # Zero internal audit / test-count / lane / local-path leaks
        forbidden_patterns = (
            r"\b\d+\s+(?:unit\s+|offline\s+)?tests?\b",
            r"\bunittest\b",
            r"\bLane\s+\d",
            r"\bWave\s+\d",
            r"\bmassive[- ]audit\b",
            r"\baudit-v0\d+\b",
            r"\b(?:TODO|FIXME)\b",
            r"[A-Za-z]:\\Users\\",
            r"/Users/[A-Za-z0-9._-]+/",
            r"/home/[A-Za-z0-9._-]+/",
        )
        for pat in forbidden_patterns:
            self.assertIsNone(
                re.search(pat, notes_text, re.IGNORECASE),
                f"Release notes leaked forbidden pattern {pat!r}",
            )

        # Release workflow enforces curated --notes-file and never uses --generate-notes
        wf_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
        self.assertTrue(wf_path.is_file(), f"Missing release workflow: {wf_path}")
        wf_text = wf_path.read_text(encoding="utf-8")
        self.assertIn("--notes-file", wf_text)
        self.assertIn("docs/releases/", wf_text)
        self.assertNotIn("--generate-notes", wf_text)

    # ---------- 19. Remote backend security & validation hardening ----------

    def test_remote_backends_security_and_validation_hardening(self) -> None:
        # 1) SSHCompileBackend host/user validation, "--" delimiter, and stdin probe
        for bad_node in (
            {"id": "s1", "host": ""},
            {"id": "s2", "host": "-oProxyCommand=calc"},
            {"id": "s3", "host": "good.host", "user": "-bad"},
            {"id": "s4", "host": "bad host"},
        ):
            with self.assertRaises(ValueError):
                SSHCompileBackend(self.cfg, node_cfg=bad_node)

        ssh_be = SSHCompileBackend(
            self.cfg,
            node_cfg={"id": "s-ok", "host": "build.example.invalid", "user": "builder", "remote_fc_dir": "/opt/fc"},
        )
        cmd = ssh_be._build_ssh_cmd(["python3", "-", "/opt/fc"])
        self.assertIn("--", cmd)
        sep_idx = cmd.index("--")
        self.assertEqual(cmd[sep_idx + 1], "builder@build.example.invalid")

        # 2) CompileWorkerServer refuses explicit empty token on non-loopback binds & auto-generates on loopback
        worker_fc = Path(self._tmp.name) / "sec_fc"
        worker_oma = Path(self._tmp.name) / "sec_oma"
        worker_fc.mkdir()
        worker_oma.mkdir()
        with self.assertRaises(ValueError):
            CompileWorkerServer(
                ("0.0.0.0", 0),
                self.cfg,
                token="",
                node_id="bad-empty",
                fc_dir=worker_fc,
                oma_dir=worker_oma,
            )

        w_srv = CompileWorkerServer(
            ("127.0.0.1", 0),
            self.cfg,
            token="",
            node_id="auto-tok",
            fc_dir=worker_fc,
            oma_dir=worker_oma,
        )
        self.assertTrue(bool(w_srv.auth_token))
        w_thread = threading.Thread(target=w_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        w_thread.start()
        self.addCleanup(lambda: (w_srv.shutdown(), w_srv.server_close(), w_thread.join(timeout=3)))

        client = _NoRedirectClient(w_srv.bound_host, w_srv.bound_port)
        auth = {"X-LTS-Worker-Token": w_srv.auth_token, "Content-Type": "application/json"}

        # Reject path traversal in /v1/stage and disallowed extra_args in /v1/compile
        bad_stage = json.dumps({"prereqs": [{"rel": "../../evil.lean", "b64": base64.b64encode(b"x").decode()}]}).encode()
        st, _, _ = client.request("POST", "/v1/stage", headers=auth, body=bad_stage)
        self.assertEqual(st, 400)

        bad_compile = json.dumps(
            {
                "target_rel": "OMAStatements/S_ok.lean",
                "target_b64": base64.b64encode(b"theorem t : True := trivial\n").decode(),
                "extra_args": ["--plugin=/tmp/evil.so"],
            }
        ).encode()
        st, _, _ = client.request("POST", "/v1/compile", headers=auth, body=bad_compile)
        self.assertEqual(st, 400)

        # Reject duplicate Content-Length and Transfer-Encoding
        dup_cl = (
            f"POST /v1/stage HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{w_srv.bound_port}\r\n"
            f"X-LTS-Worker-Token: {w_srv.auth_token}\r\n"
            f"Content-Length: 2\r\n"
            f"Content-Length: 2\r\n"
            f"Connection: close\r\n\r\n{{}}"
        ).encode("ascii")
        st, _, _ = client.raw_request(dup_cl)
        self.assertEqual(st, 400)

        # 3) inject_transfer_batch_blobs rejects malformed SHA keys & non-5-col or traversal queue_rows
        git_bin = shutil.which("git")
        self.assertIsNotNone(git_bin)
        assert git_bin is not None
        oma_git = Path(self._tmp.name) / "sec_oma_git"
        oma_git.mkdir()
        subprocess.run([git_bin, "init", "-q"], cwd=str(oma_git), check=True)
        blob_bytes = b"theorem OMA.solution : True := trivial\n"
        good_sha = hashlib.sha1(f"blob {len(blob_bytes)}\x00".encode("ascii") + blob_bytes).hexdigest()
        b64_blob = base64.b64encode(blob_bytes).decode("ascii")
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(oma_git, {"blobs": {"not-a-sha": b64_blob}}, git_bin=git_bin)
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(
                oma_git,
                {"blobs": {good_sha: b64_blob}, "queue_rows": [f"demo\tproofs/demo.lean\t{good_sha}"]},
                git_bin=git_bin,
            )
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(
                oma_git,
                {"blobs": {good_sha: b64_blob}, "queue_rows": [f"1700000000\t../evil.lean\t{good_sha}\tdemo\tnone"]},
                git_bin=git_bin,
            )

        # 4) HybridBackend respects explicit empty nodes + fallback_local=False
        import copy as _copy
        cfg_empty = _copy.deepcopy(self.cfg.data)
        cfg_empty["backend"] = {"provider": "hybrid", "nodes": [], "fallback_local": False}
        hyb_empty = HybridBackend(FleetConfig(cfg_empty, self.cfg.config_path))
        self.assertEqual(hyb_empty._nodes, [])
        self.assertFalse(hyb_empty.health_check().ok)

    # ---------- 20. Per-root locks, shipping-lane slot reservation, and error-first diagnostics ----------

    def test_per_root_locks_shipping_priority_and_diagnostics(self) -> None:
        from lts_fleet.backends import format_lean_diagnostics, oma_root_lock_name
        from lts_fleet.backends.ssh_offload import _REMOTE_SSH_DRIVER

        # 1) Per-root Lake lock parity across statement & reduction forms, and isolation across roots
        s_lock = oma_root_lock_name("OMAStatements.S_Erdos1182_erdos_1182")
        r_lock = oma_root_lock_name("OMAReductions/R_Erdos1182_erdos_1182_R2_H2.lean")
        self.assertEqual(s_lock, r_lock)
        self.assertEqual(s_lock, "oma_lake_build_Erdos1182_erdos_1182.lock")
        other_lock = oma_root_lock_name("OMAReductions.R_Green14_W_3_16_R3_H1")
        self.assertNotEqual(s_lock, other_lock)
        self.assertEqual(other_lock, "oma_lake_build_Green14_W_3_16.lock")
        self.assertEqual(oma_root_lock_name("FormalConjectures.ErdosProblems.«1182»"), "oma_lake_build_fc.lock")

        # 2) Error-first + tail-120 diagnostics never bury tail errors under 150 warnings
        warn_lines = [f"proofs/demo.lean:{i}:1: warning: unused variable x{i}" for i in range(1, 151)]
        err_lines = [
            "proofs/demo.lean:200:4: error: type mismatch",
            "(kernel) excessive memory consumption detected",
        ]
        raw_out = "\n".join(warn_lines + err_lines)
        dv = format_lean_diagnostics(raw_out, 1)
        self.assertEqual(dv["error_count"], 2)
        self.assertEqual(dv["hard_errors"], err_lines)
        self.assertEqual(len(dv["tail_lines"]), 120)
        self.assertEqual(dv["tail_lines"][-2:], err_lines)
        self.assertEqual(dv["total_lines"], 152)

        # 3) CompileWorkerServer shipping-lane reservation & disjoint per-root locks
        worker_fc = Path(self._tmp.name) / "prio_fc"
        worker_oma = Path(self._tmp.name) / "prio_oma"
        worker_fc.mkdir()
        worker_oma.mkdir()
        w_srv = CompileWorkerServer(
            ("127.0.0.1", 0),
            self.cfg,
            token="prio-tok",
            node_id="prio-worker",
            fc_dir=worker_fc,
            oma_dir=worker_oma,
            max_slots=3,
        )
        self.addCleanup(w_srv.server_close)

        # Distinct roots get distinct in-process locks
        self.assertIsNot(
            w_srv._get_root_lock(oma_root_lock_name("OMAStatements.S_RootA")),
            w_srv._get_root_lock(oma_root_lock_name("OMAStatements.S_RootB")),
        )
        self.assertIs(
            w_srv._get_root_lock(oma_root_lock_name("OMAStatements.S_RootA")),
            w_srv._get_root_lock(oma_root_lock_name("OMAReductions.R_RootA_R1_H1")),
        )

        # While a shipping verify is active, interactive compiles cap at 1/3 while shipping can claim slots 2 & 3
        with w_srv._slot_cond:
            w_srv._active_verifies = 1
        self.assertTrue(w_srv._try_acquire_slot(priority="interactive"))
        self.assertFalse(w_srv._try_acquire_slot(priority="interactive"))
        self.assertTrue(w_srv._try_acquire_slot(priority="shipping"))
        self.assertTrue(w_srv._try_acquire_slot(priority="shipping"))
        self.assertFalse(w_srv._try_acquire_slot(priority="shipping"))
        w_srv._release_slot(priority="shipping")
        w_srv._release_slot(priority="shipping")
        w_srv._release_slot(priority="interactive")
        with w_srv._slot_cond:
            w_srv._active_verifies = 0

        # When idle (no shipping active), all 3 interactive slots are open
        for _ in range(3):
            self.assertTrue(w_srv._try_acquire_slot(priority="interactive"))
        self.assertFalse(w_srv._try_acquire_slot(priority="interactive"))
        for _ in range(3):
            w_srv._release_slot(priority="interactive")

        # 4) Embedded SSH driver script parses & compiles cleanly with zero syntax issues
        compile(_REMOTE_SSH_DRIVER, "<ssh_driver>", "exec")


if __name__ == "__main__":
    unittest.main(verbosity=2)
