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
    "LTS_UI_PREFS_PATH",
    "LTS_FLEET_ALLOW_PLUGINS",
    "LTS_FLEET_TRUSTED_PLUGIN_ROOTS",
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
        prefs_ep = mock.patch.dict(os.environ, {"LTS_UI_PREFS_PATH": str(Path(self._tmp.name) / "ui_prefs.json")})
        prefs_ep.start()
        self.addCleanup(prefs_ep.stop)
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
            "pools.0.name",
            "pools.0.harness",
            "pools.0.workers",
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
        # Untrusted workspace blocks custom overseer.nudge_command_argv; trusted workspace permits it
        svc = FleetService(self.cfg_path)
        payload_local = {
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
        res_untrusted = svc.save_settings(payload_local)
        self.assertFalse(res_untrusted["ok"], res_untrusted)
        self.assertIn("overseer.nudge_command_argv", res_untrusted.get("errors") or {})
        with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.ws.resolve())}):
            res_local = svc.save_settings(payload_local)
        self.assertTrue(res_local["ok"], res_local)
        self.assertEqual(res_local["config"]["schema_version"], 2)
        self.assertEqual(res_local["config"]["pools"][0]["worker_names"], ["a", "b", "c", "d", "e"])
        self.assertEqual(res_local["config"]["pools"][0]["workers"], 5)
        self.assertEqual(res_local["config"]["submission"]["submitters"], 2)
        self.assertEqual(res_local["config"]["aggressiveness"], "quiet")
        self.assertEqual(res_local["config"]["resources"]["lean_threads"], 2)
        self.assertEqual(res_local["config"]["hygiene"]["interval_sec"], 45)
        self.assertEqual(res_local["config"]["backend"]["provider"], "local")
        self.assertEqual(res_local["reload_impact"]["hot_reloaded"], [])
        self.assertIn("aggressiveness", res_local["reload_impact"]["will_apply_on_start"])
        self.assertIn("resources", res_local["reload_impact"]["will_apply_on_start"])
        self.assertIn("overseer", res_local["reload_impact"]["will_apply_on_start"])
        self.assertIn("hygiene", res_local["reload_impact"]["will_apply_on_start"])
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
        self.assertFalse(res_backend["reload_impact"]["restart_required"])
        self.assertFalse(res_backend["reload_impact"]["needs_daemon_restart"])
        self.assertEqual(res_backend["reload_impact"]["daemons_to_restart"], [])
        self.assertEqual(res_backend["reload_impact"]["hot_reloaded"], [])

        # With a running daemon, backend changes MUST require restarting all daemons
        with mock.patch(
            "lts_fleet.service.daemon_status",
            return_value={
                "running_total": 1,
                "running_count": 1,
                "daemons": [{"name": "refresher", "running": True}],
            },
        ):
            res_backend_live = svc.save_settings(
                {
                    "backend": {
                        "provider": "hybrid",
                        "fallback_local": False,
                        "nodes": [
                            {"id": "local", "transport": "local", "tags": ["default"]},
                            {"id": "worker-1", "transport": "http", "url": "http://127.0.0.1:8742", "tags": ["fast", "gpu"]},
                        ],
                    }
                }
            )
        self.assertTrue(res_backend_live["ok"], res_backend_live)
        self.assertTrue(res_backend_live["reload_impact"]["restart_required"])
        self.assertTrue(res_backend_live["reload_impact"]["needs_daemon_restart"])
        self.assertEqual(res_backend_live["reload_impact"]["daemons_to_restart"], ["all"])

        # Non-local backend with no running daemons: nothing hot-reloaded; changes apply on start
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
        self.assertNotIn("overseer", res_remote["reload_impact"]["hot_reloaded"])
        self.assertIn("overseer", res_remote["reload_impact"]["will_apply_on_start"])
        self.assertFalse(res_remote["reload_impact"]["restart_required"])
        self.assertEqual(res_remote["reload_impact"]["daemons_to_restart"], [])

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
        self.assertIsNone(
            re.search(r"(?<!\.style\.)cursor", js_txt, re.IGNORECASE),
            "Stale Cursor harness reference found in app.js",
        )
        # Verify generated README-PORTABLE.txt lists Grok Build (never Cursor) and Linux mentions zenity/kdialog
        readme_tmp = Path(self._tmp.name) / "readme_check"
        for tgt in ("windows-x64", "macos-arm64", "linux-x64"):
            tdir = readme_tmp / tgt
            brb._write_portable_launchers(tdir, tgt, __version__)
            rtxt = (tdir / "README-PORTABLE.txt").read_text(encoding="utf-8")
            if tgt == "windows-x64":
                self.assertIn("Grok Build", rtxt, f"{tgt} README-PORTABLE.txt must list Grok Build")
            self.assertNotIn("Cursor", rtxt, f"{tgt} README-PORTABLE.txt must not mention Cursor")
            self.assertNotIn("cursor", rtxt.lower(), f"{tgt} README-PORTABLE.txt must not mention cursor")
            if tgt == "linux-x64":
                self.assertIn("zenity", rtxt)
                self.assertIn("kdialog", rtxt)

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

        # Structured doctor report defaults to strictly read-only (auto_heal=False)
        fake_snap = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.service.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.setup_init.auto_heal_workspace") as mock_heal:
            rep = collect_doctor_report(FleetConfig({}, fresh_ws / "fleet.config.json"))
            mock_heal.assert_not_called()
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

        # 401 unauthorized HTML template, index.html, and app.js HTML markup must have zero inline style= attributes (CSP style-src 'self')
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

        from html.parser import HTMLParser

        class _InlineStyleAttrParser(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.hits: list[str] = []

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                for attr_name, _ in attrs:
                    if attr_name.lower() == "style":
                        self.hits.append(tag)

            handle_startendtag = handle_starttag

        index_html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        style_parser = _InlineStyleAttrParser()
        style_parser.feed(index_html)
        self.assertEqual(style_parser.hits, [], f"Inline style= attribute(s) in index.html: {style_parser.hits}")

        inline_style_tag_re = re.compile(
            r"<[a-zA-Z][a-zA-Z0-9:-]*\s+(?:[^<>\"';]|\"[^\"]*\"|'[^']*')*?(?<![.\w$-])style\s*=",
            re.IGNORECASE,
        )
        # Sanity-check scanner detects inline tag attributes without flagging JS style property access.
        self.assertTrue(inline_style_tag_re.search('<div class="x" style="color:red">'))
        self.assertTrue(inline_style_tag_re.search("<span\n  style='display:none'>"))
        self.assertIsNone(inline_style_tag_re.search('el.style.display = "none";'))
        self.assertIsNone(inline_style_tag_re.search("const rootStyle = document.documentElement.style;"))
        self.assertIsNone(inline_style_tag_re.search("if (a < b) { el.style = x; }"))

        app_js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        js_style_hits = inline_style_tag_re.findall(app_js)
        self.assertEqual(js_style_hits, [], f"Inline HTML style= attribute(s) in app.js: {js_style_hits}")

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
            self.assertIn("pools.0.workers", json.loads(raw).get("errors", {}))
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

            # GET /api/doctor is strictly read-only by default (does not call auto_heal_workspace)
            with mock.patch("lts_fleet.setup_init.auto_heal_workspace") as mock_doctor_heal:
                st, _, raw = client.request("GET", "/api/doctor", headers={"X-LTS-Token": tok})
            mock_doctor_heal.assert_not_called()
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

            # POST /api/wizard/ssh-key (GUI helper restricts paths to ~/.ssh and workspace root)
            key_p = self.ws / "http_ssh" / "oma_http_ed25519"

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
        from lts_fleet.events import utc_now_iso
        site_tsv = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch" / "site.tsv"
        site_tsv.parent.mkdir(parents=True, exist_ok=True)
        site_tsv.write_text(
            f"{utc_now_iso()}\tsubmitter\tproofs/demo-solved-1.lean\treceipt 1\n",
            encoding="utf-8",
        )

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
            self.assertEqual(by_name["ag-main"]["mode"], "cli_dispatch")
            self.assertEqual(by_name["cli-rescue"]["mode"], "cli_dispatch")

            st, _, raw = client.request("GET", "/api/pools/status?pool=ag-main", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200, raw)
            self.assertEqual(json.loads(raw)["total_pools"], 1)
            st, _, _ = client.request("GET", "/api/pools/status?pool=missing", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 400)

            # 5) POST /api/pools/start & POST /api/pools/stop
            st, _, raw = client.request(
                "POST",
                "/api/pools/start",
                headers=auth_h,
                body=json.dumps({"pool": "ag-main", "dry_run": True}).encode(),
            )
            self.assertEqual(st, 200, raw)
            sp_ag = json.loads(raw)
            self.assertTrue(sp_ag["ok"])
            self.assertEqual(sp_ag["mode"], "cli_dispatch")
            self.assertTrue(sp_ag["dry_run"])
            self.assertEqual([b["mcp_prompt_name"] for b in sp_ag["bundles"]], ["solver-a", "solver-b"])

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

        # While 1 shipping verify is active on a 3-slot host, up to 2 interactive compiles can use the remaining slots (3/3)
        with w_srv._slot_cond:
            w_srv._active_slots = 1
            w_srv._active_verifies = 1
        self.assertTrue(w_srv._try_acquire_slot(priority="interactive"))
        self.assertTrue(w_srv._try_acquire_slot(priority="interactive"))
        self.assertFalse(w_srv._try_acquire_slot(priority="interactive"))
        self.assertFalse(w_srv._try_acquire_slot(priority="shipping"))
        w_srv._release_slot(priority="interactive")
        w_srv._release_slot(priority="interactive")
        with w_srv._slot_cond:
            w_srv._active_slots = 0
            w_srv._active_verifies = 0

        # When idle (no shipping active), all 3 interactive slots are open
        for _ in range(3):
            self.assertTrue(w_srv._try_acquire_slot(priority="interactive"))
        self.assertFalse(w_srv._try_acquire_slot(priority="interactive"))
        for _ in range(3):
            w_srv._release_slot(priority="interactive")

        # 4) Embedded SSH driver script parses & compiles cleanly with zero syntax issues
        compile(_REMOTE_SSH_DRIVER, "<ssh_driver>", "exec")

    def test_wizard_verify_github_ssh_test_backend_and_remote_provision(self) -> None:
        """Wizard live GitHub .keys verification, draft backend testing, and remote backend provisioning."""
        import io
        import urllib.error
        import urllib.request

        ws_dir = Path(self._tmp.name) / "wiz_v042_ws"
        ws_dir.mkdir()
        _srv, client, tok = self._start_server(ws_dir / "fleet.config.json")
        hdrs = {
            "X-LTS-Token": tok,
            "Content-Type": "application/json",
            "X-LTS-Workspace": str(ws_dir.resolve()),
        }

        # 1) GET /api/doctor exposes backend, cli_on_path, and has_local_lake
        st, _, raw = client.request("GET", "/api/doctor", headers={"X-LTS-Token": tok})
        self.assertEqual(st, 200, raw)
        doc = json.loads(raw)
        self.assertIn("backend", doc)
        self.assertIn("cli_on_path", doc)
        self.assertIn("has_local_lake", doc)

        # 2) POST /api/wizard/verify-github-ssh — missing key on disk
        missing_key = ws_dir / "missing_key"
        st, _, raw = client.request(
            "POST",
            "/api/wizard/verify-github-ssh",
            headers=hdrs,
            body=json.dumps({"handle": "alice", "key_path": str(missing_key)}).encode("utf-8"),
        )
        self.assertEqual(st, 200, raw)
        r_miss = json.loads(raw)
        self.assertFalse(r_miss["key_present_on_disk"])
        self.assertFalse(r_miss["on_github"])

        # Create local key + .pub
        key_p = ws_dir / "alice_ed25519"
        key_p.write_text("PRIVATE-KEY-PLACEHOLDER\n", encoding="utf-8")
        if os.name != "nt":
            os.chmod(key_p, 0o600)
        pub_blob = "AAAAC3NzaC1lZDI1NTE5AAAAITestWizardVerifyKeyBlob123456"
        Path(str(key_p) + ".pub").write_text(f"ssh-ed25519 {pub_blob} alice@workstation\n", encoding="utf-8")

        class _FakeResp:
            def __init__(self, body_text: str) -> None:
                self._buf = io.BytesIO(body_text.encode("utf-8"))

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *_args: Any) -> None:
                return None

        # 2a) Key matched on github.com/<handle>.keys (ignores comment differences)
        with mock.patch.object(
            urllib.request,
            "urlopen",
            return_value=_FakeResp(f"ssh-ed25519 AAAAC3OtherKeyBlob999999999\nssh-ed25519 {pub_blob}\n"),
        ):
            st, _, raw = client.request(
                "POST",
                "/api/wizard/verify-github-ssh",
                headers=hdrs,
                body=json.dumps({"handle": "alice", "key_path": str(key_p)}).encode("utf-8"),
            )
            self.assertEqual(st, 200, raw)
            r_ok = json.loads(raw)
            self.assertTrue(r_ok["key_present_on_disk"])
            self.assertTrue(r_ok["on_github"])
            self.assertEqual(r_ok["github_keys_count"], 2)
            self.assertFalse(r_ok["offline"])

        # 2b) Key NOT present on github.com/<handle>.keys
        with mock.patch.object(
            urllib.request,
            "urlopen",
            return_value=_FakeResp("ssh-ed25519 AAAAC3DifferentKeyBlob111111111\n"),
        ):
            st, _, raw = client.request(
                "POST",
                "/api/wizard/verify-github-ssh",
                headers=hdrs,
                body=json.dumps({"handle": "alice", "key_path": str(key_p)}).encode("utf-8"),
            )
            self.assertEqual(st, 200, raw)
            r_no = json.loads(raw)
            self.assertTrue(r_no["key_present_on_disk"])
            self.assertFalse(r_no["on_github"])
            self.assertFalse(r_no["offline"])

        # 2c) 404 handle not found
        with mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=urllib.error.HTTPError("https://github.com/ghost.keys", 404, "Not Found", {}, None),
        ):
            st, _, raw = client.request(
                "POST",
                "/api/wizard/verify-github-ssh",
                headers=hdrs,
                body=json.dumps({"handle": "ghost", "key_path": str(key_p)}).encode("utf-8"),
            )
            self.assertEqual(st, 200, raw)
            r_404 = json.loads(raw)
            self.assertTrue(r_404.get("handle_not_found"))
            self.assertFalse(r_404["on_github"])

        # 2d) Network offline falls back cleanly without 500
        with mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=urllib.error.URLError("offline"),
        ):
            st, _, raw = client.request(
                "POST",
                "/api/wizard/verify-github-ssh",
                headers=hdrs,
                body=json.dumps({"handle": "alice", "key_path": str(key_p)}).encode("utf-8"),
            )
            self.assertEqual(st, 200, raw)
            r_off = json.loads(raw)
            self.assertTrue(r_off["offline"])
            self.assertFalse(r_off["on_github"])

        # 3) POST /api/wizard/test-backend validates and live-probes draft HTTP backend without saving config
        worker_fc = Path(self._tmp.name) / "wiz_test_fc"
        worker_oma = Path(self._tmp.name) / "wiz_test_oma"
        worker_fc.mkdir()
        worker_oma.mkdir()
        (worker_fc / "lean-toolchain").write_text("leanprover/lean4:v4.16.0\n", encoding="utf-8")
        w_srv = CompileWorkerServer(
            ("127.0.0.1", 0),
            FleetConfig.load(explicit_path=ws_dir / "fleet.config.json", allow_corrupt=True),
            token="wiz-tok",
            node_id="wiz-http-1",
            fc_dir=worker_fc,
            oma_dir=worker_oma,
            max_slots=2,
        )
        wt = threading.Thread(target=w_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        wt.start()

        def _stop_w() -> None:
            w_srv.shutdown()
            w_srv.server_close()
            wt.join(timeout=3)

        self.addCleanup(_stop_w)
        draft_http_be = {
            "provider": "http",
            "fallback_local": False,
            "nodes": [
                {
                    "id": "remote-http",
                    "transport": "http",
                    "url": w_srv.base_url,
                    "token": "wiz-tok",
                    "tags": ["compile", "verify"],
                }
            ],
            "options": {},
        }
        st, _, raw = client.request(
            "POST",
            "/api/wizard/test-backend",
            headers=hdrs,
            body=json.dumps({"backend": draft_http_be}).encode("utf-8"),
        )
        self.assertEqual(st, 200, raw)
        tb = json.loads(raw)
        self.assertTrue(tb["ok"], tb)
        self.assertEqual(tb["backend_name"], "http")
        # Draft test MUST NOT create fleet.config.json
        self.assertFalse((ws_dir / "fleet.config.json").exists())

        # Invalid provider rejected with 400
        st, _, _ = client.request(
            "POST",
            "/api/wizard/test-backend",
            headers=hdrs,
            body=json.dumps({"backend": {"provider": "invalid-provider!!"}}).encode("utf-8"),
        )
        self.assertEqual(st, 400)

        # 4) POST /api/wizard/provision persists backend & defaults skip_cache=True when remote
        observed_skip_cache: list[bool] = []

        def _fake_provision(cfg_arg: Any, *, skip_clone: bool = False, skip_cache: bool = False, **_kw: Any) -> dict[str, Any]:
            observed_skip_cache.append(bool(skip_cache))
            cfg_arg.save()
            return {"ok": True, "warnings": []}

        with mock.patch("lts_fleet.service.provision_workspace", side_effect=_fake_provision):
            st, _, raw = client.request(
                "POST",
                "/api/wizard/provision",
                headers=hdrs,
                body=json.dumps(
                    {
                        "workspace_dir": str(ws_dir),
                        "github_handle": "alice",
                        "submission_mode": "pr",
                        "workers": 4,
                        "backend": draft_http_be,
                        "skip_clone": True,
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(st, 202, raw)
            for _ in range(80):
                st2, _, raw2 = client.request("GET", "/api/wizard/provision?since=0", headers={"X-LTS-Token": tok})
                self.assertEqual(st2, 200)
                if json.loads(raw2)["status"] in ("done", "error"):
                    break
                time.sleep(0.05)

        self.assertEqual(observed_skip_cache, [True])
        saved_cfg = json.loads((ws_dir / "fleet.config.json").read_text(encoding="utf-8"))
        self.assertEqual(saved_cfg["backend"]["provider"], "http")
        self.assertFalse(saved_cfg["backend"]["fallback_local"])

        # 5) POST /api/workspace/browse returns native picker selection & cancellation cleanly (cross-OS deterministic)
        fake_ok = subprocess.CompletedProcess(["picker"], 0, stdout=str(ws_dir) + "\n", stderr="")
        fake_cancel = subprocess.CompletedProcess(["picker"], 0, stdout="", stderr="")
        with (
            mock.patch("lts_fleet.service.sys.platform", "win32"),
            mock.patch("lts_fleet.service._resolve_windows_powershell", return_value="powershell.exe"),
            mock.patch("lts_fleet.service.subprocess.run", return_value=fake_ok),
        ):
            st, _, raw = client.request(
                "POST",
                "/api/workspace/browse",
                headers=hdrs,
                body=json.dumps({"initial_dir": str(ws_dir)}).encode("utf-8"),
            )
            self.assertEqual(st, 200, raw)
            b_ok = json.loads(raw)
            self.assertTrue(b_ok["ok"])
            self.assertFalse(b_ok["cancelled"])
            self.assertEqual(b_ok["path"], str(ws_dir))
        with (
            mock.patch("lts_fleet.service.sys.platform", "win32"),
            mock.patch("lts_fleet.service._resolve_windows_powershell", return_value="powershell.exe"),
            mock.patch("lts_fleet.service.subprocess.run", return_value=fake_cancel),
        ):
            st, _, raw = client.request(
                "POST",
                "/api/workspace/browse",
                headers=hdrs,
                body=json.dumps({"initial_dir": str(ws_dir), "title": "Pick folder"}).encode("utf-8"),
            )
            self.assertEqual(st, 200, raw)
            b_can = json.loads(raw)
            self.assertTrue(b_can["ok"])
            self.assertTrue(b_can["cancelled"])
            self.assertEqual(b_can["path"], "")

        # 6) GET /api/doctor?elan_home=... resolves custom/portable elan folders & wizard provision persists tools.elan_home
        custom_tools_parent = ws_dir.parent / "custom_portable_root"
        custom_elan_bin = custom_tools_parent / ".tools" / "elan" / "bin"
        custom_elan_bin.mkdir(parents=True, exist_ok=True)
        lake_name = "lake.exe" if sys.platform == "win32" else "lake"
        fake_lake = custom_elan_bin / lake_name
        fake_lake.write_text("#!/bin/sh\necho Lake\n", encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(fake_lake, 0o755)

        # Untrusted workspace must not honor custom elan_home override
        st, _, raw = client.request(
            "GET",
            "/api/doctor?elan_home=" + urllib.parse.quote(str(custom_tools_parent / ".tools")),
            headers={"X-LTS-Token": tok},
        )
        self.assertEqual(st, 200, raw)
        doc_untrusted = json.loads(raw)
        self.assertIn("untrusted", doc_untrusted["elan_override_error"].lower(), doc_untrusted)
        if doc_untrusted.get("elan_home"):
            self.assertNotEqual(
                Path(doc_untrusted["elan_home"]).resolve(),
                (custom_tools_parent / ".tools" / "elan").resolve(),
            )

        with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(ws_dir.resolve())}):
            st, _, raw = client.request(
                "GET",
                "/api/doctor?elan_home=" + urllib.parse.quote(str(custom_tools_parent / ".tools")),
                headers={"X-LTS-Token": tok},
            )
            self.assertEqual(st, 200, raw)
            doc_elan = json.loads(raw)
            self.assertTrue(doc_elan["has_local_lake"], doc_elan)
            self.assertEqual(Path(doc_elan["elan_home"]).resolve(), (custom_tools_parent / ".tools" / "elan").resolve())
            self.assertEqual(doc_elan["elan_override_error"], "")

            empty_dir = ws_dir.parent / "no_elan_here"
            empty_dir.mkdir(exist_ok=True)
            st, _, raw = client.request(
                "GET",
                "/api/doctor?elan_home=" + urllib.parse.quote(str(empty_dir)),
                headers={"X-LTS-Token": tok},
            )
            self.assertEqual(st, 200, raw)
            doc_empty = json.loads(raw)
            self.assertTrue(doc_empty["elan_override_error"])
            self.assertNotIn("untrusted", doc_empty["elan_override_error"].lower())

        with mock.patch("lts_fleet.service.provision_workspace", side_effect=_fake_provision):
            prov_body = json.dumps(
                {
                    "workspace_dir": str(ws_dir),
                    "github_handle": "alice",
                    "submission_mode": "pr",
                    "workers": 4,
                    "elan_home": str(custom_tools_parent / ".tools"),
                    "skip_clone": True,
                }
            ).encode("utf-8")
            st_blk, _, raw_blk = client.request("POST", "/api/wizard/provision", headers=hdrs, body=prov_body)
            self.assertEqual(st_blk, 400, raw_blk)
            self.assertIn("untrusted", json.loads(raw_blk)["error"].lower())
            with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(ws_dir.resolve())}):
                st, _, raw = client.request("POST", "/api/wizard/provision", headers=hdrs, body=prov_body)
                self.assertEqual(st, 202, raw)
                for _ in range(80):
                    st2, _, raw2 = client.request("GET", "/api/wizard/provision?since=0", headers={"X-LTS-Token": tok})
                    self.assertEqual(st2, 200)
                    if json.loads(raw2)["status"] in ("done", "error"):
                        break
                    time.sleep(0.05)
        saved_cfg2 = json.loads((ws_dir / "fleet.config.json").read_text(encoding="utf-8"))
        self.assertEqual(
            Path(saved_cfg2["tools"]["elan_home"]).resolve(),
            (custom_tools_parent / ".tools" / "elan").resolve(),
        )

    def test_wizard_provision_cancel_and_workspace_repair_routes(self) -> None:
        """POST /api/wizard/provision/cancel aborts cleanly and POST /api/workspace/repair guards running jobs."""
        self.cfg.save()
        bak_path = self.cfg_path.with_suffix(".json.bak")
        bak_bytes = self.cfg_path.read_bytes()
        bak_path.write_bytes(bak_bytes)

        srv, client, tok = self._start_server()
        hdrs = {"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"}

        started = threading.Event()
        cancelled_inside = threading.Event()

        def _blocking_provision(_cfg_arg, *, cancel_event=None, log_cb=None, **_kw):
            started.set()
            if log_cb is not None:
                log_cb("[clone] Simulating slow clone...")
            if cancel_event is not None and cancel_event.wait(timeout=10.0):
                cancelled_inside.set()
                raise RuntimeError("Provisioning cancelled.")
            return {"ok": True}

        with mock.patch("lts_fleet.service.provision_workspace", side_effect=_blocking_provision):
            st, _, raw = client.request(
                "POST",
                "/api/wizard/provision",
                headers=hdrs,
                body=json.dumps(
                    {
                        "workspace_dir": str(self.ws),
                        "github_handle": "alice",
                        "submission_mode": "pr",
                        "workers": 3,
                        "skip_clone": True,
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(st, 202, raw)
            self.assertTrue(started.wait(timeout=3.0), "provision worker did not start")

            # While provisioning is active, repair MUST return 409 provision_running
            st_rep_busy, _, raw_busy = client.request("POST", "/api/workspace/repair", headers=hdrs, body=b"{}")
            self.assertEqual(st_rep_busy, 409, raw_busy)
            self.assertEqual(json.loads(raw_busy).get("code"), "provision_running")

            # Plant an orphan .tmp dir and cancel provisioning -> cancelled & auto-cleaned
            tmp_dir = self.ws / ".open-math-agents.clone.99999.tmp"
            tmp_dir.mkdir(parents=True, exist_ok=True)
            st_can, _, raw_can = client.request("POST", "/api/wizard/provision/cancel", headers=hdrs, body=b"{}")
            self.assertEqual(st_can, 200, raw_can)
            can_obj = json.loads(raw_can)
            self.assertTrue(can_obj["ok"])
            self.assertTrue(can_obj["cancelled"])
            self.assertTrue(cancelled_inside.is_set())
            self.assertEqual(can_obj["job"]["status"], "cancelled")
            self.assertFalse(tmp_dir.exists())

            st_poll, _, raw_poll = client.request("GET", "/api/wizard/provision?since=0", headers={"X-LTS-Token": tok})
            self.assertEqual(st_poll, 200)
            poll_obj = json.loads(raw_poll)
            self.assertEqual(poll_obj["status"], "cancelled")
            self.assertEqual(
                [s["id"] for s in poll_obj.get("stages", [])],
                ["config", "repos", "deps", "cache", "workers", "mcp"],
            )
            self.assertEqual(len(srv.service._prov_procs), 0)

        # Once cancelled, POST /api/workspace/repair restores corrupt config from .json.bak and cleans temp dirs
        orphan_tmp = self.ws / ".formal-conjectures.clone.88888.tmp"
        orphan_tmp.mkdir(parents=True, exist_ok=True)
        self.cfg_path.write_text("{broken", encoding="utf-8")
        st_rep, _, raw_rep = client.request("POST", "/api/workspace/repair", headers=hdrs, body=b"{}")
        self.assertEqual(st_rep, 200, raw_rep)
        rep_obj = json.loads(raw_rep)
        self.assertTrue(rep_obj["ok"], rep_obj)
        self.assertFalse(orphan_tmp.exists())
        self.assertEqual(self.cfg_path.read_bytes(), bak_bytes)
        self.assertTrue(list(self.ws.glob("fleet.config.json.corrupt.*")))

    def test_overview_refreshes_speed_mode_and_slots_over_fresh_hygiene_snapshot(self) -> None:
        from lts_fleet.resources import compute_budget, probe_host

        snap = probe_host()
        quiet_budget = compute_budget("quiet", host=snap, overrides=self.cfg.data.get("resources"))
        stale_slots = quiet_budget.max_concurrent_compiles + 2
        hygiene_snap = {
            "ts_epoch": time.time(),
            "window_minutes": 20,
            "backend": "local",
            "workers": [],
            "fleet_flags": [],
            "host": {
                "platform": snap.platform,
                "cpus": snap.logical_cpus,
                "ram_total_gb": 1.0,
                "ram_avail_gb": 0.5,
                "ram_used_gb": 0.5,
                "ram_used_pct": 50.0,
                "load_1m": 99.0,
                "aggressiveness": "balanced",
                "compile_slots_active": 3,
                "compile_slots_max": stale_slots,
            },
            "compile_gate_snapshot": {
                "active_count": 3,
                "max_slots": stale_slots,
                "tickets": [],
            },
        }
        self.cfg.paths.hygiene_snapshot_file.write_text(json.dumps(hygiene_snap), encoding="utf-8")

        svc = FleetService(self.cfg_path)
        svc.set_aggressiveness("quiet")
        ov = svc.get_overview(window_minutes=20)
        self.assertFalse(ov["audit"]["from_snapshot"])
        self.assertEqual(ov["audit"]["host"]["aggressiveness"], "quiet")
        self.assertEqual(ov["audit"]["host"]["ram_total_gb"], snap.total_ram_gb)
        self.assertEqual(ov["audit"]["host"]["compile_slots_active"], 0)
        self.assertEqual(ov["audit"]["host"]["compile_slots_max"], quiet_budget.max_concurrent_compiles)
        self.assertEqual(ov["compile_gate"]["active_count"], 0)
        self.assertEqual(ov["compile_gate"]["max_slots"], quiet_budget.max_concurrent_compiles)
        self.assertEqual(ov["compile_gate"]["source"], "local")

    def test_tray_icon_rendering_tooltips_menu_specs_and_snapshot(self) -> None:
        from lts_fleet import tray

        # 1) All 4 icon states render valid 32x32 top-down premultiplied BGRA + 1-bit AND mask
        pixel_buffers: dict[str, bytes] = {}
        for state_name in ("running", "paused", "halted", "stopped"):
            bgra, mask = tray.render_tray_icon_bgra(state_name, size=32)
            self.assertEqual(len(bgra), 32 * 32 * 4)
            self.assertEqual(len(mask), 4 * 32)
            # Corner (0, 0) is outside rounded rect -> alpha=0 and AND mask MSB bit=1
            self.assertEqual(bgra[3], 0)
            self.assertTrue(mask[0] & 0x80)
            # Center pixel is opaque
            center_idx = (16 * 32 + 16) * 4
            self.assertEqual(bgra[center_idx + 3], 255)
            pixel_buffers[state_name] = bgra
        self.assertEqual(len(set(pixel_buffers.values())), 4)

        # 2) Tooltip stays strictly <= 127 chars even with a very long workspace name
        long_ws = "w" * 200
        long_snap = tray.TraySnapshot(
            initialized=True,
            workspace_name=long_ws,
            workspace_root="G:/" + long_ws,
            running_count=3,
            total_count=3,
            paused=False,
            project_paused=False,
            halted=False,
            blocked_external=False,
            state="running",
        )
        tip = tray.format_tray_tooltip(long_snap)
        self.assertLessEqual(len(tip), 127)
        self.assertIn("Running (3/3 services)", tip)

        # 3) Menu specs across lifecycle states + '&' escaping
        uninit_snap = tray.TraySnapshot(
            initialized=False,
            workspace_name="R&D Fleet",
            workspace_root="G:/R&D Fleet",
            running_count=0,
            total_count=3,
            paused=False,
            project_paused=False,
            halted=False,
            blocked_external=False,
            state="stopped",
        )
        m_uninit = tray.build_tray_menu_spec(uninit_snap)
        self.assertIn("R&&D Fleet", m_uninit[0]["label"])
        self.assertFalse(m_uninit[0]["enabled"])
        self.assertEqual(
            [(i["id"], i["label"]) for i in m_uninit if i.get("enabled")],
            [(tray.IDM_OPEN, "Open LeftToSolve Fleet"), (tray.IDM_QUIT_STOP, "Quit")],
        )

        stopped_snap = tray.TraySnapshot(True, "ws", "G:/ws", 0, 3, False, False, False, False, "stopped")
        m_stopped = tray.build_tray_menu_spec(stopped_snap)
        self.assertEqual(
            [(i["id"], i["label"]) for i in m_stopped if i.get("enabled")],
            [(tray.IDM_OPEN, "Open LeftToSolve Fleet"), (tray.IDM_QUIT_STOP, "Quit")],
        )

        partial_snap = tray.TraySnapshot(True, "ws", "G:/ws", 1, 3, False, False, False, False, "paused")
        m_partial = tray.build_tray_menu_spec(partial_snap)
        self.assertIn("Partial", m_partial[0]["label"])
        self.assertEqual(
            [(i["id"], i["label"]) for i in m_partial if i.get("enabled")],
            [(tray.IDM_OPEN, "Open LeftToSolve Fleet"), (tray.IDM_QUIT_STOP, "Quit")],
        )

        running_paused = tray.TraySnapshot(True, "ws", "G:/ws", 3, 3, True, False, False, False, "paused")
        m_paused = tray.build_tray_menu_spec(running_paused)
        self.assertIn("Paused", m_paused[0]["label"])
        self.assertEqual(
            [(i["id"], i["label"]) for i in m_paused if i.get("enabled")],
            [(tray.IDM_OPEN, "Open LeftToSolve Fleet"), (tray.IDM_QUIT_STOP, "Quit")],
        )

        # 4) Snapshot collection on uninitialized, stopped, paused, and halted (external blocker) workspaces
        uninit_dir = Path(self._tmp.name) / "uninit_tray_ws"
        uninit_dir.mkdir()
        uninit_svc = FleetService(uninit_dir / "fleet.config.json")
        snap0 = tray.collect_tray_snapshot(uninit_svc)
        self.assertFalse(snap0.initialized)
        self.assertEqual(snap0.state, "stopped")

        svc = FleetService(self.cfg_path)
        with mock.patch("lts_fleet.tray.inspect_workspace_readiness", return_value={"initialized": True}):
            snap1 = tray.collect_tray_snapshot(svc)
            self.assertTrue(snap1.initialized)
            self.assertEqual(snap1.state, "stopped")
            self.assertEqual(snap1.running_count, 0)
            self.assertGreaterEqual(snap1.total_count, 1)

            svc.pause(reason="tray_test")
            snap2 = tray.collect_tray_snapshot(svc)
            self.assertTrue(snap2.paused)
            self.assertEqual(snap2.state, "paused")

            svc.block_external_state("maintenance")
            snap3 = tray.collect_tray_snapshot(svc)
            self.assertTrue(snap3.blocked_external)
            self.assertEqual(snap3.state, "halted")

        # 5) CLI --no-tray forwards enable_tray=False
        with mock.patch("lts_fleet.cli.run_gui_server", return_value=0) as m_run:
            rc = cli.gui_main(["--config", str(self.cfg_path), "--no-tray", "--no-browser"])
        self.assertEqual(rc, 0)
        self.assertIs(m_run.call_args.kwargs["enable_tray"], False)

        # 6) /api/health and /api/bootstrap report tray_active: False when started without tray
        _srv, client, tok = self._start_server()
        st_h, _, raw_h = client.request("GET", "/api/health")
        self.assertEqual(st_h, 200)
        self.assertIs(json.loads(raw_h)["tray_active"], False)
        st_b, _, raw_b = client.request("GET", "/api/bootstrap", headers={"X-LTS-Token": tok})
        self.assertEqual(st_b, 200)
        self.assertIs(json.loads(raw_b)["tray_active"], False)

        # 7) Generated Windows launcher uses pythonw.exe for tray launch and falls back for console flags
        out_dir = Path(self._tmp.name) / "tray_bundle_out"
        out_dir.mkdir()
        wheel_p = Path(self._tmp.name) / f"lefttosolve_fleet-{__version__}-py3-none-any.whl"
        with zipfile.ZipFile(wheel_p, "w") as zf:
            zf.writestr(
                f"lefttosolve_fleet-{__version__}.dist-info/METADATA",
                f"Metadata-Version: 2.1\nName: lefttosolve-fleet\nVersion: {__version__}\n",
            )
            zf.writestr("lts_fleet/__init__.py", f'__version__ = "{__version__}"\n')
            zf.writestr("lts_fleet/web/index.html", "<!doctype html><title>LTS</title>\n")
        win_py = Path(self._tmp.name) / "py_win_tray"
        (win_py / "Lib" / "site-packages").mkdir(parents=True)
        (win_py / "python.exe").write_bytes(b"MZ")
        win_zip = brb.build_bundle(
            target="windows-x64",
            wheel_path=wheel_p,
            python_dir=win_py,
            out_dir=out_dir,
            version=__version__,
        )
        prefix = f"lefttosolve-fleet-v{__version__}-windows-x64"
        with zipfile.ZipFile(win_zip, "r") as zf:
            cmd_bytes = zf.read(f"{prefix}/LeftToSolve Fleet.cmd")
        self.assertTrue(_is_crlf_only(cmd_bytes))
        cmd_text = cmd_bytes.decode("utf-8")
        self.assertIn("runtime\\pythonw.exe", cmd_text)
        self.assertIn("--no-tray", cmd_text)
        self.assertIn("--version", cmd_text)
        self.assertIn("LTS_CONSOLE", cmd_text)

    @unittest.skipUnless(sys.platform == "win32", "Windows-only Win32 tray test")
    def test_win32_tray_controller_lifecycle(self) -> None:
        from lts_fleet import tray

        svc = FleetService(self.cfg_path)
        ctrl = tray.Win32TrayController(
            svc,
            on_open_ui=lambda: None,
            on_quit_gui=lambda: None,
            poll_interval_sec=0.5,
        )
        self.assertTrue(ctrl.start(timeout_sec=3.0), "Shell_NotifyIconW(NIM_ADD) failed")
        try:
            self.assertNotEqual(ctrl._hwnd, 0)
            self.assertEqual(set(ctrl._icons.keys()), {"running", "paused", "halted", "stopped"})
            self.assertTrue(all(h != 0 for h in ctrl._icons.values()))
            ctrl.refresh_now()
            time.sleep(0.15)
        finally:
            ctrl.stop(timeout_sec=3.0)
        self.assertEqual(ctrl._hwnd, 0)
        self.assertEqual(ctrl._icons, {})
        self.assertIsNone(ctrl._ui_thread)
        self.assertIsNone(ctrl._poll_thread)

    def test_workspace_plugins_dir_and_ssh_transport_contract(self) -> None:
        from lts_fleet.backend import _activate_workspace_plugins

        # 1) <workspace>/plugins/ loaded cleanly under `python -I`, exposing plugins/bin on PATH
        plugins_dir = self.ws / "plugins"
        bin_dir = plugins_dir / "bin"
        bin_dir.mkdir(parents=True)
        (bin_dir / "my-transport").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (plugins_dir / "custom_ws_plugin.py").write_text(
            "import os\n"
            "from lts_fleet.backend import CompileResult, VerifyResult, QueueRefreshResult\n"
            "class TestWsBackend:\n"
            "    name = 'custom-ws'\n"
            "    def __init__(self, cfg, options=None):\n"
            "        self.cfg = cfg\n"
            "        self.options = options or {}\n"
            "        self.path_env = os.environ.get('PATH', '')\n"
            "    def compile(self, req):\n"
            "        return CompileResult(0, 0.0, 0.0, 'ok', [], backend_name=self.name)\n"
            "    def verify(self, req):\n"
            "        return VerifyResult(0, 0.0, 0.0, 'ok', backend_name=self.name)\n"
            "    def refresh_queues(self, req):\n"
            "        return QueueRefreshResult(backend_name=self.name)\n",
            encoding="utf-8",
        )
        self.cfg.data["backend"] = {
            "provider": "custom_ws_plugin:TestWsBackend",
            "fallback_local": False,
            "nodes": [],
            "options": {"tag": "ws-ok"},
        }
        self.cfg.save()

        fake_home = Path(self._tmp.name) / "plugin_clean_home"
        fake_home.mkdir(exist_ok=True)
        clean_sub_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("LTS_FLEET_ALLOW_PLUGINS", "LTS_FLEET_TRUSTED_PLUGIN_ROOTS")
        }
        clean_sub_env["HOME"] = str(fake_home)
        clean_sub_env["USERPROFILE"] = str(fake_home)

        # Default untrusted workspace MUST refuse custom plugin without altering sys.path or PATH
        deny_code = (
            f"import json, os, sys; sys.path.insert(0, {str(REPO_ROOT)!r}); "
            "from lts_fleet.config import FleetConfig; "
            "from lts_fleet.backend import load_backend; "
            f"cfg = FleetConfig.load({str(self.cfg_path)!r}); "
            "orig_sp = list(sys.path); orig_path = os.environ.get('PATH', ''); "
            "denied = False\n"
            "try:\n"
            "    load_backend(cfg)\n"
            "except PermissionError:\n"
            "    denied = True\n"
            "print(json.dumps({'denied': denied, 'sp_same': sys.path == orig_sp, 'path_same': os.environ.get('PATH', '') == orig_path}))"
        )
        deny_proc = subprocess.run(
            [sys.executable, "-I", "-c", deny_code],
            env=clean_sub_env,
            capture_output=True,
            text=True,
            timeout=20,
            check=True,
        )
        deny_info = json.loads(deny_proc.stdout.strip())
        self.assertTrue(deny_info["denied"], deny_info)
        self.assertTrue(deny_info["sp_same"], deny_info)
        self.assertTrue(deny_info["path_same"], deny_info)

        # Legacy global LTS_FLEET_ALLOW_PLUGINS=1 without path-scoped LTS_FLEET_TRUSTED_PLUGIN_ROOTS MUST also be refused
        legacy_deny_proc = subprocess.run(
            [sys.executable, "-I", "-c", deny_code],
            env={**clean_sub_env, "LTS_FLEET_ALLOW_PLUGINS": "1"},
            capture_output=True,
            text=True,
            timeout=20,
            check=True,
        )
        legacy_deny_info = json.loads(legacy_deny_proc.stdout.strip())
        self.assertTrue(legacy_deny_info["denied"], legacy_deny_info)
        self.assertTrue(legacy_deny_info["sp_same"], legacy_deny_info)
        self.assertTrue(legacy_deny_info["path_same"], legacy_deny_info)

        probe_code = (
            f"import json, os, sys; sys.path.insert(0, {str(REPO_ROOT)!r}); "
            "from lts_fleet.config import FleetConfig; "
            "from lts_fleet.backend import load_backend; "
            f"cfg = FleetConfig.load({str(self.cfg_path)!r}); "
            "be = load_backend(cfg); "
            "print(json.dumps({'name': be.name, 'options': be.options, 'path': be.path_env}))"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-c", probe_code],
            env={**clean_sub_env, "LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.ws.resolve())},
            capture_output=True,
            text=True,
            timeout=20,
            check=True,
        )
        info = json.loads(proc.stdout.strip())
        self.assertEqual(info["name"], "custom-ws")
        self.assertEqual(info["options"], {"tag": "ws-ok"})
        path_norm = {os.path.normcase(os.path.normpath(p)) for p in info["path"].split(os.pathsep) if p}
        self.assertIn(os.path.normcase(os.path.normpath(str(bin_dir.resolve()))), path_norm)

        # 2) Symlinked plugins/ dir is ignored for safety
        real_target = Path(self._tmp.name) / "real_ext_plugins"
        real_target.mkdir()
        sym_ws = Path(self._tmp.name) / "sym_ws"
        sym_ws.mkdir()
        sym_plugins = sym_ws / "plugins"
        symlink_created = False
        try:
            sym_plugins.symlink_to(real_target, target_is_directory=True)
            symlink_created = True
        except OSError:
            pass
        if symlink_created:
            orig_sys_path = list(sys.path)
            try:
                _activate_workspace_plugins(sym_plugins)
                self.assertNotIn(str(real_target.resolve()), sys.path)
                self.assertNotIn(str(sym_plugins.resolve()), sys.path)
            finally:
                sys.path[:] = orig_sys_path

        # 3) Stable SSHCompileBackend argv, stdin driver payload, and transient exit codes 64/70/75/255
        oma_dir = self.cfg.paths.worker_oma("a")
        proof = oma_dir / "proofs" / "p_contract.lean"
        proof.write_text("theorem p_contract : True := trivial\n", encoding="utf-8")
        fc_dir = self.cfg.paths.worker_fc("a")
        creq = CompileRequest(worker="a", file_path=proof, fc_dir=fc_dir, oma_dir=oma_dir, timeout_sec=30)

        with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.ws.resolve())}):
            ssh_be = SSHCompileBackend(
                self.cfg,
                options={
                    "id": "work-1",
                    "host": "work-1",
                    "ssh_bin": "/fake/custom-ssh",
                    "retries": 0,
                    "fallback_local": False,
                    "identity_file": "/fake/id.json",
                    "ram_gb": 16,
                    "max_slots": 1,
                    "lean_threads": 2,
                    "lean_memory_mb": 8192,
                    "remote_fc_dir": "/opt/lean/formal-conjectures",
                    "ssh_options": ["IdentitiesOnly=yes"],
                },
            )
        for rc in (64, 70, 75, 255):
            captured: dict[str, object] = {}

            def _fake_run(cmd, **kw):
                captured["cmd"] = list(cmd)
                captured["input"] = kw.get("input")
                captured["env"] = kw.get("env")
                return subprocess.CompletedProcess(cmd, rc, stdout=b"", stderr=b"transport unavailable")

            with mock.patch("lts_fleet.backends.ssh_offload.subprocess.run", side_effect=_fake_run):
                res = ssh_be.compile(creq)
            self.assertEqual(res.exit_code, 75, f"rc={rc} did not map to 75")
            self.assertIn("REMOTE_UNAVAILABLE", res.output)
            self.assertIsNone(captured["env"])
            cmd = captured["cmd"]
            self.assertIsInstance(cmd, list)
            self.assertEqual(cmd[0], "/fake/custom-ssh")
            self.assertIn("-i", cmd)
            self.assertEqual(cmd[cmd.index("-i") + 1], "/fake/id.json")
            self.assertIn("IdentitiesOnly=yes", cmd)
            sep_idx = cmd.index("--")
            self.assertEqual(cmd[sep_idx + 1 :], ["work-1", "python3", "-"])
            stdin_data = captured["input"]
            stdin_txt = stdin_data.decode("utf-8") if isinstance(stdin_data, bytes) else str(stdin_data)
            self.assertIn("PAYLOAD_JSON", stdin_txt)

    def test_console_python_overview_binary_available_and_packaging_hygiene(self) -> None:
        from lts_fleet import daemon_ctl
        from lts_fleet.cli import build_parser
        from lts_fleet.config import resolve_console_python

        # 1) resolve_console_python maps pythonw.exe -> sibling python.exe on Windows
        fake_rt = Path(self._tmp.name) / "fake_runtime"
        fake_rt.mkdir()
        fake_pyw = fake_rt / "pythonw.exe"
        fake_py = fake_rt / "python.exe"
        fake_pyw.write_bytes(b"MZ")
        fake_py.write_bytes(b"MZ")
        with mock.patch("lts_fleet.config.sys.platform", "win32"):
            self.assertEqual(resolve_console_python(str(fake_pyw)), str(fake_py))
            with mock.patch("lts_fleet.config.sys.executable", str(fake_pyw)):
                shim_dir = self.cfg.ensure_tool_shims(shim_dir=Path(self._tmp.name) / "shim_test", create=True)
                self.assertIsNotNone(shim_dir)
                shim_txt = (shim_dir / "python3").read_text(encoding="utf-8")
                self.assertIn("python.exe", shim_txt)
                self.assertNotIn("pythonw.exe", shim_txt)
                prefix = daemon_ctl._python_daemon_prefix()
                self.assertEqual(prefix[0], str(fake_py))

        # 2) FleetService.get_overview() preserves binary_available on enriched pools
        self.cfg.data["pools"] = [
            {"name": "cx", "harness": "codex", "model": "default", "workers": 1, "worker_names": ["a"], "tier": "any"}
        ]
        self.cfg.save()
        svc = FleetService(self.cfg_path)
        fake_rt_status = {
            "pools": [
                {
                    "name": "cx",
                    "mode": "cli_dispatch",
                    "running_count": 0,
                    "binary_available": True,
                    "cooling_down": False,
                    "workers": [],
                }
            ]
        }
        with mock.patch("lts_fleet.service.pool_runtime_status", return_value=fake_rt_status):
            ov = svc.get_overview()
        self.assertEqual(len(ov["pools"]), 1)
        self.assertIs(ov["pools"][0]["binary_available"], True)

        # 3) Shipped prompts & AGENT_INSTRUCTIONS use valid CLI flags/subcommands
        for rel in ("prompts/SOLVER_PROMPT.md", "prompts/OVERSEER_PROMPT.md", "prompts/AGENT_INSTRUCTIONS.md"):
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("--notes ", txt, rel)
            self.assertNotIn("worker cooldown set", txt, rel)
            self.assertNotIn("overseer bus --limit", txt, rel)
        parser = build_parser()
        ns1 = parser.parse_args(
            ["release", "--rescue", "--worker", "a", "--problem", "X", "--proof-path", "p.lean", "--attempted-notes", "n"]
        )
        self.assertEqual(ns1.proof_path, "p.lean")
        self.assertEqual(ns1.attempted_notes, "n")
        ns2 = parser.parse_args(["worker", "cooldown", "--worker", "a", "--seconds", "3600", "--reason", "quota"])
        self.assertEqual(ns2.seconds, 3600)
        ns3 = parser.parse_args(["overseer", "bus", "read", "--limit", "25"])
        self.assertEqual(ns3.limit, 25)

        # 4) AGENTS.md & CLAUDE.md are not ignored by .gitignore
        gi = subprocess.run(
            ["git", "check-ignore", "AGENTS.md", "CLAUDE.md"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(gi.returncode, 0, f"Unexpectedly ignored: {gi.stdout!r}")

    def test_remote_backend_health_slot_fallback_and_resource_status_precedence(self) -> None:
        class _NoResourceStatusRemote:
            name = "remote_no_rs"

        svc = FleetService(self.cfg_path)
        fake_snap = HostSnapshot("linux", 16, 64.0, 48.0, 16.0, 25.0)
        fake_health = {
            "ok": True,
            "backend_name": "remote_no_rs",
            "message": "ready",
            "latency_ms": 12.0,
            "total_slots": 4,
            "free_slots": 3,
            "nodes": [],
        }

        with mock.patch("lts_fleet.service.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=fake_snap), \
             mock.patch.object(svc, "_get_backend_health_for_cfg", return_value=fake_health):
            # Case A: remote backend without resource_status() falls back to backend_health slots
            with mock.patch("lts_fleet.overseer.load_backend", return_value=_NoResourceStatusRemote()):
                ov = svc.get_overview()
            self.assertEqual(ov["audit"]["backend"], "remote_no_rs")
            self.assertEqual(ov["compile_gate"]["source"], "remote")
            self.assertEqual(ov["compile_gate"]["max_slots"], 4)
            self.assertEqual(ov["compile_gate"]["active_count"], 1)
            self.assertEqual(ov["audit"]["host"]["compile_slots_max"], 4)
            self.assertEqual(ov["audit"]["host"]["compile_slots_active"], 1)
            self.assertFalse(ov["audit"]["host"]["compile_slots_from_backend"])

            # Case B: remote backend with resource_status() keeps precedence over backend_health
            with mock.patch("lts_fleet.overseer.load_backend", return_value=_StubRemoteBackend(active=2, max_slots=9)):
                ov_rs = svc.get_overview()
            self.assertEqual(ov_rs["audit"]["backend"], "remote_stub")
            self.assertEqual(ov_rs["compile_gate"]["source"], "remote")
            self.assertEqual(ov_rs["compile_gate"]["max_slots"], 9)
            self.assertEqual(ov_rs["compile_gate"]["active_count"], 2)
            self.assertEqual(ov_rs["audit"]["host"]["compile_slots_max"], 9)
            self.assertEqual(ov_rs["audit"]["host"]["compile_slots_active"], 2)
            self.assertTrue(ov_rs["audit"]["host"]["compile_slots_from_backend"])

    def test_windows_console_subprocesses_set_create_no_window(self) -> None:
        import ast
        from lts_fleet import claims, http_util, resources, setup_init
        from lts_fleet.backends import ssh_offload

        no_win = int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))

        # 1) Helper behavior on win32 vs linux
        si_cls = getattr(subprocess, "STARTUPINFO", None)
        startf = int(getattr(subprocess, "STARTF_USESHOWWINDOW", 0) or 0)
        sw_hide = int(getattr(subprocess, "SW_HIDE", 0) or 0)
        with mock.patch("lts_fleet.resources.sys.platform", "win32"):
            kw_default = resources.hidden_subprocess_kwargs()
            self.assertEqual(kw_default["creationflags"], no_win)
            kw_extra = resources.hidden_subprocess_kwargs(extra_flags=0x4000)
            self.assertEqual(kw_extra["creationflags"], no_win | 0x4000)
            if si_cls is not None and startf:
                self.assertEqual(set(kw_default.keys()), {"creationflags", "startupinfo"})
                self.assertIsInstance(kw_default["startupinfo"], si_cls)
                self.assertTrue(kw_default["startupinfo"].dwFlags & startf)
                self.assertEqual(kw_default["startupinfo"].wShowWindow, sw_hide)
                self.assertTrue(kw_extra["startupinfo"].dwFlags & startf)
                self.assertEqual(kw_extra["startupinfo"].wShowWindow, sw_hide)
            else:
                self.assertEqual(kw_default, {"creationflags": no_win})
                self.assertEqual(kw_extra, {"creationflags": no_win | 0x4000})
            self.assertEqual(
                resources.subprocess_priority_kwargs(
                    resources.compute_budget("quiet", host=HostSnapshot("win32", 8, 32.0, 24.0, 8.0, 25.0))
                )["creationflags"]
                & no_win,
                no_win,
            )
        with mock.patch("lts_fleet.resources.sys.platform", "linux"):
            self.assertEqual(resources.hidden_subprocess_kwargs(), {})

        # 2) Runtime checks on key callers under mocked win32
        seen_flags: list[tuple[str, int]] = []

        def _cap_run(cmd, **kw):
            seen_flags.append((str(cmd[0]), int(kw.get("creationflags", 0))))
            return subprocess.CompletedProcess(cmd, 0, stdout="123\n", stderr="")

        def _cap_co(cmd, **kw):
            seen_flags.append((str(cmd[0]), int(kw.get("creationflags", 0))))
            return "octocat\n"

        # Ensure resolve_newest_upstream_ref sees a git repo
        (self.cfg.paths.oma_root / ".git").mkdir(parents=True, exist_ok=True)
        http_util._GH_TOKEN_CACHE.clear()
        with (
            mock.patch("lts_fleet.resources.sys.platform", "win32"),
            mock.patch("lts_fleet.resources.probe_host", return_value=HostSnapshot("win32", 8, 32.0, 20.0, 12.0, 37.5)),
            mock.patch("lts_fleet.setup_init.subprocess.run", side_effect=_cap_run),
            mock.patch("lts_fleet.setup_init.subprocess.check_output", side_effect=_cap_co),
            mock.patch("lts_fleet.claims.subprocess.run", side_effect=_cap_run),
            mock.patch("lts_fleet.http_util.subprocess.run", side_effect=_cap_run),
            mock.patch("lts_fleet.backends.ssh_offload.subprocess.run", side_effect=_cap_run),
            mock.patch.object(self.cfg, "tool_bin", return_value="fake-tool"),
            mock.patch.dict(
                os.environ,
                {"GH_TOKEN": "", "GITHUB_TOKEN": "", "LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.ws.resolve())},
                clear=False,
            ),
        ):
            setup_init._doctor_probe_run(["fake-tool", "--version"], timeout=5)
            setup_init._run(["fake-tool", "--version"], capture=True)
            setup_init.detect_gh_handle(self.cfg)
            claims.resolve_newest_upstream_ref(self.cfg.paths.oma_root, git_bin="fake-git")
            http_util._get_gh_auth_token(self.cfg)
            ssh_be = ssh_offload.SSHCompileBackend(
                self.cfg,
                {"id": "n1", "host": "h1", "remote_fc_dir": "/opt/fc", "ssh_bin": "fake-ssh"},
            )
            ssh_be.health_check()

        self.assertGreaterEqual(len(seen_flags), 6, seen_flags)
        for tool_name, cflags in seen_flags:
            self.assertTrue(cflags & no_win, f"{tool_name} missing CREATE_NO_WINDOW: {cflags:#x}")

        # 3) Static AST guard over every .py file under lts_fleet/
        allowed_no_flag: set[tuple[str, str]] = {
            ("lts_fleet/gui_server.py", "_spawn_browser_proc"),
            ("lts_fleet/resources.py", "_probe_memory_macos"),
            ("lts_fleet/resources.py", "host_boot_id"),
            ("lts_fleet/resources.py", "process_start_id"),
            ("lts_fleet/resources.py", "pid_is_alive"),
            ("lts_fleet/hygiene.py", "_enumerate_processes_macos"),
            ("lts_fleet/setup_init.py", "_hardlink_or_copy_tree"),
            ("lts_fleet/service.py", "browse_workspace_directory"),
        }
        subproc_funcs = {"run", "Popen", "check_output", "check_call", "call"}
        offenders: list[str] = []

        for py_file in sorted((REPO_ROOT / "lts_fleet").rglob("*.py")):
            rel = py_file.relative_to(REPO_ROOT).as_posix()
            src = py_file.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rel)

            def _visit(node: ast.AST, func_stack: list[tuple[str, str]]) -> None:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    seg = ast.get_source_segment(src, node) or ""
                    func_stack = [*func_stack, (node.name, seg)]
                elif isinstance(node, ast.Call):
                    fn = node.func
                    if (
                        isinstance(fn, ast.Attribute)
                        and isinstance(fn.value, ast.Name)
                        and fn.value.id == "subprocess"
                        and fn.attr in subproc_funcs
                    ):
                        enclosing_name, enclosing_src = func_stack[-1] if func_stack else ("<module>", "")
                        has_direct_cf = any(kw.arg == "creationflags" for kw in node.keywords)
                        has_hidden_kw = any(
                            kw.arg is None
                            and isinstance(kw.value, ast.Call)
                            and isinstance(kw.value.func, ast.Name)
                            and kw.value.func.id == "hidden_subprocess_kwargs"
                            for kw in node.keywords
                        )
                        has_kwargs_dict = any(
                            kw.arg is None
                            and isinstance(kw.value, ast.Name)
                            and ("CREATE_NO_WINDOW" in enclosing_src or "hidden_subprocess_kwargs" in enclosing_src)
                            for kw in node.keywords
                        )
                        if not (has_direct_cf or has_hidden_kw or has_kwargs_dict):
                            if (rel, enclosing_name) not in allowed_no_flag:
                                offenders.append(f"{rel}:{node.lineno} ({enclosing_name}) subprocess.{fn.attr}")
                for child in ast.iter_child_nodes(node):
                    _visit(child, func_stack)

            _visit(tree, [])

        self.assertEqual(offenders, [], f"Subprocess calls missing CREATE_NO_WINDOW: {offenders}")

    def test_every_settings_field_has_help_tip(self) -> None:
        from html.parser import HTMLParser

        html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")

        # Extract #panel-settings HTML slice
        start = html.index('id="panel-settings"')
        end = html.index("</section>", start)
        settings_html = html[start:end]

        class _SettingsParser(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.stack: list[tuple[str, str]] = []
                self.fields: list[dict[str, object]] = []
                self.checkboxes: list[dict[str, object]] = []

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                ad = {k: (v or "") for k, v in attrs}
                cls = ad.get("class", "").split()
                if tag == "div" and "field" in cls and "field-end" not in cls:
                    rec: dict[str, object] = {"id": f"field@{self.getpos()[0]}", "tips": []}
                    self.fields.append(rec)
                    self.stack.append(("field", str(len(self.fields) - 1)))
                elif tag == "div" and "checkbox-with-help" in cls:
                    rec = {"id": f"cb@{self.getpos()[0]}", "tips": []}
                    self.checkboxes.append(rec)
                    self.stack.append(("cb", str(len(self.checkboxes) - 1)))
                elif tag == "input" and ad.get("type") == "checkbox":
                    if not any(kind == "cb" for kind, _ in self.stack):
                        self.checkboxes.append({"id": ad.get("id") or f"cb@{self.getpos()[0]}", "tips": []})
                elif tag == "button" and "help-tip" in cls:
                    title = ad.get("data-help-title", "").strip()
                    body = ad.get("data-help", "").strip()
                    for kind, idx_s in reversed(self.stack):
                        if kind not in ("field", "cb"):
                            continue
                        target = self.fields[int(idx_s)] if kind == "field" else self.checkboxes[int(idx_s)]
                        target["tips"].append((title, body))  # type: ignore[union-attr]
                        break
                elif tag == "div":
                    self.stack.append(("div", ""))

            def handle_endtag(self, tag: str) -> None:
                if tag == "div" and self.stack:
                    self.stack.pop()

        parser = _SettingsParser()
        parser.feed(settings_html)
        self.assertGreaterEqual(len(parser.fields), 30, len(parser.fields))
        self.assertGreaterEqual(len(parser.checkboxes), 4, len(parser.checkboxes))

        missing_fields = [
            f["id"]
            for f in parser.fields
            if not f["tips"] or any(not t or len(b) < 20 for t, b in f["tips"])  # type: ignore[attr-defined]
        ]
        missing_cbs = [
            c["id"]
            for c in parser.checkboxes
            if not c["tips"] or any(not t or len(b) < 20 for t, b in c["tips"])  # type: ignore[attr-defined]
        ]
        self.assertEqual(missing_fields, [], f"Static Settings fields missing help-tip: {missing_fields}")
        self.assertEqual(missing_cbs, [], f"Settings checkboxes missing help-tip: {missing_cbs}")

        # Verify all 7 dynamically rendered solver group fields in renderPoolGroupCardHtml()
        fn_start = js.index("function renderPoolGroupCardHtml(")
        fn_end = js.index("function syncPoolsFromDom(", fn_start)
        fn_body = js[fn_start:fn_end]
        field_chunks = re.split(r'<div class="field(?:\s+[^"]*)?">', fn_body)[1:]
        self.assertEqual(len(field_chunks), 7, f"Expected 7 pool fields, got {len(field_chunks)}")
        for idx, chunk in enumerate(field_chunks):
            self.assertIn("labelWithHelp(", chunk, f"Pool field #{idx + 1} missing labelWithHelp(): {chunk[:120]}")
        lh_start = js.index("const labelWithHelp =", fn_start)
        lh_body = js[lh_start : lh_start + 500]
        self.assertIn("helpTip(", lh_body)
        self.assertIn("Reasoning Effort", fn_body)
        self.assertNotIn("<label>Node Affinity</label>", fn_body)
        self.assertIn("Preferred Compute Machine", fn_body)

        # Verify 250ms hover delay on contextual help popovers
        hp_start = js.index("function initHelpPopovers()")
        hp_end = js.index("async function init()", hp_start)
        hp_body = js[hp_start:hp_end]
        self.assertIn("HOVER_DELAY_MS = 250", hp_body)
        self.assertIn("showTimer", hp_body)

    def test_harvested_metadata_transfer_and_remote_ssh_driver_guards(self) -> None:
        from lts_fleet.backends import _collect_verify_prereqs, _resolve_oma_write
        from lts_fleet.backends.ssh_offload import _REMOTE_SSH_DRIVER

        # 1. _resolve_oma_write allows proposals & physics/problems JSON, rejects others/traversal/symlinks
        oma_dir = Path(self._tmp.name) / "oma_meta_test"
        fc_dir = Path(self._tmp.name) / "fc_meta_test"
        oma_dir.mkdir(parents=True, exist_ok=True)
        fc_dir.mkdir(parents=True, exist_ok=True)
        prop_p = _resolve_oma_write(oma_dir, "content/proposals/p-1.json")
        phys_p = _resolve_oma_write(oma_dir, "content/physics/problems/ph-1.json")
        self.assertEqual(prop_p, (oma_dir / "content" / "proposals" / "p-1.json").resolve())
        self.assertEqual(phys_p, (oma_dir / "content" / "physics" / "problems" / "ph-1.json").resolve())
        for bad_rel in (
            "content/other/x.json",
            "content/proposals/../evil.json",
            "content/proposals/x.lean",
            "content/physics/problems/../evil.json",
        ):
            with self.assertRaises(ValueError, msg=bad_rel):
                _resolve_oma_write(oma_dir, bad_rel)

        # Reject symlinked intermediate directory when OS permits symlinks
        outside = Path(self._tmp.name) / "outside_dir"
        outside.mkdir(parents=True, exist_ok=True)
        link_parent = oma_dir / "content" / "physics"
        link_parent.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.symlink(str(outside), str(link_parent), target_is_directory=True)
            symlink_created = True
        except (OSError, NotImplementedError):
            symlink_created = False
        if symlink_created:
            try:
                with self.assertRaises(ValueError):
                    _resolve_oma_write(oma_dir, "content/physics/problems/ph-1.json")
            finally:
                link_parent.unlink(missing_ok=True)

        # 2. _collect_verify_prereqs carries both proposal and physics metadata JSON
        proof_p = oma_dir / "proofs" / "ph-1.lean"
        proof_p.parent.mkdir(parents=True, exist_ok=True)
        proof_p.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        prop_file = oma_dir / "content" / "proposals" / "ph-1.json"
        phys_file = oma_dir / "content" / "physics" / "problems" / "ph-1.json"
        prop_file.parent.mkdir(parents=True, exist_ok=True)
        phys_file.parent.mkdir(parents=True, exist_ok=True)
        prop_file.write_text('{"id":"ph-1"}', encoding="utf-8")
        phys_file.write_text('{"id":"ph-1","domain":"physics"}', encoding="utf-8")
        prereq_rels = {entry["rel"] for entry in _collect_verify_prereqs(oma_dir, fc_dir, proof_p)}
        self.assertIn("oma:content/proposals/ph-1.json", prereq_rels)
        self.assertIn("oma:content/physics/problems/ph-1.json", prereq_rels)

        # 3. _REMOTE_SSH_DRIVER syntax compiles & enforces named diagnostic tags, metadata JSON, and RSS/descendant helpers
        compiled = compile(_REMOTE_SSH_DRIVER, "<ssh_driver>", "exec")
        ns: dict[str, object] = {"PAYLOAD_JSON": "{}"}
        exec(compiled, ns)
        diag_re = ns["DIAG_RE"]
        self.assertIsNotNone(diag_re.search("a.lean:4:2: error(lean.unknownIdentifier): x"))
        self.assertIsNotNone(diag_re.search("a.lean:5:1: warning(linter.unusedVariables): y"))
        validate_oma = ns["validate_oma_write_rel"]
        self.assertEqual(validate_oma("content/physics/problems/ph-1.json"), "content/physics/problems/ph-1.json")
        self.assertEqual(validate_oma("content/proposals/p-1.json"), "content/proposals/p-1.json")
        with self.assertRaises(ValueError):
            validate_oma("content/other/x.json")
        self.assertTrue(callable(ns["_descendant_pids"]))
        self.assertTrue(callable(ns["_tree_rss_mb"]))

    def test_setup_step1_active_state_switching_and_direct_save_contracts(self) -> None:
        html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO_ROOT / "lts_fleet" / "web" / "app.css").read_text(encoding="utf-8")

        self.assertIn('id="wiz-step1-state-banner"', html)
        self.assertIn(".step.step-jumpable", css)
        self.assertIn(".choice-card.is-active-saved", css)
        self.assertNotIn("Ready · Best for most people", js)
        for token in (
            "function getSavedBackendModeInfo()",
            "function isStep1Switching()",
            "function revertWizardStep1ToSaved()",
            "async function saveWizardStep1Backend()",
            "await testWizardRemoteBackend(draftBackend)",
            "await stopAllRunningCliPools()",
            "/api/workspace/sync-worktrees",
            'state.wizardCompileMode = "custom"',
            '"Active now"',
            "Save & Switch Proof Checker",
            "Done — Open Dashboard",
            "Keep Current (",
            "data-wiz-keep-current",
        ):
            self.assertIn(token, js, f"Missing Step 1 UX contract token: {token}")
        for forbidden in (
            "async function stopActiveWorkFromWizard()",
            "Stop Active Work",
            "data-wiz-stop-active-work",
        ):
            self.assertNotIn(forbidden, js, f"Unexpected manual Step 1 button/fn: {forbidden}")
            self.assertNotIn(forbidden, html, f"Unexpected manual Step 1 button in HTML: {forbidden}")
        self.assertIn("if (isWizardAlreadyConfigured()) return 5;", js)

    def test_prompts_tab_and_step5_launch_guidance_contracts(self) -> None:
        html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO_ROOT / "lts_fleet" / "web" / "app.css").read_text(encoding="utf-8")

        for dom_id in (
            "prompts-launch-guide",
            "prompts-workspace-path",
            "btn-prompts-copy-ws",
            "prompts-guide-overseer-text",
            "prompts-guide-solvers-text",
            "prompts-auto-launch-bar",
            "btn-prompts-start-solvers",
            "btn-prompts-stop-solvers",
            "wiz-step5-ws-bar",
            "wiz-step5-ws-path",
            "btn-wiz-copy-ws-path",
        ):
            self.assertIn(f'id="{dom_id}"', html, f"Missing HTML element id={dom_id!r}")

        for removed_id in ("btn-prompts-resume-fleet", "btn-regen-prompts"):
            self.assertNotIn(removed_id, html, f"Removed redundant button still in HTML: {removed_id}")
            self.assertNotIn(removed_id, js, f"Removed redundant button still in JS: {removed_id}")

        self.assertIn("workers/solver-", html)
        self.assertIn("do not create separate workspaces", html)
        self.assertIn("do not open separate projects", html)

        for token in (
            "function resolveWorkspaceRootPath()",
            "function computePoolLaunchSummary()",
            "function renderPromptsRuntimeState()",
            "manualSolvers",
            "All configured pools launch automatically — no manual prompts needed.",
            "Manual Solver Prompts — Action Required",
            "Inspect prompt templates (optional",
            '"btn-prompts-copy-ws"',
            '"btn-wiz-copy-ws-path"',
            '"btn-prompts-start-solvers"',
            '"btn-prompts-stop-solvers"',
        ):
            self.assertIn(token, js, f"Missing JS launch guidance token: {token}")
        self.assertNotIn("your ${cliStr} solver", js)
        self.assertNotIn("${aiLabel} Overseer launches automatically", js)

        for sel in (".launch-guide-box", ".launch-folder-bar", ".launch-guide-steps"):
            self.assertIn(sel, css, f"Missing CSS selector: {sel}")

    def test_overview_cli_runtime_status_and_wizard_loading_contracts(self) -> None:
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")

        self.assertGreaterEqual(js.count("p.runtime_workers"), 2)
        self.assertIn('"Running (CLI)"', js)
        self.assertIn('data-daemon="pool_${esc(', js)
        self.assertIn('const stopAllBtn = $("btn-fleet-stop-all");', js)
        self.assertIn('stopAllBtn.classList.toggle("hidden", !(showRuntimeControls && showStopAll));', js)
        self.assertIn("if (!doc) {", js)
        self.assertIn('s2Msg = "Checking GitHub setup...";', js)
        self.assertIn("state.overview.github_handle", js)
        self.assertIn("launch.allSolversDone || launch.solvers.length === 0", js)
        self.assertIn("const isExternal = Boolean(d.external);", js)
        self.assertNotIn("!d.running && Boolean(hb && hb.alive)", js)

        # Verify get_overview() reconciles stale submitter heartbeat alive flags against live daemon_status()
        snap_payload = {
            "ts": "2026-12-29T00:00:00Z",
            "ts_epoch": time.time(),
            "window_minutes": 20,
            "backend": "local",
            "workers": [],
            "fleet_flags": ["NO_AUTO_FLAGS"],
            "submitter": {
                "handoff": {"pending": 0, "processing": 0, "done": 0, "raced": 0, "failed": 0},
                "batch": {"queue": 0, "sending": 0, "sent_prs": 0, "site_receipts": 0, "site_rejected": 0},
                "heartbeats": {
                    "submitter": {"name": "submitter", "age_sec": 2.0, "pid": 99999, "state": "idle", "alive": True}
                },
            },
        }
        snap_path = self.cfg.paths.claims_dir / "hygiene_snapshot.json"
        snap_path.parent.mkdir(parents=True, exist_ok=True)
        snap_path.write_text(json.dumps(snap_payload), encoding="utf-8")
        stopped_daemons = {
            "expected_count": 3,
            "running_count": 0,
            "running_total": 0,
            "all_running": False,
            "daemons": [
                {"name": "refresher", "kind": "refresher", "configured": True, "running": False, "external": False, "stale": False, "pid": None},
                {"name": "submitter", "kind": "submitter", "configured": True, "running": False, "external": False, "stale": False, "pid": None},
                {"name": "hygiene", "kind": "hygiene", "configured": True, "running": False, "external": False, "stale": False, "pid": None},
            ],
        }
        fake_snap = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        svc = FleetService(self.cfg_path)
        with mock.patch("lts_fleet.service.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.service.daemon_status", return_value=stopped_daemons):
            ov = svc.get_overview(window_minutes=20)
        self.assertFalse(ov["audit"]["submitter"]["heartbeats"]["submitter"]["alive"])

        for token in (
            "function getAutoLaunchPoolsFromOverview(ov)",
            "async function startAllAutoLaunchPools()",
            "async function stopAllRunningCliPools()",
            '"Start Fleet"',
            '"Stop Fleet"',
        ):
            self.assertIn(token, js, f"Missing Start Fleet / auto-launch token: {token}")
        self.assertGreaterEqual(
            js.count("await startAllAutoLaunchPools()"),
            2,
            "Expected startAllAutoLaunchPools() on both topbar start and resume paths",
        )

    def test_pixel_space_theme_background_contracts(self) -> None:
        css = (REPO_ROOT / "lts_fleet" / "web" / "app.css").read_text(encoding="utf-8")
        self.assertIn("--bg: #080621;", css)
        self.assertIn("image-rendering: pixelated;", css)
        self.assertIn("shape-rendering='crispEdges'", css)
        self.assertGreaterEqual(css.count("data:image/png;base64,"), 3)
        self.assertIn("@keyframes lts-star-twinkle", css)
        self.assertIn("prefers-reduced-motion: reduce", css)
        self.assertNotIn("ellipse cx='960' cy='1180'", css)

    def test_model_effort_config_cli_detection_and_dual_overview_metrics(self) -> None:
        from lts_fleet.config import normalize_pools
        from lts_fleet.harnesses.dispatch import _build_cli_command, _detect_runtime_model_effort
        from lts_fleet.profile_sync import compute_realtime_metrics, parse_profile_html

        # 1. Pool effort validation & rejection
        norm = normalize_pools([{"name": "default", "harness": "codex", "workers": 1, "model": "o3", "effort": "XHigh"}])
        self.assertEqual(norm[0]["effort"], "xhigh")
        with self.assertRaises(ValueError):
            normalize_pools([{"name": "default", "harness": "codex", "workers": 1, "effort": "turbo"}])

        # 2. CLI argv generation for effort (Codex, Claude Code, and default no-op)
        codex_cmd = _build_cli_command(
            self.cfg,
            harness="codex",
            model="o3",
            effort="xhigh",
            workdir=self.cfg.paths.worker_base("a"),
            bootstrap_instruction="run",
            resolved_bin="codex",
        )
        self.assertIn("-c", codex_cmd)
        self.assertIn("model_reasoning_effort=xhigh", codex_cmd)
        self.assertLess(codex_cmd.index("model_reasoning_effort=xhigh"), codex_cmd.index("-C"))

        codex_default = _build_cli_command(
            self.cfg,
            harness="codex",
            model="default",
            effort="default",
            workdir=self.cfg.paths.worker_base("a"),
            bootstrap_instruction="run",
            resolved_bin="codex",
        )
        # Default effort omits model_reasoning_effort override while pinning role-scoped MCP args via -c
        self.assertIn("-c", codex_default)
        self.assertTrue(any("mcp_servers.lefttosolve-fleet.args=" in a for a in codex_default), codex_default)
        self.assertFalse(any("model_reasoning_effort=" in a for a in codex_default), codex_default)

        claude_cmd = _build_cli_command(
            self.cfg,
            harness="claude-code",
            model="sonnet",
            effort="high",
            workdir=self.cfg.paths.worker_base("a"),
            bootstrap_instruction="run",
            resolved_bin="claude",
        )
        self.assertIn("--effort", claude_cmd)
        self.assertEqual(claude_cmd[claude_cmd.index("--effort") + 1], "high")

        from unittest.mock import patch

        all_iso_flags = frozenset({"--setting-sources", "--disable-slash-commands", "--strict-mcp-config"})
        with (
            patch("lts_fleet.harnesses.dispatch._claude_supported_flags", return_value=all_iso_flags),
            patch("lts_fleet.harnesses.dispatch._validated_fleet_mcp_config", return_value=True),
        ):
            claude_iso = _build_cli_command(
                self.cfg,
                harness="claude-code",
                model="claude-opus-5-6",
                effort="default",
                workdir=self.cfg.paths.worker_base("a"),
                bootstrap_instruction="run",
                resolved_bin="claude",
            )
        self.assertIn("--setting-sources", claude_iso)
        self.assertEqual(claude_iso[claude_iso.index("--setting-sources") + 1], "project,local")
        self.assertIn("--disable-slash-commands", claude_iso)
        self.assertIn("--mcp-config", claude_iso)
        self.assertIn("--strict-mcp-config", claude_iso)

        with (
            patch("lts_fleet.harnesses.dispatch._claude_supported_flags", return_value=frozenset()),
            patch("lts_fleet.harnesses.dispatch._validated_fleet_mcp_config", return_value=True),
        ):
            claude_no_iso = _build_cli_command(
                self.cfg,
                harness="claude-code",
                model="claude-opus-5-6",
                effort="default",
                workdir=self.cfg.paths.worker_base("a"),
                bootstrap_instruction="run",
                resolved_bin="claude",
            )
        self.assertNotIn("--setting-sources", claude_no_iso)
        self.assertNotIn("--disable-slash-commands", claude_no_iso)
        self.assertIn("--mcp-config", claude_no_iso)
        self.assertNotIn("--strict-mcp-config", claude_no_iso)

        # 3. Runtime log header detection uses latest session block & falls back cleanly
        log_p = self.cfg.paths.daemon_logs_dir / "pool_default_a.log"
        log_p.write_text(
            "\n=== lts-fleet pool start @ 2026-12-28T00:00:00Z ===\n"
            "model: old-model\nreasoning effort: low\n"
            "\n=== lts-fleet pool start @ 2026-12-29T00:00:00Z ===\n"
            "OpenAI Codex v0.180\n"
            "--------\n"
            "workdir: /tmp/ws\n"
            "model: gpt-5.4-preview\n"
            "reasoning effort: xhigh\n"
            "--------\n",
            encoding="utf-8",
        )
        det = _detect_runtime_model_effort(
            log_p, harness="codex", configured_model="default", configured_effort="default"
        )
        self.assertEqual(det["effective_model"], "gpt-5.4-preview")
        self.assertEqual(det["effective_effort"], "xhigh")
        self.assertEqual(det["model_source"], "live")
        self.assertEqual(det["effort_source"], "live")

        fb = _detect_runtime_model_effort(
            self.cfg.paths.daemon_logs_dir / "missing.log",
            harness="codex",
            configured_model="cfg-model",
            configured_effort="medium",
        )
        self.assertEqual(fb["effective_model"], "cfg-model")
        self.assertEqual(fb["effective_effort"], "medium")
        self.assertEqual(fb["model_source"], "config")
        self.assertEqual(fb["effort_source"], "config")

        # 4. External profile HTML parser (synthetic alice-dev fixture)
        prof_html = (
            "<p>Board position #42 of 500</p>"
            "<dl class='pt-figs'>"
            "<div><dt>Points</dt><dd><b>1,250</b></dd></div>"
            "<div><dt>Lean proofs</dt><dd><b>88</b></dd></div>"
            "<div><dt><span class='vw-lg'>Open problems solved</span><span class='vw-sm'>Open solved</span></dt><dd><b>3</b></dd></div>"
            "</dl>"
            "<p class='pt-wait' data-waiting=''><a href='/a/alice-dev?tab=submissions'><b>Waiting</b></a>"
            "<span><span data-wait='sent'>14 sent, no verdict yet</span></span></p>"
            "<h3><span>Working now</span> · <!-- -->2</h3>"
            "<p>This is the record as it was at 2026-12-29 01:00 UTC.</p>"
        )
        proofs_html = (
            "<nav><a><span>Points awarded</span> <b>50</b></a>"
            "<a><span>Points on hold</span> <b>38</b></a></nav>"
            "<div class='history-row'><a href='/p/demo-credited-root'>demo-credited-root</a><span>Accepted</span></div>"
            "<div class='history-row'><a href='/p/demo-step.R1.H1'>demo-step.R1.H1</a><span>Accepted</span></div>"
        )
        parsed = parse_profile_html(prof_html, proofs_html)
        self.assertTrue(parsed["parse_ok"])
        self.assertEqual(parsed["rank"], 42)
        self.assertEqual(parsed["rank_of"], 500)
        self.assertEqual(parsed["earned_points"], 1250)
        self.assertEqual(parsed["credited_proofs"], 88)
        self.assertEqual(parsed["open_solved"], 3)
        self.assertEqual(parsed["waiting_count"], 14)
        self.assertEqual(parsed["desk_leases"], 2)
        self.assertEqual(parsed["record_as_of"], "2026-12-29 01:00 UTC")
        self.assertEqual(parsed["points_awarded_proofs"], 50)
        self.assertEqual(parsed["points_on_hold_proofs"], 38)
        self.assertEqual(parsed["credited_problem_ids"], ["demo-credited-root", "demo-step.R1.H1"])

        # 5. Realtime pending points lifecycle, direct vs step-held split, pts/hr & graduation
        now = time.time()
        self.cfg.paths.points_cache_file.write_text(
            json.dumps(
                {
                    "problems": {
                        "demo-root-1": {"points": 45, "source": "api", "ts_epoch": now},
                        "demo-prob.R1.H1": {"points": 20, "source": "api", "ts_epoch": now},
                        "demo-credited-root": {"points": 30, "source": "api", "ts_epoch": now},
                    }
                }
            ),
            encoding="utf-8",
        )
        (self.cfg.paths.handoff_pending / "p1.json").write_text(
            json.dumps({"problem": "demo-root-1", "ts_epoch": now - 600}), encoding="utf-8"
        )
        (self.cfg.paths.handoff_processing / "p2.json").write_text(
            json.dumps({"problem": "demo-prob.R1.H1", "ts_epoch": now - 300}), encoding="utf-8"
        )
        (self.cfg.paths.handoff_done / "p3.json").write_text(
            json.dumps({"problem": "demo-credited-root", "ts_epoch": now - 1200}), encoding="utf-8"
        )
        rt = compute_realtime_metrics(
            self.cfg,
            audit={"verified_solves_per_hour": {"fleet": {"active_hours": {"1h": 1.0, "4h": 4.0, "24h": 24.0}}}, "workers": []},
            pools=[{"configured_workers": 3, "running_count": 1}],
            external_profile={"known_credited_ids": ["demo-credited-root"]},
            events=[],
            now_epoch=now,
        )
        self.assertEqual(rt["pending_points_direct"], 45)
        self.assertEqual(rt["pending_points_step_held"], 20)
        self.assertEqual(rt["pending_points_total"], 65)
        self.assertFalse(rt["pending_points_has_estimates"])
        self.assertEqual(rt["pending_proofs_queued"], 1)
        self.assertEqual(rt["pending_proofs_uploading"], 1)
        self.assertEqual(rt["pending_proofs_sent"], 0)
        self.assertEqual(rt["graduated_proofs_total"], 1)
        self.assertEqual(rt["local_verified_total"], 0)
        self.assertEqual(rt["pts_per_hour"]["1h"], 0.0)
        self.assertEqual(rt["solves_per_hour"]["1h"], 0.0)

        # 6. GET /api/overview exposes realtime_metrics, external_profile & worker model/effort (no live net in test)
        fake_snap = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        with mock.patch("lts_fleet.service.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.service._workspace_is_initialized", return_value=True), \
             mock.patch("lts_fleet.service.fetch_external_profile", return_value={"status": "ok", "handle": "testuser", "earned_points": 30, "known_credited_ids": ["demo-credited-root"]}) as mock_fetch:
            srv, client, tok = self._start_server()
            st, _, raw = client.request("GET", "/api/overview?refresh_profile=1", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            mock_fetch.assert_called_once()
            ov = json.loads(raw)
            self.assertIn("realtime_metrics", ov)
            self.assertIn("external_profile", ov)
            self.assertEqual(ov["realtime_metrics"]["pending_points_total"], 65)
            self.assertIn("runtime_workers", ov["pools"][0])
            rw0 = ov["pools"][0]["runtime_workers"][0]
            self.assertIn("effective_model", rw0)
            self.assertIn("effective_effort", rw0)
            self.assertEqual(rw0["model_source"], "app_default")
            self.assertEqual(rw0["effort_source"], "app_default")

    def test_overseer_and_solver_side_feeds_contracts(self) -> None:
        from lts_fleet.profile_sync import build_overview_feeds, compute_realtime_metrics

        now = time.time()
        self.cfg.paths.points_cache_file.write_text(
            json.dumps(
                {
                    "problems": {
                        "demo-w-a": {"points": 42, "source": "api", "ts_epoch": now},
                        "demo-w-b": {"points": 18, "source": "api", "ts_epoch": now},
                    }
                }
            ),
            encoding="utf-8",
        )
        (self.cfg.paths.handoff_pending / "wa.json").write_text(
            json.dumps({"problem": "demo-w-a", "worker": "a", "ts_epoch": now - 300}),
            encoding="utf-8",
        )
        (self.cfg.paths.handoff_done / "wb.json").write_text(
            json.dumps({"problem": "demo-w-b", "worker": "b", "ts_epoch": now - 600}),
            encoding="utf-8",
        )
        log_a = self.cfg.paths.daemon_logs_dir / "pool_default_a.log"
        log_a.write_text("model: gpt-test\nreasoning effort: high\nworking on demo-w-a\n", encoding="utf-8")

        raw_events = [
            {"ts": "2026-12-29T01:00:00Z", "ts_epoch": now - 200, "worker": "a", "kind": "claim", "problem": "demo-w-a"},
            {"ts": "2026-12-29T01:01:00Z", "ts_epoch": now - 140, "worker": "a", "kind": "compile", "problem": "demo-w-a", "rc": 0, "elapsed_sec": 3.4},
            {"ts": "2026-12-29T01:02:00Z", "ts_epoch": now - 80, "worker": "overseer", "kind": "nudge_sent", "target_worker": "a", "severity": "warn"},
            {"ts": "2026-12-29T01:03:00Z", "ts_epoch": now - 30, "worker": "overseer", "kind": "race_check", "active": 1, "api_ok": True, "raced": 0, "clean": 1},
        ]
        pools = [
            {
                "name": "default",
                "harness": "codex",
                "mode": "cli_dispatch",
                "configured_workers": 3,
                "running_count": 1,
                "runtime_workers": [
                    {
                        "worker": "a",
                        "pool": "default",
                        "harness": "codex",
                        "mode": "cli_dispatch",
                        "running": True,
                        "effective_model": "gpt-test",
                        "effective_effort": "high",
                        "model_source": "live",
                        "effort_source": "live",
                        "log_path": str(log_a),
                    }
                ],
            }
        ]
        audit = {
            "fleet_flags": ["NO_AUTO_FLAGS"],
            "verified_solves_per_hour": {"fleet": {"1h": 1.0, "active_hours": {"1h": 1.0, "4h": 4.0, "24h": 24.0}}},
            "workers": [
                {
                    "worker": "a",
                    "pool": "default",
                    "harness": "codex",
                    "state": "WORKING",
                    "active_claims": [{"problem": "demo-w-a", "age_min": 3.2}],
                    "flags": ["NO_AUTO_FLAGS"],
                    "verified_solves_per_hour": {"1h": 1.0, "4h": 0.25, "24h": 0.04, "total": 1},
                    "window_stats": {"compile": 2, "compile_fail": 0, "handoff": 1},
                    "unread_inbox": 1,
                },
                {
                    "worker": "b",
                    "pool": "default",
                    "harness": "codex",
                    "state": "IDLE",
                    "active_claims": [],
                    "flags": ["HIGH_COMPILE_RETRY_BURN"],
                    "verified_solves_per_hour": {"1h": 0.0, "4h": 0.0, "24h": 0.0, "total": 0},
                    "window_stats": {"compile": 0, "compile_fail": 2, "handoff": 0},
                    "unread_inbox": 0,
                },
            ],
        }

        rt = compute_realtime_metrics(
            self.cfg,
            audit=audit,
            pools=pools,
            external_profile={"known_credited_ids": []},
            events=[],
            now_epoch=now,
        )
        self.assertEqual(rt["by_worker"]["a"]["pending_points"], 42)
        self.assertEqual(rt["by_worker"]["b"]["pending_points"], 18)

        feeds = build_overview_feeds(
            self.cfg,
            audit=audit,
            pools=pools,
            realtime_metrics=rt,
            raw_events=raw_events,
            overseers_runtime=[
                {
                    "harness": "codex",
                    "mode": "cli_dispatch",
                    "running": False,
                    "binary_available": True,
                    "effective_model": "gpt-test",
                    "effective_effort": "high",
                }
            ],
        )
        self.assertEqual({o["id"] for o in feeds["overseers"]}, {"overseer:codex"})
        self.assertEqual([s["worker"] for s in feeds["solvers"]], ["a", "b"])
        sa = feeds["solvers"][0]
        self.assertEqual(sa["effective_model"], "gpt-test")
        self.assertEqual(sa["effective_effort"], "high")
        self.assertEqual(sa["pending_points"], 42)
        self.assertTrue(any("Compiled demo-w-a" in e["summary"] for e in sa["events"]))
        self.assertTrue(sa["log_tail"])

        codex_ov = next(o for o in feeds["overseers"] if o["id"] == "overseer:codex")
        self.assertEqual(codex_ov["mode"], "cli_dispatch")
        self.assertFalse(codex_ov["running"])
        self.assertTrue(codex_ov["binary_available"])
        self.assertEqual(codex_ov["log_daemon"], "overseer_codex")
        self.assertTrue(any("Nudged solver-a" in e["summary"] for e in codex_ov["events"]))

        # Cold-start Overview API includes `feeds` and creates no files
        fresh_ws = Path(self._tmp.name) / "cold_feeds_ws"
        fresh_ws.mkdir()
        fake_snap = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        with mock.patch("lts_fleet.service.probe_host", return_value=fake_snap):
            srv, client, tok = self._start_server(fresh_ws / "fleet.config.json")
            st, _, raw = client.request("GET", "/api/overview", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            ov = json.loads(raw)
            self.assertIn("feeds", ov)
            self.assertIn("overseers", ov["feeds"])
            self.assertIn("solvers", ov["feeds"])
            self.assertFalse((fresh_ws / "claims").exists())

        # HTML/CSS/JS UI contracts for both side rails and all 6 sort modes
        html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        css = (REPO_ROOT / "lts_fleet" / "web" / "app.css").read_text(encoding="utf-8")
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        for dom_id in (
            "ov-rail-overseers",
            "ov-rail-solvers",
            "ov-overseer-sort",
            "ov-solver-sort",
            "ov-overseer-feeds-list",
            "ov-solver-feeds-list",
            "btn-overseer-feeds-toggle",
            "btn-solver-feeds-toggle",
        ):
            self.assertIn(f'id="{dom_id}"', html, f"Missing HTML id={dom_id!r}")
        for opt in ("harness", "recent", "earners", "productive", "active", "alerts"):
            self.assertIn(f'value="{opt}"', html)
        self.assertIn(".ov-shell-grid", css)
        self.assertIn(".main-content.main-wide-overview", css)
        self.assertIn("function renderSideFeeds(", js)
        self.assertIn("function sortFeedEntries(", js)

    def test_opacity_slider_and_data_scrim_contracts(self) -> None:
        html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        css = (REPO_ROOT / "lts_fleet" / "web" / "app.css").read_text(encoding="utf-8")
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")

        for tok in ('id="ui-opacity-slider"', 'id="ui-opacity-val"', 'min="15"', 'max="100"'):
            self.assertIn(tok, html)
        for tok in ("--panel-alpha:", "--data-alpha:", "--panel-blur:", "--data-surface:", "--text-halo:", "backdrop-filter: blur(var(--panel-blur));"):
            self.assertIn(tok, css)
        for tok in ("function applyUiOpacity(", "function initUiOpacity(", '"lts_ui_opacity"'):
            self.assertIn(tok, js)

    def test_consistent_partial_fleet_and_stopped_cli_solver_states(self) -> None:
        from lts_fleet.profile_sync import build_overview_feeds

        pools_stopped = [
            {
                "name": "default",
                "harness": "codex",
                "mode": "cli_dispatch",
                "configured_workers": 1,
                "running_count": 0,
                "runtime_workers": [{"worker": "a", "pool": "default", "harness": "codex", "mode": "cli_dispatch", "running": False}],
            }
        ]
        audit_claim = {
            "fleet_flags": ["NO_AUTO_FLAGS"],
            "workers": [
                {
                    "worker": "a",
                    "pool": "default",
                    "harness": "codex",
                    "state": "WORKING",
                    "active_claims": [{"problem": "demo-stale", "age_min": 44.9}],
                    "flags": ["IDLE_OR_STALLED (37.2m)"],
                    "idle_min": 37.2,
                    "verified_solves_per_hour": {"1h": 0.0, "total": 0},
                    "window_stats": {"compile": 2, "compile_fail": 0, "handoff": 0},
                }
            ],
        }
        feeds_stopped = build_overview_feeds(
            self.cfg, audit=audit_claim, pools=pools_stopped, realtime_metrics={}, raw_events=[]
        )
        self.assertEqual(feeds_stopped["solvers"][0]["state"], "stopped")

        pools_running = [
            {
                "name": "default",
                "harness": "codex",
                "mode": "cli_dispatch",
                "configured_workers": 1,
                "running_count": 1,
                "runtime_workers": [{"worker": "a", "pool": "default", "harness": "codex", "mode": "cli_dispatch", "running": True}],
            }
        ]
        feeds_stalled = build_overview_feeds(
            self.cfg, audit=audit_claim, pools=pools_running, realtime_metrics={}, raw_events=[]
        )
        self.assertEqual(feeds_stalled["solvers"][0]["state"], "stalled")

        html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        self.assertIn('id="btn-fleet-stop-all"', html)
        for tok in (
            "Services Running (${d.running_count}/${d.expected_count}) · Solvers Stopped (0/${cliTotal})",
            'btnAction = "stop_services"',
            'btnAction = "start_services"',
            'btnAction = "stop_fleet"',
            'btnAction = "start_fleet"',
            "btn-fleet-stop-all",
            "getCliOverseerCounts",
            "hasManualHarnessPools",
            "stopEntireFleet",
            "isCliWorker && !cliRunning",
            "claims.length > 0 && isStalledFlag",
            ">Stalled</span>",
            ">Stopped</span>",
            'st === "stalled" || st === "cooldown"',
        ):
            self.assertIn(tok, js, f"Missing consistency guard token: {tok}")

    def test_automated_lifecycle_transitions_and_zero_manual_nags(self) -> None:
        html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")

        # Static GUI automation contracts & absence of removed manual nags
        for forbidden in (
            "Stop Active Work",
            "data-wiz-stop-active-work",
            "btn-prompts-resume-fleet",
            "btn-regen-prompts",
            "btn-wiz-gen-ssh",
            "btn-wiz-verify-ssh",
            "click Resume to launch solvers",
            "click Start Fleet to launch",
            "Resume the fleet before starting solvers",
            "Resume the fleet first to launch solvers",
            "Resume the fleet first to start solvers",
            "click Regenerate Prompts",
        ):
            self.assertNotIn(forbidden, html, f"Manual nag found in index.html: {forbidden}")
            self.assertNotIn(forbidden, js, f"Manual nag found in app.js: {forbidden}")

        for required in (
            "async function ensureFleetUnpausedForStart()",
            'api("POST", "/api/workspace/sync-worktrees"',
            "impact.affected_running_pools",
            "scheduleWizardGhVerify",
            "if (impact.needs_daemon_restart)",
            "const anyDaemonLive = daemons.some(",
            "showStartButtons && anyDaemonLive",
            "async function createWizardSshKey(",
        ):
            self.assertIn(required, js, f"Missing automated lifecycle token: {required}")

        # 1. sync_missing_worktrees() when base repos are absent -> needs_full_provision=True
        svc = FleetService(self.cfg_path)
        res_empty = svc.sync_missing_worktrees()
        self.assertFalse(res_empty["ok"])
        self.assertTrue(res_empty["needs_full_provision"])
        self.assertEqual(res_empty["created_workers"], [])
        self.assertEqual(res_empty["created_submitters"], [])

        # 2. sync_missing_worktrees() via HTTP POST /api/workspace/sync-worktrees when base repos exist
        (self.cfg.paths.oma_root / ".git").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.fc_root / ".git").mkdir(parents=True, exist_ok=True)
        fake_readiness = {
            "oma_present": True,
            "mathlib_present": True,
            "missing_workers": ["b"],
            "missing_submitters": ["submitter-2"],
            "bwrap_incompatible_submitters": [],
        }
        calls: list[tuple[str, bool]] = []

        def fake_prov(_cfg, name, _git, _pkgs, *, is_submitter=False, **_kw):
            calls.append((name, is_submitter))

        server = create_gui_server(self.cfg_path, port=0)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with mock.patch("lts_fleet.setup_init.inspect_workspace_readiness", return_value=fake_readiness), \
                 mock.patch("lts_fleet.setup_init._read_pinned_fc_commit", return_value="abc123"), \
                 mock.patch("lts_fleet.setup_init._run", return_value=mock.Mock(returncode=0)), \
                 mock.patch("lts_fleet.setup_init._provision_worktree", side_effect=fake_prov):
                client = _NoRedirectClient("127.0.0.1", port)
                st, hdrs, raw = client.request(
                    "POST",
                    "/api/workspace/sync-worktrees",
                    body=b"{}",
                    headers={
                        "Content-Type": "application/json",
                        "X-LTS-Token": server.auth_token,
                        "X-LTS-Workspace": str(self.cfg.paths.root),
                    },
                )
            self.assertEqual(st, 200, raw)
            body = json.loads(raw.decode("utf-8"))
            self.assertTrue(body["ok"])
            self.assertFalse(body["needs_full_provision"])
            self.assertEqual(body["created_workers"], ["b"])
            self.assertEqual(body["created_submitters"], ["submitter-2"])
            self.assertEqual(calls, [("solver-b", False), ("submitter-2", True)])
        finally:
            server.shutdown()
            server.server_close()

        # 3. save_settings() reports affected_running_pools & removed_running_pools accurately
        multi_cfg = {
            "schema_version": 2,
            "github_handle": "demo-user",
            "aggressiveness": "balanced",
            "pools": [
                {"name": "alpha", "harness": "codex", "model": "gpt-old", "effort": "high", "workers": 1, "worker_names": ["a"]},
                {"name": "beta", "harness": "claude-code", "model": "sonnet", "effort": "medium", "workers": 1, "worker_names": ["b"]},
            ],
        }
        res_setup = svc.save_settings(multi_cfg)
        self.assertTrue(res_setup["ok"], res_setup)
        fake_rt = {
            "running_workers": 2,
            "pools": [
                {"name": "alpha", "running_count": 1},
                {"name": "beta", "running_count": 1},
            ],
        }
        with mock.patch("lts_fleet.service.pool_runtime_status", return_value=fake_rt), \
             mock.patch("lts_fleet.service.daemon_status", return_value={"running_total": 0, "running_count": 0, "daemons": []}):
            res_upd = svc.save_settings(
                {
                    "pools": [
                        {"name": "alpha", "harness": "codex", "model": "gpt-new", "effort": "xhigh", "workers": 1, "worker_names": ["a"]},
                        {"name": "beta", "harness": "claude-code", "model": "sonnet", "effort": "medium", "workers": 1, "worker_names": ["b"]},
                    ]
                }
            )
        self.assertTrue(res_upd["ok"], res_upd)
        self.assertEqual(res_upd["reload_impact"]["affected_running_pools"], ["alpha"])
        self.assertEqual(res_upd["reload_impact"]["removed_running_pools"], [])

        # 4. get_prompts(regenerate=False) is strictly read-only on both initialized and cold workspaces
        ready_dir = self.cfg.paths.ready_prompts_dir
        self.cfg.paths.oma_root.mkdir(parents=True, exist_ok=True)
        if ready_dir.exists():
            shutil.rmtree(ready_dir)
        self.assertFalse(ready_dir.exists())
        with mock.patch("lts_fleet.service.generate_ready_prompts") as mock_gen:
            p_res = svc.get_prompts(regenerate=False)
        mock_gen.assert_not_called()
        self.assertFalse(ready_dir.exists())
        self.assertFalse(p_res["overseer"]["exists"])

        # Existing overseer.md sentinel older than fleet.config.json must not be overwritten
        ready_dir.mkdir(parents=True, exist_ok=True)
        overseer_md = ready_dir / "overseer.md"
        overseer_md.write_text("SENTINEL_PROMPT_READONLY\n", encoding="utf-8")
        old_ts = self.cfg.config_path.stat().st_mtime - 60.0
        os.utime(overseer_md, (old_ts, old_ts))
        with mock.patch("lts_fleet.service.generate_ready_prompts") as mock_gen_stale:
            p_res_stale = svc.get_prompts(regenerate=False)
        mock_gen_stale.assert_not_called()
        self.assertEqual(p_res_stale["overseer"]["content"], "SENTINEL_PROMPT_READONLY\n")
        self.assertEqual(overseer_md.read_text(encoding="utf-8"), "SENTINEL_PROMPT_READONLY\n")

        cold_cfg_path = Path(self._tmp.name) / "cold_ws" / "fleet.config.json"
        cold_svc = FleetService(cold_cfg_path)
        with mock.patch("lts_fleet.service.generate_ready_prompts") as mock_cold_gen:
            cold_svc.get_prompts(regenerate=False)
        mock_cold_gen.assert_not_called()
        self.assertFalse(cold_cfg_path.parent.exists())

    def test_live_session_transcript_feed_and_resizable_gutter_rails(self) -> None:
        from lts_fleet import transcript_feed as tf

        # 1. CLI live session parser (Codex format + PowerShell boilerplate stripping + Lean EXIT status)
        sample_cli = "\n".join(
            [
                "=== lts-fleet pool start @ 2026-12-29T00:54:04Z | cwd=/demo/ws ===",
                "OpenAI Codex v0.180.0",
                "--------",
                "model: gpt-test-model",
                "reasoning effort: xhigh",
                "session id: 0123-abcd",
                "--------",
                "user",
                "Read solver-a.md and solve targets.",
                "hook: SessionStart",
                "hook: SessionStart Completed",
                "codex",
                "I will inspect available targets and check Lean.",
                "**Analyzing combinatorial bounds**",
                "**Analyzing combinatorial bounds**",
                "exec",
                '"pwsh.exe" -NoProfile -Command "lts-fleet compile scratch/demo.lean"',
                " succeeded in 2610ms:",
                "Attempting to perform the InitializeDefaultDrives operation on the 'FileSystem' provider failed.",
                "EXIT=0 ELAPSED=2.61s WAIT=0.03s ERRORS=0",
                "hook: PostToolUse",
                "hook: PostToolUse Completed",
                "codex",
                "Lean verified the helper lemma cleanly.",
            ]
        )
        entries, meta = tf.parse_cli_session_log(sample_cli, harness="codex", max_entries=40)
        self.assertEqual(meta["model"], "gpt-test-model")
        self.assertEqual(meta["effort"], "xhigh")
        self.assertEqual(meta["session_id"], "0123-abcd")
        kinds = [e["kind"] for e in entries]
        self.assertEqual(kinds, ["session", "user", "assistant", "thinking", "tool", "assistant"])
        tool_e = next(e for e in entries if e["kind"] == "tool")
        self.assertEqual(tool_e["status"], "ok")
        self.assertIn("EXIT=0", tool_e["meta"])
        self.assertNotIn("InitializeDefaultDrives", tool_e["output"])

        # 2. Native JSONL tail parsers (Codex, Claude Code, Antigravity)
        codex_jsonl = "\n".join(
            [
                json.dumps({"timestamp": "2026-12-29T01:00:00Z", "type": "turn_context", "payload": {"model": "gpt-demo", "reasoning_effort": "high"}}),
                json.dumps({"timestamp": "2026-12-29T01:00:01Z", "type": "response_item", "payload": {"type": "reasoning", "summary": [{"type": "summary_text", "text": "Checking invariants"}]}}),
                json.dumps({"timestamp": "2026-12-29T01:00:02Z", "type": "response_item", "payload": {"type": "custom_tool_call", "call_id": "c1", "name": "exec", "input": "lts-fleet status"}}),
                json.dumps({"timestamp": "2026-12-29T01:00:03Z", "type": "response_item", "payload": {"type": "custom_tool_call_output", "call_id": "c1", "output": "EXIT=0 ok"}}),
                json.dumps({"timestamp": "2026-12-29T01:00:04Z", "type": "response_item", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Fleet is healthy."}]}}),
                json.dumps({"timestamp": "2026-12-29T01:00:05Z", "type": "response_item", "payload": {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "<command_sessions>none</command_sessions>"}]}}),
            ]
        )
        cx_e, cx_m = tf.parse_codex_jsonl_tail(codex_jsonl)
        self.assertEqual(cx_m["model"], "gpt-demo")
        self.assertEqual(cx_m["effort"], "high")
        self.assertEqual([e["kind"] for e in cx_e], ["thinking", "tool", "assistant"])
        self.assertEqual(cx_e[1]["output"], "EXIT=0 ok")

        claude_jsonl = "\n".join(
            [
                json.dumps({"timestamp": "2026-12-29T01:00:00Z", "type": "assistant", "message": {"model": "claude-demo", "content": [{"type": "thinking", "thinking": "Inspect proof\ndetails"}, {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls proofs"}}]}}),
                json.dumps({"timestamp": "2026-12-29T01:00:01Z", "type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1", "content": "demo.lean"}]}}),
                json.dumps({"timestamp": "2026-12-29T01:00:02Z", "type": "assistant", "message": {"content": [{"type": "text", "text": "Ready to verify."}]}}),
            ]
        )
        cl_e, cl_m = tf.parse_claude_jsonl_tail(claude_jsonl)
        self.assertEqual(cl_m["model"], "claude-demo")
        self.assertEqual([e["kind"] for e in cl_e], ["thinking", "tool", "assistant"])
        self.assertEqual(cl_e[1]["output"], "demo.lean")

        agy_jsonl = "\n".join(
            [
                json.dumps({"created_at": "2026-12-29T01:00:00Z", "type": "PLANNER_RESPONSE", "model": "gemini-demo", "thinking": "Check queue", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "lts-fleet status"}}]}),
                json.dumps({"created_at": "2026-12-29T01:00:01Z", "type": "GENERIC", "exit_code": 0, "content": "All green"}),
            ]
        )
        ag_e, ag_m = tf.parse_antigravity_jsonl_tail(agy_jsonl)
        self.assertEqual(ag_m["model"], "gemini-demo")
        self.assertEqual([e["kind"] for e in ag_e], ["thinking", "tool"])
        self.assertEqual(ag_e[1]["output"], "All green")

        # 3. Bounded seek + skip Codex guardian subagent rollouts
        fake_home = Path(self._tmp.name) / "fake_home"
        day_dir = fake_home / ".codex" / "sessions" / "2026" / "12" / "29"
        day_dir.mkdir(parents=True, exist_ok=True)
        ws_norm = str(self.cfg.paths.root).replace("\\", "/")
        guard_f = day_dir / "rollout-guard.jsonl"
        guard_f.write_text(
            json.dumps({"type": "session_meta", "payload": {"cwd": ws_norm, "source": {"subagent": {"other": "guardian"}}}})
            + "\noverseer.md\n",
            encoding="utf-8",
        )
        big_f = day_dir / "rollout-overseer.jsonl"
        head = (
            json.dumps({"type": "session_meta", "payload": {"id": "ov-1", "cwd": ws_norm, "source": "exec"}})
            + "\n"
            + json.dumps({"type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Read overseer.md for Active Overseer"}]}})
            + "\n"
        )
        tail = json.dumps({"type": "response_item", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Overseer audit complete."}]}}) + "\n"
        big_f.write_text(head + ("x" * 200000) + "\n" + tail, encoding="utf-8")
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(fake_home / ".codex")}), \
             mock.patch("pathlib.Path.home", return_value=fake_home):
            tf._MATCH_CACHE.clear()
            matched = tf._match_external_session(self.cfg, harness="codex", role="overseer")
        self.assertIsNotNone(matched)
        self.assertEqual(matched[1].name, "rollout-overseer.jsonl")
        raw_tail, sz, _ = tf._read_tail_bytes(big_f, 16384)
        self.assertGreater(sz, 200000)
        self.assertLessEqual(len(raw_tail), 16384)
        t_entries, _ = tf.parse_codex_jsonl_tail(raw_tail.decode("utf-8", errors="replace"))
        self.assertEqual(t_entries[-1]["body"], "Overseer audit complete.")

        # 4. HTTP route GET /api/feeds/transcript (solver:a, configured overseer:antigravity, unconfigured overseer:fleet, invalid traversal rejected)
        log_a = self.cfg.paths.daemon_logs_dir / "pool_default_a.log"
        log_a.parent.mkdir(parents=True, exist_ok=True)
        log_a.write_text(sample_cli, encoding="utf-8")
        ov_log = self.cfg.paths.daemon_logs_dir / "overseer_antigravity.log"
        ov_log.write_text(
            "=== lts-fleet overseer check-in @ 2026-12-29T02:18:23Z | cycle=1 harness=antigravity ===\n"
            "codex\n"
            "Audit verified cleanly.\n",
            encoding="utf-8",
        )

        srv, client, tok = self._start_server(self.cfg_path)
        st_s, _, raw_s = client.request("GET", "/api/feeds/transcript?id=solver%3Aa", headers={"X-LTS-Token": tok})
        self.assertEqual(st_s, 200, raw_s)
        ds = json.loads(raw_s)
        self.assertEqual(ds["source"], "cli_log")
        self.assertTrue(any(e["kind"] == "assistant" for e in ds["entries"]))

        st_ov, _, raw_ov = client.request(
            "GET", "/api/feeds/transcript?id=overseer%3Aantigravity", headers={"X-LTS-Token": tok}
        )
        self.assertEqual(st_ov, 200, raw_ov)
        dov = json.loads(raw_ov)
        self.assertEqual(dov["source"], "cli_log")
        self.assertTrue(dov["entries"])

        st_f, _, raw_f = client.request("GET", "/api/feeds/transcript?id=overseer%3Afleet", headers={"X-LTS-Token": tok})
        self.assertIn(st_f, (200, 400), raw_f)
        if st_f == 200:
            df = json.loads(raw_f)
            self.assertEqual(df["source"], "none")
            self.assertEqual(df["entries"], [])

        st_bad, _, _ = client.request("GET", "/api/feeds/transcript?id=..%2Fetc%2Fpasswd", headers={"X-LTS-Token": tok})
        self.assertEqual(st_bad, 400)

        # 5. Cold-start missing session returns source="none" without creating files
        cold_dir = Path(self._tmp.name) / "cold_tx"
        cold_cfg = FleetConfig({"schema_version": 2, "github_handle": "demo-user"}, cold_dir / "fleet.config.json")
        cold_res = tf.read_feed_transcript(cold_cfg, "overseer:antigravity")
        self.assertEqual(cold_res["source"], "none")
        self.assertEqual(cold_res["entries"], [])
        self.assertTrue(cold_res["empty_hint"])
        self.assertFalse(cold_dir.exists())

        # 6. Static UI contracts for transcript viewer & 2D resizable gutter rails
        html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        css = (REPO_ROOT / "lts_fleet" / "web" / "app.css").read_text(encoding="utf-8")
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        for tok_h in ('id="rail-resize-left"', 'id="rail-resize-right"'):
            self.assertIn(tok_h, html)
        for side in ("left", "right"):
            for d in ("w", "e", "s", "sw", "se"):
                self.assertIn(
                    f'data-rail-side="{side}" data-resize-dir="{d}"',
                    html,
                    f"Missing resize handle side={side} dir={d}",
                )
        tx_blocks = re.findall(r"(?m)^[^\n]*\.feed-transcript-stream\s*\{[^}]*\}", css)
        self.assertTrue(tx_blocks, "Missing .feed-transcript-stream CSS rule")
        for blk in tx_blocks:
            self.assertNotIn("resize: vertical", blk)
        tx_base = re.search(r"(?m)^\.feed-transcript-stream\s*\{[^}]*\}", css)
        self.assertIsNotNone(tx_base, "Missing standalone .feed-transcript-stream CSS rule")
        self.assertIn("resize: none;", tx_base.group(0))
        self.assertIn("overflow-y: auto;", tx_base.group(0))
        self.assertNotIn("::details-content", css)
        for tok_c in (
            "--rail-left-w",
            "--rail-right-w",
            "--rail-left-h",
            "--rail-right-h",
            "--rail-drag-pointer",
            ".has-custom-height",
            "nesw-resize",
            "nwse-resize",
            "ns-resize",
            "resize: none;",
            "max-width: 100%",
            "minmax(260px, 420px) minmax(1040px, 1480px) minmax(260px, 420px)",
            ".feed-transcript-stream",
        ):
            self.assertIn(tok_c, css, f"Missing CSS token: {tok_c}")
        for tok_j in (
            "lts_rail_left_w",
            "lts_rail_right_w",
            "lts_rail_left_gap",
            "lts_rail_right_gap",
            "lts_rail_left_h",
            "lts_rail_right_h",
            "applyRailGeometry",
            "syncAllRailGeometry",
            "/api/feeds/transcript",
            "function initRailResizers(",
            "async function fetchFeedTranscript(",
        ):
            self.assertIn(tok_j, js, f"Missing JS token: {tok_j}")

    def test_cli_overseer_dispatch_and_compact_overview_contracts(self) -> None:
        from lts_fleet.harnesses.dispatch import (
            build_overseer_launch_bundle,
            start_harness_overseer,
        )
        from lts_fleet.transcript_feed import parse_cli_session_log

        # Configure codex pool and prompt files
        codex_cfg_path = Path(self._tmp.name) / "ov_ws" / "fleet.config.json"
        codex_cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "demo-user",
                "aggressiveness": "balanced",
                "pools": [
                    {
                        "name": "default",
                        "harness": "codex",
                        "model": "gpt-test",
                        "effort": "high",
                        "workers": 1,
                        "worker_names": ["a"],
                    }
                ],
            },
            codex_cfg_path,
        )
        cfg.save()
        ready = cfg.paths.ready_prompts_dir
        ready.mkdir(parents=True, exist_ok=True)
        ov_prompt = ready / "overseer-codex.md"
        ov_prompt.write_text("# Codex Overseer\nAudit proofs.\n", encoding="utf-8")

        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="/usr/bin/codex"):
            bundle = build_overseer_launch_bundle(cfg, "codex")
            self.assertEqual(bundle["mode"], "cli_dispatch")
            self.assertTrue(bundle["binary_available"])
            self.assertIn("overseer-codex.md", " ".join(bundle["command"]))
            self.assertIn("model_reasoning_effort=xhigh", " ".join(bundle["command"]))
            self.assertNotIn("model_reasoning_effort=high", " ".join(bundle["command"]))

            dry = start_harness_overseer(cfg, "codex", dry_run=True)
            self.assertTrue(dry["ok"])
            self.assertEqual(dry["overseers"][0]["status"], "planned")

            # Pause flag blocks real launch
            cfg.paths.paused_flag.parent.mkdir(parents=True, exist_ok=True)
            cfg.paths.paused_flag.write_text("paused\n", encoding="utf-8")
            blocked = start_harness_overseer(cfg, "codex", dry_run=False)
            self.assertFalse(blocked["ok"])
            self.assertIn("paused", blocked["error"].lower())
            cfg.paths.paused_flag.unlink()

        # Cycle complete divider parses cleanly
        ov_log_txt = "\n".join(
            [
                "=== lts-fleet pool start @ 2026-12-29T02:00:00Z | role=overseer harness=codex ===",
                "codex",
                "Checked solver-a logs and Lean files.",
                "=== lts-fleet overseer cycle complete @ 2026-12-29T02:01:05Z | rc=0 next_check=15m ===",
            ]
        )
        entries, _ = parse_cli_session_log(ov_log_txt, harness="codex")
        self.assertEqual([e["kind"] for e in entries], ["session", "assistant", "session"])
        self.assertEqual(entries[-1]["title"], "Cycle complete")

        # HTTP routes: POST /api/overseers/start (dry_run), POST /api/overseers/stop, GET /api/daemons/log?name=overseer_codex
        ov_log_file = cfg.paths.daemon_logs_dir / "overseer_codex.log"
        ov_log_file.parent.mkdir(parents=True, exist_ok=True)
        ov_log_file.write_text(ov_log_txt, encoding="utf-8")

        srv, client, tok = self._start_server(codex_cfg_path)
        hdrs = {"Content-Type": "application/json", "X-LTS-Token": tok, "X-LTS-Workspace": str(cfg.paths.root)}
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="/usr/bin/codex"):
            st1, _, raw1 = client.request("POST", "/api/overseers/start", headers=hdrs, body=json.dumps({"harness": "codex", "dry_run": True}).encode("utf-8"))
        self.assertEqual(st1, 200, raw1)
        self.assertTrue(json.loads(raw1)["ok"])

        st2, _, raw2 = client.request("POST", "/api/overseers/stop", headers=hdrs, body=json.dumps({"harness": "codex"}).encode("utf-8"))
        self.assertEqual(st2, 200, raw2)
        self.assertEqual(json.loads(raw2)["stopped_count"], 0)

        st3, _, raw3 = client.request("GET", "/api/daemons/log?name=overseer_codex", headers={"X-LTS-Token": tok})
        self.assertEqual(st3, 200, raw3)
        self.assertTrue(json.loads(raw3)["exists"])

        # daemon_status and down_fleet ignore overseer_* records (managed by harnesses.dispatch)
        from lts_fleet.daemon_ctl import daemon_status, down_fleet

        ov_rec = cfg.paths.daemons_dir / "overseer_codex.json"
        ov_rec.parent.mkdir(parents=True, exist_ok=True)
        ov_rec.write_text(json.dumps({"kind": "harness_overseer", "harness": "codex", "pid": 999999}), encoding="utf-8")
        d_stat = daemon_status(cfg)
        self.assertNotIn("overseer_codex", {d["name"] for d in d_stat["daemons"]})
        down_fleet(cfg)
        self.assertTrue(ov_rec.is_file(), "down_fleet must leave overseer_* records untouched")

        # _build_worker_env strips fleet overrides, sets UTF-8/unbuffered, and prepends portable bin/
        from lts_fleet.harnesses import dispatch as disp_mod

        fake_root = Path(self._tmp.name) / "portable_env"
        fake_py_dir = fake_root / "runtime"
        fake_bin_dir = fake_root / "bin"
        fake_py_dir.mkdir(parents=True, exist_ok=True)
        fake_bin_dir.mkdir(parents=True, exist_ok=True)
        (fake_bin_dir / "lts-fleet").write_text("#!/bin/sh\n", encoding="utf-8")
        with mock.patch.object(sys, "executable", str(fake_py_dir / "python.exe")), \
             mock.patch.dict(os.environ, {"LTS_AGGRESSIVENESS": "max", "OMA_GITHUB_HANDLE": "override-me", "PATH": "/usr/bin"}):
            w_env = disp_mod._build_worker_env({"LTS_ROLE": "overseer"})
        self.assertNotIn("LTS_AGGRESSIVENESS", w_env)
        self.assertNotIn("OMA_GITHUB_HANDLE", w_env)
        self.assertEqual(w_env["PYTHONUTF8"], "1")
        self.assertEqual(w_env["PYTHONUNBUFFERED"], "1")
        self.assertEqual(w_env["LTS_ROLE"], "overseer")
        self.assertTrue(
            os.path.normcase(str(Path(w_env["PATH"].split(os.pathsep)[0]).resolve()))
            == os.path.normcase(str(fake_bin_dir.resolve())),
            w_env["PATH"],
        )

        # Verify run_overseer_loop actually passes scrubbed env to spawned child processes
        env_dump = Path(self._tmp.name) / "ov_child_env.json"
        stub_ov = Path(self._tmp.name) / "stub_ov_env.py"
        stub_ov.write_text(
            "import json, os, pathlib, sys\n"
            f"pathlib.Path({str(env_dump)!r}).write_text(json.dumps(dict(os.environ)), encoding='utf-8')\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {"LTS_AGGRESSIVENESS": "max", "OMA_GITHUB_HANDLE": "override-me"}), \
             mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value=sys.executable), \
             mock.patch("lts_fleet.harnesses.dispatch._build_cli_command", return_value=[sys.executable, str(stub_ov)]):
            self.assertEqual(
                disp_mod.run_overseer_loop(cfg, "codex", interval_sec=1, standby_interval_sec=1, max_cycles=1),
                0,
            )
        spawned_env = json.loads(env_dump.read_text(encoding="utf-8"))
        self.assertNotIn("LTS_AGGRESSIVENESS", spawned_env)
        self.assertNotIn("OMA_GITHUB_HANDLE", spawned_env)
        self.assertEqual(spawned_env.get("PYTHONUTF8"), "1")
        self.assertEqual(spawned_env.get("PYTHONUNBUFFERED"), "1")
        self.assertEqual(spawned_env.get("LTS_ROLE"), "overseer")

        # Static UI contracts
        html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO_ROOT / "lts_fleet" / "web" / "app.css").read_text(encoding="utf-8")
        self.assertNotIn('"Fleet Automation"', js)
        for removed in (
            "js-overseer-start",
            "js-overseer-stop",
            "btn-ov-pool-start",
            "btn-ov-pool-stop",
        ):
            self.assertNotIn(removed, html, f"Redundant control found in index.html: {removed}")
            self.assertNotIn(removed, js, f"Redundant control found in app.js: {removed}")
        for tok_j in (
            "btn-fleet-stop-all",
            "getCliOverseerCounts",
            "hasManualHarnessPools",
            "stopEntireFleet",
            "cliOnlyOverseer",
            "Auto-launches with solvers",
            "/api/overseers/start",
            "/api/overseers/stop",
            "ev.problem || ev.problem_id || ev.bundle_id",
        ):
            self.assertIn(tok_j, js, f"Missing JS token: {tok_j}")
        self.assertIsNotNone(
            re.search(
                r'await api\("POST",\s*"/api/overseers/start",\s*\{\s*harness:\s*targetHarness,?\s*\}\)',
                js,
            ),
            "Missing /api/overseers/start call for targetHarness",
        )
        self.assertIn(".ov-center-col .card", css)
        self.assertIn(".ov-center-col .feed-list", css)
        self.assertIn("height: min(920px, 100%);", css)

    def test_ui_prefs_persist_across_ephemeral_ports(self) -> None:
        prefs_file = Path(os.environ["LTS_UI_PREFS_PATH"])
        self.assertFalse(prefs_file.exists())

        # Server #1 on ephemeral Port A: cold read stays strictly read-only
        srv1, c1, tok1 = self._start_server(self.cfg_path)
        st, _, raw = c1.request("GET", "/api/bootstrap", headers={"X-LTS-Token": tok1})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["ui_prefs"], {})
        st, _, raw = c1.request("GET", "/api/ui-prefs", headers={"X-LTS-Token": tok1})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["ui_prefs"], {})
        self.assertFalse(prefs_file.exists())

        # Save & clamp prefs via POST /api/ui-prefs on Port A
        st, _, raw = c1.request(
            "POST",
            "/api/ui-prefs",
            headers={"Content-Type": "application/json", "X-LTS-Token": tok1, "Origin": srv1.base_url},
            body=json.dumps(
                {
                    "theme": "light",
                    "ui_opacity": 5,
                    "overseer_feed_sort": "earners",
                    "solver_feed_sort": "invalid_sort",
                    "rail_left_w": 520,
                    "rail_left_gap": 24,
                    "rail_left_h": 760,
                    "rail_right_h": None,
                    "ignored_key": "nope",
                }
            ).encode("utf-8"),
        )
        self.assertEqual(st, 200, raw)
        saved = json.loads(raw)["ui_prefs"]
        self.assertEqual(saved["theme"], "light")
        self.assertEqual(saved["ui_opacity"], 15)
        self.assertEqual(saved["overseer_feed_sort"], "earners")
        self.assertNotIn("solver_feed_sort", saved)
        self.assertNotIn("ignored_key", saved)
        self.assertEqual(saved["rail_left_w"], 520)
        self.assertEqual(saved["rail_left_gap"], 24)
        self.assertEqual(saved["rail_left_h"], 760)
        self.assertIsNone(saved["rail_right_h"])
        self.assertTrue(prefs_file.is_file())

        # Server #2 on a DIFFERENT ephemeral Port B reads exact persisted ui_prefs
        srv2, c2, tok2 = self._start_server(self.cfg_path)
        self.assertNotEqual(srv1.bound_port, srv2.bound_port)
        st, _, raw = c2.request("GET", "/api/bootstrap", headers={"X-LTS-Token": tok2})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["ui_prefs"], saved)
        st, _, raw = c2.request("GET", "/api/ui-prefs", headers={"X-LTS-Token": tok2})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["ui_prefs"], saved)

        # Verify overview_layout sanitization, clamping, and cross-gutter deduplication
        st_ov, _, raw_ov = c2.request(
            "POST",
            "/api/ui-prefs",
            headers={"Content-Type": "application/json", "X-LTS-Token": tok2, "Origin": srv2.base_url},
            body=json.dumps(
                {
                    "overview_layout": {
                        "mode": " Free ",
                        "windows": {
                            "health": {"x": -20, "y": 9999, "w": 100, "h": 50, "z": 0},
                            "progress": {"x": 10, "y": 140, "w": 960, "h": 180, "z": 4},
                            "solvers": {"x": 400, "y": 250, "w": 9999, "h": 5000, "z": 9999},
                            "resources": {"x": 320, "y": 120, "w": 540, "h": None, "z": 5},
                            "bad-id": {"x": 10, "y": 10, "w": 300},
                            "pipeline": {"x": 10, "y": 10},
                        },
                        "collapsed": {"pipeline": True, "rail-overseers": True, "bad-id": True, "solvers": "yes"},
                        "gutter_groups": {
                            "left": ["overseer:codex", "solver:claude-code", "INVALID KEY", "overseer:codex"],
                            "right": ["solver:claude-code", "solver:codex", "../evil"],
                        },
                    }
                }
            ).encode("utf-8"),
        )
        self.assertEqual(st_ov, 200, raw_ov)
        ov_layout = json.loads(raw_ov)["ui_prefs"]["overview_layout"]
        self.assertEqual(ov_layout["mode"], "free")
        self.assertEqual(
            ov_layout["windows"],
            {
                "health": {"x": 0, "y": 6000, "w": 220, "h": 100, "z": 1},
                "progress": {"x": 10, "y": 140, "w": 960, "h": 180, "z": 4},
                "solvers": {"x": 400, "y": 250, "w": 3600, "h": 3000, "z": 1000},
                "resources": {"x": 320, "y": 120, "w": 540, "h": None, "z": 5},
            },
        )
        self.assertEqual(ov_layout["collapsed"], {"pipeline": True, "rail-overseers": True})
        self.assertNotIn("order", ov_layout)
        self.assertNotIn("spans", ov_layout)
        self.assertNotIn("heights", ov_layout)
        self.assertNotIn("rails_swapped", ov_layout)
        self.assertNotIn("rail_y", ov_layout)
        self.assertEqual(
            ov_layout["gutter_groups"],
            {"left": ["overseer:codex", "solver:claude-code"], "right": ["solver:codex"]},
        )

        # Static frontend contracts
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        for tok in ("/api/ui-prefs", "saveUiPrefsToServer", "applyServerUiPrefs", "ui_prefs_changed"):
            self.assertIn(tok, js, f"Missing JS UI prefs token: {tok}")

        # Verify resetting rail width to None (auto full-gutter) persists cleanly & default cockpit contracts hold
        st_rst, _, raw_rst = c2.request(
            "POST",
            "/api/ui-prefs",
            headers={"Content-Type": "application/json", "X-LTS-Token": tok2, "Origin": srv2.base_url},
            body=json.dumps({"rail_left_w": None, "rail_right_w": None}).encode("utf-8"),
        )
        self.assertEqual(st_rst, 200, raw_rst)
        rst_prefs = json.loads(raw_rst)["ui_prefs"]
        self.assertIsNone(rst_prefs["rail_left_w"])
        self.assertIsNone(rst_prefs["rail_right_w"])

        gui_src = (REPO_ROOT / "lts_fleet" / "gui_server.py").read_text(encoding="utf-8")
        html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        css = (REPO_ROOT / "lts_fleet" / "web" / "app.css").read_text(encoding="utf-8")
        self.assertIn('"--start-maximized"', gui_src)
        self.assertIn("const DEFAULT_UI_OPACITY = 15;", js)
        self.assertIn('<html lang="en" data-theme="dark">', html)
        self.assertIn('value="15"', html)
        self.assertIn(">15%<", html)
        self.assertIn("clamp(360px, 61vh, calc(100vh - var(--ov-chrome-h, 156px)))", css)

    def test_ui_prefs_corrupt_symlink_and_concurrent_writes(self) -> None:
        from lts_fleet.config import is_link_or_junction as real_is_link_or_junction

        srv, client, tok = self._start_server(self.cfg_path)
        hdrs = {"Content-Type": "application/json", "X-LTS-Token": tok, "Origin": srv.base_url}

        # 1. Corrupt ui_prefs.json recovers to defaults on GET, refuses overwrite on POST, and persists after removal
        prefs_file = Path(os.environ["LTS_UI_PREFS_PATH"])
        prefs_file.write_text("{corrupt", encoding="utf-8")
        st, _, raw = client.request("GET", "/api/ui-prefs", headers={"X-LTS-Token": tok})
        self.assertEqual(st, 200, raw)
        self.assertEqual(json.loads(raw)["ui_prefs"], {})

        st, _, raw = client.request(
            "POST",
            "/api/ui-prefs",
            headers=hdrs,
            body=json.dumps({"theme": "light"}).encode("utf-8"),
        )
        self.assertEqual(st, 400, raw)
        err_payload = json.loads(raw)
        self.assertFalse(err_payload.get("ok"))
        self.assertIn("corrupt", err_payload.get("error", "").lower())
        self.assertEqual(prefs_file.read_text(encoding="utf-8"), "{corrupt")

        prefs_file.unlink()
        st, _, raw = client.request(
            "POST",
            "/api/ui-prefs",
            headers=hdrs,
            body=json.dumps({"theme": "light"}).encode("utf-8"),
        )
        self.assertEqual(st, 200, raw)
        self.assertEqual(json.loads(raw)["ui_prefs"], {"theme": "light"})
        self.assertEqual(json.loads(prefs_file.read_text(encoding="utf-8")), {"theme": "light"})

        # 2. Symlinked/junctioned ui_prefs.json refuses reads and writes without touching the target file
        target_file = Path(self._tmp.name) / "ui_prefs_target.json"
        target_payload = json.dumps({"theme": "light", "ui_opacity": 80})
        target_file.write_text(target_payload, encoding="utf-8")
        link_file = Path(self._tmp.name) / "ui_prefs_link.json"

        with contextlib.ExitStack() as stack:
            try:
                os.symlink(target_file, link_file)
            except (OSError, NotImplementedError):
                link_file.write_text(target_payload, encoding="utf-8")
                link_norm = os.path.normcase(os.path.abspath(str(link_file)))

                def _mock_link_check(p: Path) -> bool:
                    try:
                        if os.path.normcase(os.path.abspath(str(p))) == link_norm:
                            return True
                    except OSError:
                        pass
                    return real_is_link_or_junction(p)

                stack.enter_context(mock.patch("lts_fleet.service.is_link_or_junction", side_effect=_mock_link_check))
            stack.enter_context(mock.patch.dict(os.environ, {"LTS_UI_PREFS_PATH": str(link_file)}))

            st, _, raw = client.request("GET", "/api/ui-prefs", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200, raw)
            self.assertEqual(json.loads(raw)["ui_prefs"], {})

            st, _, raw = client.request(
                "POST",
                "/api/ui-prefs",
                headers=hdrs,
                body=json.dumps({"theme": "dark"}).encode("utf-8"),
            )
            self.assertEqual(st, 400, raw)
            err_msg = json.loads(raw).get("error", "").lower()
            self.assertTrue("symlink" in err_msg or "junction" in err_msg, err_msg)

        self.assertEqual(target_file.read_text(encoding="utf-8"), target_payload)

        # 3. Concurrent POST /api/ui-prefs updates for distinct keys succeed and leave valid merged JSON
        concurrent_prefs = Path(self._tmp.name) / "ui_prefs_concurrent.json"
        updates = [
            {"theme": "dark"},
            {"ui_opacity": 42},
            {"overseer_feed_sort": "earners"},
            {"rail_left_w": 480},
            {"rail_right_w": 510},
            {"rail_left_gap": 18},
        ]
        barrier = threading.Barrier(len(updates))
        results: list[tuple[int, bytes]] = []
        errors: list[BaseException] = []
        res_lock = threading.Lock()

        def _post_pref(patch: dict[str, object]) -> None:
            try:
                th_client = _NoRedirectClient(srv.bound_host, srv.bound_port)
                barrier.wait(timeout=5.0)
                st_c, _, raw_c = th_client.request(
                    "POST",
                    "/api/ui-prefs",
                    headers=hdrs,
                    body=json.dumps(patch).encode("utf-8"),
                )
                with res_lock:
                    results.append((st_c, raw_c))
            except BaseException as exc:
                with res_lock:
                    errors.append(exc)

        with mock.patch.dict(os.environ, {"LTS_UI_PREFS_PATH": str(concurrent_prefs)}):
            threads = [threading.Thread(target=_post_pref, args=(u,)) for u in updates]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=15.0)
                self.assertFalse(th.is_alive(), "Concurrent ui-prefs worker thread hung")

        self.assertEqual(errors, [], f"Concurrent ui-prefs errors: {errors}")
        self.assertEqual(len(results), len(updates))
        for st_c, raw_c in results:
            self.assertEqual(st_c, 200, raw_c)
            self.assertTrue(json.loads(raw_c)["ok"])
        final_prefs = json.loads(concurrent_prefs.read_text(encoding="utf-8"))
        self.assertIsInstance(final_prefs, dict)
        for patch in updates:
            for k, v in patch.items():
                self.assertEqual(final_prefs.get(k), v, f"Missing/mismatched concurrent key {k}: {final_prefs}")

    def test_overseer_checkin_framing_interrupted_tools_alert_count_and_partial_topbar(self) -> None:
        from lts_fleet.profile_sync import build_overview_feeds
        from lts_fleet.transcript_feed import parse_cli_session_log

        ov_log = "\n".join(
            [
                "=== lts-fleet overseer check-in @ 2026-12-29T03:21:44Z | cycle=1 harness=codex ===",
                "codex",
                "Checking live files.",
                "exec",
                "lts-fleet overseer audit",
                "=== lts-fleet overseer check-in @ 2026-12-29T03:26:35Z | cycle=2 harness=codex ===",
                "exec",
                "lts-fleet overseer spot-check",
                "=== lts-fleet overseer interrupted @ 2026-12-29T03:27:08Z | cycle=2 ===",
            ]
        )
        entries, _ = parse_cli_session_log(ov_log, harness="codex", role="overseer", is_running=False)
        self.assertEqual(entries[0]["title"], "Check-in")
        self.assertEqual(entries[0]["meta"], "cycle 1")
        tools = [e for e in entries if e["kind"] == "tool"]
        self.assertEqual(len(tools), 2)
        for t in tools:
            self.assertEqual(t["status"], "warn")
            self.assertIn("interrupted", t["meta"])
        self.assertEqual(entries[-1]["title"], "Check-in stopped")
        self.assertEqual(entries[-1]["status"], "warn")

        # Legacy pool start banner with role=overseer still renders as Check-in, and stopped EOF tool is warn
        legacy_log = "\n".join(
            [
                "=== lts-fleet pool start @ 2026-12-29T03:21:44Z | role=overseer harness=codex cwd=/demo/ws ===",
                "exec",
                "lts-fleet overseer audit",
            ]
        )
        leg_entries, _ = parse_cli_session_log(legacy_log, harness="codex", role="overseer", is_running=False)
        self.assertEqual(leg_entries[0]["title"], "Check-in")
        self.assertEqual(leg_entries[0]["meta"], "")
        self.assertEqual(leg_entries[1]["status"], "warn")
        self.assertIn("interrupted", leg_entries[1]["meta"])

        # build_overview_feeds alert_count reflects active flags + unread inbox, not old historical events
        old_events = [
            {
                "ts": "2026-12-29T01:00:00Z",
                "ts_epoch": 1798506000.0,
                "kind": "hygiene_soundness_alert",
                "worker": "hygiene",
                "target_worker": "a",
                "file": "proofs/old.lean",
                "issues": ["PROOF_HAS_SORRY (1)"],
            }
            for _ in range(12)
        ]
        audit = {
            "workers": [
                {
                    "worker": "a",
                    "harness": "codex",
                    "state": "WORKING",
                    "active_claims": [],
                    "flags": ["MILESTONE_STALL (120m)", "HIGH_COMPILE_RETRY_BURN (8 failed)"],
                    "verified_solves_per_hour": {"1h": 0.0, "4h": 0.0, "24h": 0.0, "total": 0},
                    "window_stats": {"compile": 8, "compile_fail": 8, "handoff": 0},
                    "unread_inbox": 1,
                }
            ]
        }
        pools = [
            {
                "name": "default",
                "harness": "codex",
                "mode": "cli_dispatch",
                "worker_names": ["a"],
                "runtime_workers": [{"worker": "a", "pool": "default", "harness": "codex", "mode": "cli_dispatch", "running": True}],
            }
        ]
        feeds = build_overview_feeds(
            self.cfg, audit=audit, pools=pools, realtime_metrics={}, raw_events=old_events
        )
        self.assertEqual(feeds["overseers"][0]["alert_count"], 3)

        # Topbar partial state shows Start Missing + Stop All (never Start Fleet + Stop Fleet together)
        js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        html = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        css = (REPO_ROOT / "lts_fleet" / "web" / "app.css").read_text(encoding="utf-8")
        self.assertIn("function humanizeWorkerFlag(rawFlag)", js)
        self.assertIn('daemonsBtn.textContent = "Start Missing";', js)
        self.assertIn('stopAllBtn.textContent = "Stop All";', js)
        self.assertIn(">Stop All</button>", html)
        self.assertIn(".tx-tool-status.is-warn", css)
        self.assertNotIn('"Start Fleet";\n          daemonsBtn.title = "Start missing', js)
        self.assertNotIn("Cursor", js)
        self.assertIsNone(
            re.search(r"(?<!\.style\.)cursor", js, re.IGNORECASE),
            "Stale Cursor harness reference found in app.js",
        )

    def test_config_schema_parity_and_new_bounds_validation(self) -> None:
        from lts_fleet.config import CONFIG_FIELD_BOUNDS, DEFAULT_COMPILE_WORKER_PORT, DEFAULT_CONFIG

        self.assertEqual(DEFAULT_COMPILE_WORKER_PORT, 8790)
        ex = json.loads((REPO_ROOT / "fleet.config.example.json").read_text(encoding="utf-8"))

        def _key_diffs(a: object, b: object, pfx: str = "") -> list[tuple[str, list[str], list[str]]]:
            diffs: list[tuple[str, list[str], list[str]]] = []
            if isinstance(a, dict) and isinstance(b, dict):
                ka, kb = set(a.keys()), set(b.keys())
                if ka != kb:
                    diffs.append((pfx or "<root>", sorted(ka - kb), sorted(kb - ka)))
                for k in sorted(ka & kb):
                    diffs.extend(_key_diffs(a[k], b[k], f"{pfx}.{k}" if pfx else k))
            elif isinstance(a, list) and isinstance(b, list) and a and b:
                diffs.extend(_key_diffs(a[0], b[0], f"{pfx}[0]"))
            return diffs

        ov_optional_v070 = ["critic_efforts", "critic_models", "efforts", "models"]
        self.assertIn(
            _key_diffs(DEFAULT_CONFIG, ex),
            ([], [("overseer", ov_optional_v070, [])]),
        )
        for ov_key in ov_optional_v070:
            self.assertIsInstance(DEFAULT_CONFIG["overseer"].get(ov_key), dict)
        for sect, key in (
            ("resources", "max_commit_pct"),
            ("discovery", "allow_reported_solved_elsewhere"),
            ("overseer", "cross_window_retry_threshold"),
            ("overseer", "milestone_stall_minutes"),
        ):
            self.assertIn(key, CONFIG_FIELD_BOUNDS[sect])

        _, errs = validate_settings_payload(
            {
                "discovery": {"allow_reported_solved_elsewhere": "yes"},
                "resources": {"max_commit_pct": 120.0},
                "overseer": {"cross_window_retry_threshold": 1, "milestone_stall_minutes": 2.0},
            },
            self.cfg.data,
        )
        for bad_key in (
            "discovery.allow_reported_solved_elsewhere",
            "resources.max_commit_pct",
            "overseer.cross_window_retry_threshold",
            "overseer.milestone_stall_minutes",
        ):
            self.assertIn(bad_key, errs, f"Expected validation error for {bad_key}, got {errs}")

        _, ok_errs = validate_settings_payload(
            {
                "discovery": {"allow_reported_solved_elsewhere": True},
                "resources": {"max_commit_pct": 85.0},
                "overseer": {"cross_window_retry_threshold": 5, "milestone_stall_minutes": 60.0},
            },
            self.cfg.data,
        )
        self.assertEqual(ok_errs, {})

    def test_manifest_pyproject_and_readme_banner_parity(self) -> None:
        manifest_txt = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")

        for line_req in (
            "recursive-include lts_fleet/web *",
            "recursive-include prompts *.md",
            "recursive-include docs *.md",
            "recursive-include extras *",
        ):
            self.assertIn(line_req, manifest_txt)

        # docs/assets/* must be excluded from sdist
        self.assertTrue(
            bool(re.search(r"^(?:prune\s+docs/assets|recursive-exclude\s+docs/assets\s+\*|exclude\s+docs/assets/\*)\s*$", manifest_txt, re.M)),
            f"MANIFEST.in must exclude docs/assets/* from sdist:\n{manifest_txt}",
        )

        # README line 1 must use a raw GitHub URL pointing to the animated GIF banner
        readme_lines = (REPO_ROOT / "README.md").read_text(encoding="utf-8").splitlines()
        self.assertTrue(readme_lines, "README.md must not be empty")
        self.assertRegex(
            readme_lines[0],
            r"https://raw\.githubusercontent\.com/.+/docs/assets/lefttosolve-fleet\.gif",
        )

        # pyproject.toml covers all tracked prompts/*.md, docs/*.md, extras/windows/*.ps1, and lts_fleet/web/*
        import fnmatch

        try:
            import tomllib
        except ModuleNotFoundError:
            tomllib = None

        self.assertIn('lts_fleet = ["web/*"]', pyproject_txt)
        if tomllib is not None:
            data_files = tomllib.loads(pyproject_txt)["tool"]["setuptools"]["data-files"]
            all_patterns = [pat for pats in data_files.values() for pat in pats]
        else:
            m_sec = re.search(
                r"(?ms)^\[tool\.setuptools\.data-files\]\s*(.*?)(?=^\[|\Z)",
                pyproject_txt,
            )
            self.assertIsNotNone(m_sec, "Missing [tool.setuptools.data-files] section in pyproject.toml")
            all_patterns = []
            for m_val in re.finditer(r"=\s*\[([^\]]*)\]", m_sec.group(1), re.S):
                all_patterns.extend(re.findall(r'"([^"]+)"', m_val.group(1)))
        for p in (
            *sorted((REPO_ROOT / "prompts").glob("*.md")),
            *sorted((REPO_ROOT / "docs").glob("*.md")),
            *sorted((REPO_ROOT / "docs" / "releases").glob("*.md")),
            *sorted((REPO_ROOT / "extras" / "windows").glob("*.ps1")),
        ):
            rel = p.relative_to(REPO_ROOT).as_posix()
            self.assertTrue(
                any(fnmatch.fnmatch(rel, pat) for pat in all_patterns),
                f"{rel} is not covered by pyproject.toml data-files patterns: {all_patterns}",
            )

    def test_doc_download_filenames_match_package_version(self) -> None:
        def _check_doc_versions(doc_map: dict[str, str], expected_ver: str) -> list[str]:
            pat = re.compile(r"lefttosolve[-_]fleet[-_]v?(\d+\.\d+\.\d+(?:[A-Za-z0-9.-]*?))(?=[-_](?:windows|macos|linux|py3))")
            bad: list[str] = []
            for label, txt in doc_map.items():
                for m in pat.finditer(txt):
                    if m.group(1) != expected_ver:
                        bad.append(f"{label}: {m.group(0)} (expected {expected_ver})")
            return bad

        docs = {
            "README.md": (REPO_ROOT / "README.md").read_text(encoding="utf-8"),
            "docs/GETTING_STARTED.md": (REPO_ROOT / "docs" / "GETTING_STARTED.md").read_text(encoding="utf-8"),
        }
        self.assertEqual(_check_doc_versions(docs, __version__), [])
        # Synthetic bumped version must fail the checker
        self.assertTrue(_check_doc_versions(docs, "9.9.9"))
        for label, txt in docs.items():
            self.assertIn(f"lefttosolve_fleet-{__version__}-py3-none-any.whl", txt, label)

    def test_packager_helpers_security_and_launcher_contracts(self) -> None:
        extract_dir = Path(self._tmp.name) / "tar_dest"
        extract_dir.mkdir()

        # _validate_tar_members rejects traversal, escaping symlink, escaping hardlink, and special devices
        def _check_bad_tar(build_fn, desc: str) -> None:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                build_fn(tf)
            buf.seek(0)
            with tarfile.open(fileobj=buf, mode="r:gz") as tf:
                with self.assertRaises(ValueError, msg=desc):
                    brb._validate_tar_members(tf, extract_dir)

        def _add_traversal(tf: tarfile.TarFile) -> None:
            ti = tarfile.TarInfo("../evil.txt")
            ti.size = 1
            tf.addfile(ti, io.BytesIO(b"x"))

        def _add_esc_sym(tf: tarfile.TarFile) -> None:
            ti = tarfile.TarInfo("root/bin/link")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "../../../outside"
            tf.addfile(ti)

        def _add_esc_hard(tf: tarfile.TarFile) -> None:
            ti = tarfile.TarInfo("root/bin/hlink")
            ti.type = tarfile.LNKTYPE
            ti.linkname = "../outside"
            tf.addfile(ti)

        def _add_dev(tf: tarfile.TarFile) -> None:
            ti = tarfile.TarInfo("root/dev_null")
            ti.type = tarfile.CHRTYPE
            tf.addfile(ti)

        _check_bad_tar(_add_traversal, "traversal member")
        _check_bad_tar(_add_esc_sym, "escaping symlink")
        _check_bad_tar(_add_esc_hard, "escaping hardlink")
        _check_bad_tar(_add_dev, "special device member")

        # _safe_extract_archive extracts safe tar/zip and rejects malicious archives
        safe_tgz = Path(self._tmp.name) / "safe.tar.gz"
        with tarfile.open(safe_tgz, "w:gz") as tf:
            ti = tarfile.TarInfo("bundle/hello.txt")
            ti.size = 2
            tf.addfile(ti, io.BytesIO(b"hi"))
        safe_out = Path(self._tmp.name) / "safe_tar_out"
        safe_out.mkdir()
        brb._safe_extract_archive(safe_tgz, safe_out)
        self.assertEqual((safe_out / "bundle" / "hello.txt").read_bytes(), b"hi")

        bad_zip = Path(self._tmp.name) / "bad_slip.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("..\\escape.txt", "evil")
        with self.assertRaises(ValueError):
            brb._safe_extract_archive(bad_zip, safe_out)

        # _validate_hardlink_inside_bundle
        bdir = Path(self._tmp.name) / "b_hl"
        bdir.mkdir()
        brb._validate_hardlink_inside_bundle("bin/a", "b_hl/bin/b", "b_hl", bdir)
        for bad_tgt in ("../b_hl/bin/b", "/abs/path", "other/bin/b", "b_hl\\bin\\b", "C:evil"):
            with self.assertRaises(ValueError, msg=bad_tgt):
                brb._validate_hardlink_inside_bundle("bin/a", bad_tgt, "b_hl", bdir)

        # _validate_wheel_version: mismatch, missing, duplicate METADATA
        def _make_whl(name: str, entries: list[tuple[str, str]]) -> Path:
            wp = Path(self._tmp.name) / name
            with zipfile.ZipFile(wp, "w") as zf:
                for k, v in entries:
                    zf.writestr(k, v)
            return wp

        ok_whl = _make_whl("ok.whl", [(f"pkg-{__version__}.dist-info/METADATA", f"Name: pkg\nVersion: {__version__}\n")])
        brb._validate_wheel_version(ok_whl, __version__)
        with self.assertRaises(ValueError):
            brb._validate_wheel_version(_make_whl("mis.whl", [("pkg-0.0.1.dist-info/METADATA", "Version: 0.0.1\n")]), __version__)
        with self.assertRaises(ValueError):
            brb._validate_wheel_version(_make_whl("miss.whl", [("lts_fleet/__init__.py", "")]), __version__)
        with self.assertRaises(ValueError):
            brb._validate_wheel_version(
                _make_whl(
                    "dup.whl",
                    [
                        ("a.dist-info/METADATA", f"Version: {__version__}\n"),
                        ("b.dist-info/METADATA", f"Version: {__version__}\n"),
                    ],
                ),
                __version__,
            )

        # _validate_wheel_member_parts rejects backslash Zip-Slip and .data/purelib/../../escape
        for bad_part in ("..\\escape", "pkg.data/purelib/../../escape"):
            with self.assertRaises(ValueError, msg=bad_part):
                brb._validate_wheel_member_parts(bad_part)

        # resolve_uv_python_spec (pinned patch version across all 4 PBS targets)
        self.assertRegex(brb.PINNED_PYTHON_VERSION, r"^3\.12\.\d+$")
        pv = brb.PINNED_PYTHON_VERSION
        for tgt, exp_spec in (
            ("windows-x64", f"cpython-{pv}-windows-x86_64"),
            ("macos-arm64", f"cpython-{pv}-macos-aarch64"),
            ("macos-x64", f"cpython-{pv}-macos-x86_64"),
            ("linux-x64", f"cpython-{pv}-linux-x86_64-gnu"),
        ):
            self.assertEqual(brb.resolve_uv_python_spec(tgt, "3.12"), exp_spec)
        self.assertEqual(brb.resolve_uv_python_spec("linux-x64", "3.13"), "3.13")
        with self.assertRaises(ValueError):
            brb.resolve_uv_python_spec("unknown-os", "3.12")

        # build_bundle raises FileNotFoundError when LICENSE/AGENTS.md/CLAUDE.md missing
        py313 = Path(self._tmp.name) / "py313_posix"
        (py313 / "bin").mkdir(parents=True)
        (py313 / "bin" / "python3.13").write_text("#!/bin/sh\n", encoding="utf-8")
        (py313 / "lib" / "python3.13" / "site-packages").mkdir(parents=True)
        out_missing = Path(self._tmp.name) / "out_missing"
        for missing_name in ("LICENSE", "AGENTS.md", "CLAUDE.md"):
            fake_repo = Path(self._tmp.name) / f"repo_no_{missing_name}"
            fake_repo.mkdir()
            for req_doc in ("LICENSE", "AGENTS.md", "CLAUDE.md"):
                if req_doc != missing_name:
                    (fake_repo / req_doc).write_text("ok\n", encoding="utf-8")
            with mock.patch.object(brb, "REPO_ROOT", fake_repo):
                with self.assertRaises(FileNotFoundError, msg=f"Missing {missing_name} must raise"):
                    brb.build_bundle(
                        target="linux-x64",
                        wheel_path=ok_whl,
                        python_dir=py313,
                        out_dir=out_missing,
                        version=__version__,
                    )

        # Mock python3.13-only runtime layout produces "Python 3.13" in README-PORTABLE.txt
        lin313_tgz = brb.build_bundle(
            target="linux-x64",
            wheel_path=ok_whl,
            python_dir=py313,
            out_dir=Path(self._tmp.name) / "out_313",
            version=__version__,
        )
        with tarfile.open(lin313_tgz, "r:gz") as tf:
            rm_member = tf.getmember(f"lefttosolve-fleet-v{__version__}-linux-x64/README-PORTABLE.txt")
            fh = tf.extractfile(rm_member)
            assert fh is not None
            self.assertIn("Python 3.13", fh.read().decode("utf-8"))

        # Windows LeftToSolve Fleet.cmd checks: pythonw.exe, no %PATH% expansion, no pause on --no-browser, USERPROFILE guard
        win_l_dir = Path(self._tmp.name) / "win_launcher_check"
        brb._write_portable_launchers(win_l_dir, "windows-x64", __version__)
        cmd_txt = (win_l_dir / "LeftToSolve Fleet.cmd").read_text(encoding="utf-8")
        self.assertIn("setlocal DisableDelayedExpansion", cmd_txt)
        self.assertIn("pythonw.exe", cmd_txt)
        self.assertNotIn("%PATH%", cmd_txt)
        self.assertRegex(cmd_txt, r"(?i)defined\s+USERPROFILE")
        self.assertIn("--no-browser", cmd_txt)
        self.assertRegex(cmd_txt, r"(?i)--no-browser.*:flag_noninteractive")
        self.assertIn('set "LTS_NO_PAUSE_FLAG=1"', cmd_txt)
        self.assertIn('set "LTS_USE_CONSOLE=1"', cmd_txt)
        self.assertIn(r"..\workspace\fleet.config.json", cmd_txt)

    def test_portable_runtime_detection_env_mcp_and_binary_probing(self) -> None:
        from lts_fleet.config import detect_portable_bin_dir, ensure_portable_path_in_env
        from lts_fleet.harnesses import dispatch as disp_mod
        from lts_fleet.harnesses import registry as reg_mod

        # 1) Portable layouts: Windows runtime/, Linux runtime/bin/, macOS .app inside bundle & standalone .app
        win_root = Path(self._tmp.name) / "p_win"
        (win_root / "runtime").mkdir(parents=True)
        (win_root / "runtime" / "python.exe").write_bytes(b"MZ")
        (win_root / "bin").mkdir(parents=True)
        (win_root / "bin" / "lts-fleet.cmd").write_text("@echo off\n", encoding="utf-8")

        lin_root = Path(self._tmp.name) / "p_lin"
        (lin_root / "runtime" / "bin").mkdir(parents=True)
        (lin_root / "runtime" / "bin" / "python3").write_text("#!/bin/sh\n", encoding="utf-8")
        (lin_root / "bin").mkdir(parents=True)
        (lin_root / "bin" / "lts-fleet").write_text("#!/bin/sh\n", encoding="utf-8")

        mac_root = Path(self._tmp.name) / "p_mac"
        mac_py = mac_root / "LeftToSolve Fleet.app" / "Contents" / "Resources" / "runtime" / "bin" / "python3"
        mac_py.parent.mkdir(parents=True)
        mac_py.write_text("#!/bin/sh\n", encoding="utf-8")
        (mac_root / "bin").mkdir(parents=True)
        (mac_root / "bin" / "lts-fleet").write_text("#!/bin/sh\n", encoding="utf-8")

        standalone_app = Path(self._tmp.name) / "Applications" / "LeftToSolve Fleet.app"
        sa_py = standalone_app / "Contents" / "Resources" / "runtime" / "bin" / "python3"
        sa_py.parent.mkdir(parents=True)
        sa_py.write_text("#!/bin/sh\n", encoding="utf-8")

        for py_path, exp_bin, forbidden_rt in (
            (win_root / "runtime" / "python.exe", win_root / "bin", win_root / "runtime"),
            (lin_root / "runtime" / "bin" / "python3", lin_root / "bin", lin_root / "runtime" / "bin"),
            (mac_py, mac_root / "bin", mac_py.parent),
        ):
            with mock.patch.object(sys, "executable", str(py_path)), \
                 mock.patch.dict(os.environ, {"PATH": "/usr/bin"}):
                self.assertEqual(Path(detect_portable_bin_dir()).resolve(), exp_bin.resolve())
                e_map = {"PATH": "/usr/bin"}
                self.assertEqual(Path(ensure_portable_path_in_env(e_map, include_runtime=False)).resolve(), exp_bin.resolve())
                self.assertEqual(Path(e_map["PATH"].split(os.pathsep)[0]).resolve(), exp_bin.resolve())
                w_env = disp_mod._build_worker_env({})
                w_parts = [os.path.normcase(str(Path(p).resolve())) for p in w_env["PATH"].split(os.pathsep) if p]
                self.assertEqual(w_parts[0], os.path.normcase(str(exp_bin.resolve())))
                self.assertNotIn(os.path.normcase(str(forbidden_rt.resolve())), w_parts)

        # Standalone /Applications/LeftToSolve Fleet.app without outer bin/ must NOT prepend runtime/bin
        with mock.patch.object(sys, "executable", str(sa_py)), \
             mock.patch.dict(os.environ, {"PATH": "/usr/bin"}):
            self.assertEqual(detect_portable_bin_dir(), "")
            w_env_sa = disp_mod._build_worker_env({})
            sa_parts = [os.path.normcase(str(Path(p).resolve())) for p in w_env_sa["PATH"].split(os.pathsep) if p]
            self.assertNotIn(os.path.normcase(str(sa_py.parent.resolve())), sa_parts)

        # Standalone /Applications/LeftToSolve Fleet.app WITH Contents/Resources/bin/lts-fleet shim
        sa_res_bin = standalone_app / "Contents" / "Resources" / "bin"
        sa_res_bin.mkdir(parents=True)
        (sa_res_bin / "lts-fleet").write_text("#!/bin/sh\n", encoding="utf-8")
        with mock.patch.object(sys, "executable", str(sa_py)), \
             mock.patch.dict(os.environ, {"PATH": os.pathsep.join([str(sa_py.parent), "/usr/bin"])}):
            self.assertEqual(Path(detect_portable_bin_dir()).resolve(), sa_res_bin.resolve())
            w_env_shim = disp_mod._build_worker_env({})
            shim_parts = [os.path.normcase(str(Path(p).resolve())) for p in w_env_shim["PATH"].split(os.pathsep) if p]
            self.assertEqual(shim_parts[0], os.path.normcase(str(sa_res_bin.resolve())))
            self.assertNotIn(os.path.normcase(str(sa_py.parent.resolve())), shim_parts)

        # Pre-existing runtime/ on parent PATH must be stripped inside _build_worker_env
        with mock.patch.object(sys, "executable", str(win_root / "runtime" / "python.exe")), \
             mock.patch.dict(os.environ, {"PATH": os.pathsep.join([str(win_root / "runtime"), "/usr/bin"])}):
            w_env_win = disp_mod._build_worker_env({})
            win_parts = [os.path.normcase(str(Path(p).resolve())) for p in w_env_win["PATH"].split(os.pathsep) if p]
            self.assertEqual(win_parts[0], os.path.normcase(str((win_root / "bin").resolve())))
            self.assertNotIn(os.path.normcase(str((win_root / "runtime").resolve())), win_parts)

        # 2) _resolve_lts_fleet_command / build_mcp_server_entry portable embedded Python isolation
        with mock.patch.object(sys, "executable", str(win_root / "runtime" / "python.exe")), \
             mock.patch("lts_fleet.harnesses.registry.shutil.which", return_value=str(win_root / "bin" / "lts-fleet.cmd")):
            cmd, args = reg_mod._resolve_lts_fleet_command(self.cfg)
            self.assertEqual(cmd, os.path.abspath(str(win_root / "runtime" / "python.exe")))
            self.assertEqual(args, ["-I", "-X", "utf8", "-m", "lts_fleet", "--config", str(self.cfg.config_path), "mcp"])
            entry = reg_mod.build_mcp_server_entry(self.cfg)
            self.assertEqual(entry["env"]["PYTHONNOUSERSITE"], "1")
            self.assertEqual(entry["env"]["PYTHONHOME"], "")
            self.assertEqual(entry["env"]["PYTHONPATH"], "")

        # 3) _resolve_first_binary probes ~/.volta/bin, ~/.nvm/versions/node/<highest>/bin, and %LOCALAPPDATA%\Volta\bin
        fake_home = Path(self._tmp.name) / "fake_home"
        volta_bin = (
            fake_home / "AppData" / "Local" / "Volta" / "bin"
            if sys.platform == "win32"
            else fake_home / ".volta" / "bin"
        )
        volta_bin.mkdir(parents=True)
        suffix = ".exe" if sys.platform == "win32" else ""
        volta_codex = volta_bin / f"codex{suffix}"
        volta_codex.write_text("#!/bin/sh\n", encoding="utf-8")
        if sys.platform != "win32":
            volta_codex.chmod(0o755)
        with mock.patch("lts_fleet.harnesses.registry.shutil.which", return_value=None), \
             mock.patch("lts_fleet.harnesses.registry._resolve_windowsapps_codex_binary", return_value=None), \
             mock.patch("lts_fleet.harnesses.registry.Path.home", return_value=fake_home), \
             mock.patch.dict(os.environ, {"PATH": "", "LOCALAPPDATA": str(fake_home / "AppData" / "Local")}):
            self.assertEqual(reg_mod._resolve_first_binary(("codex",)), str(volta_codex))

        nvm_home = Path(self._tmp.name) / "nvm_home"
        for ver in ("v9.0.0", "v22.0.0", "v18.19.0"):
            nb = nvm_home / ".nvm" / "versions" / "node" / ver / "bin"
            nb.mkdir(parents=True)
            cb = nb / "codex"
            cb.write_text("#!/bin/sh\n", encoding="utf-8")
            if sys.platform != "win32":
                cb.chmod(0o755)
        with mock.patch.object(sys, "platform", "linux"), \
             mock.patch("lts_fleet.harnesses.registry.shutil.which", return_value=None), \
             mock.patch("lts_fleet.harnesses.registry._resolve_windowsapps_codex_binary", return_value=None), \
             mock.patch("lts_fleet.harnesses.registry.Path.home", return_value=nvm_home), \
             mock.patch.dict(os.environ, {"PATH": "", "LOCALAPPDATA": str(nvm_home / "AppData" / "Local")}):
            picked = reg_mod._resolve_first_binary(("codex",))
            self.assertIsNotNone(picked)
            self.assertIn("v22.0.0", str(picked))

    def test_materialize_workspace_assets_manifest_upgrade_and_preserve(self) -> None:
        from lts_fleet.setup_init import _materialize_workspace_assets

        src_root = Path(self._tmp.name) / "asset_src"
        (src_root / "prompts").mkdir(parents=True)
        (src_root / "docs").mkdir(parents=True)
        (src_root / "extras" / "windows").mkdir(parents=True)
        (src_root / "prompts" / "SOLVER_PROMPT.md").write_text("# Solver v1\n", encoding="utf-8")
        (src_root / "docs" / "FLEET_SOP.md").write_text("# SOP v1\n", encoding="utf-8")
        (src_root / "extras" / "windows" / "local_orphan_guard.ps1").write_text("# guard v1\n", encoding="utf-8")

        manifest_p = self.cfg.paths.claims_dir / "asset_manifest.json"
        with mock.patch("lts_fleet.setup_init._resolve_bundled_asset_root", return_value=src_root):
            _materialize_workspace_assets(self.cfg)
            self.assertTrue(manifest_p.is_file())
            m1 = json.loads(manifest_p.read_text(encoding="utf-8"))
            self.assertTrue(any("FLEET_SOP.md" in k for k in json.dumps(m1).split('"') if "FLEET_SOP.md" in k))
            self.assertEqual((self.ws / "docs" / "FLEET_SOP.md").read_text(encoding="utf-8"), "# SOP v1\n")

            # Upgrade unmodified v1 -> v2
            (src_root / "docs" / "FLEET_SOP.md").write_text("# SOP v2\n", encoding="utf-8")
            _materialize_workspace_assets(self.cfg)
            self.assertEqual((self.ws / "docs" / "FLEET_SOP.md").read_text(encoding="utf-8"), "# SOP v2\n")

            # Customize locally, bump upstream -> preserved with warning
            (self.ws / "prompts" / "SOLVER_PROMPT.md").write_text("# Custom Local Solver\n", encoding="utf-8")
            (src_root / "prompts" / "SOLVER_PROMPT.md").write_text("# Solver v3\n", encoding="utf-8")
            err_buf = io.StringIO()
            out_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf), contextlib.redirect_stdout(out_buf):
                _materialize_workspace_assets(self.cfg)
            self.assertEqual((self.ws / "prompts" / "SOLVER_PROMPT.md").read_text(encoding="utf-8"), "# Custom Local Solver\n")
            self.assertIn("SOLVER_PROMPT.md", err_buf.getvalue() + out_buf.getvalue())

            # force_refresh=True overwrites customized file
            _materialize_workspace_assets(self.cfg, force_refresh=True)
            self.assertEqual((self.ws / "prompts" / "SOLVER_PROMPT.md").read_text(encoding="utf-8"), "# Solver v3\n")

            # OSError during write warns instead of raising
            (src_root / "docs" / "FLEET_SOP.md").write_text("# SOP v4\n", encoding="utf-8")
            err_os = io.StringIO()
            with mock.patch("lts_fleet.setup_init.atomic_write_bytes", side_effect=OSError("disk full")), \
                 contextlib.redirect_stderr(err_os):
                _materialize_workspace_assets(self.cfg)
            self.assertIn("disk full", err_os.getvalue())

    def test_web_index_has_no_hardcoded_version_or_helper_count(self) -> None:
        html_txt = (REPO_ROOT / "lts_fleet" / "web" / "index.html").read_text(encoding="utf-8")
        js_txt = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        self.assertIn('id="app-version">v—<', html_txt)
        self.assertNotIn(f"v{__version__}", html_txt)
        self.assertNotIn("3 quiet background helpers", html_txt)
        self.assertNotIn("3 quiet background helpers", js_txt)

    def test_tray_single_window_focus_dedupe_and_close_on_quit(self) -> None:
        from lts_fleet import gui_server

        # 1) Strict classification: only browser app windows are "app"; tabs are "tab"; IDE/explorer ignored
        self.assertEqual(gui_server._classify_ui_window("LeftToSolve Fleet", "Chrome_WidgetWin_1", "C:\\Program Files\\msedge.exe"), "app")
        self.assertEqual(gui_server._classify_ui_window("LeftToSolve Fleet — Session Required", "Chrome_WidgetWin_1", "chrome.exe"), "app")
        self.assertEqual(gui_server._classify_ui_window("LeftToSolve Fleet - Work - Microsoft Edge", "Chrome_WidgetWin_1", "msedge.exe"), "tab")
        self.assertEqual(gui_server._classify_ui_window("LeftToSolve Fleet — Mozilla Firefox", "MozillaWindowClass", "firefox.exe"), "tab")
        self.assertIsNone(gui_server._classify_ui_window("LeftToSolve Fleet", "Chrome_WidgetWin_1", "Antigravity.exe"))
        self.assertIsNone(gui_server._classify_ui_window("MyProject - Antigravity", "Chrome_WidgetWin_1", "Antigravity.exe"))
        self.assertIsNone(gui_server._classify_ui_window("C:\\ws\\FleetWorkspace - File Explorer", "CabinetWClass", "explorer.exe"))
        self.assertIsNone(gui_server._classify_ui_window("ordinarybob/lefttosolve-fleet — Mozilla Firefox", "MozillaWindowClass", "firefox.exe"))
        self.assertIsNone(gui_server._classify_ui_window("LeftToSolve Fleet", "OtherClass", "msedge.exe"))

        # 2) close_existing_ui_windows queries strictly include_tabs=False and posts WM_CLOSE only to app windows
        posted: list[tuple[int, int, int, int]] = []
        fake_user32 = mock.Mock()
        fake_user32.PostMessageW.side_effect = lambda h, m, w, l: (posted.append((h, m, w, l)) or True)
        enum_calls: list[bool] = []

        def _fake_enum(*, include_tabs: bool = False) -> list[dict[str, object]]:
            enum_calls.append(include_tabs)
            return [
                {"hwnd": 101, "kind": "app", "title": "LeftToSolve Fleet"},
                {"hwnd": 202, "kind": "app", "title": "LeftToSolve Fleet"},
            ]

        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(gui_server, "_get_win32_window_apis", return_value=(fake_user32, mock.Mock())),
            mock.patch.object(gui_server, "_enum_ui_windows", side_effect=_fake_enum),
        ):
            self.assertEqual(gui_server.close_existing_ui_windows(), 2)
        self.assertEqual(enum_calls, [False])
        self.assertEqual(posted, [(101, 0x0010, 0, 0), (202, 0x0010, 0, 0)])

        # 3) run_gui_server tray callbacks focus existing window, dedupe rapid clicks within grace window,
        #    and close app windows on tray quit
        captured: dict[str, object] = {}

        class _FakeTray:
            def start(self) -> bool:
                return True

            def stop(self) -> None:
                pass

        def _fake_create_tray(svc: object, **kwargs: object) -> _FakeTray:
            captured.update(kwargs)
            return _FakeTray()

        launch_calls: list[str] = []
        close_calls: list[int] = []
        focus_results: list[bool] = [True, False, False, True]

        def _fake_focus(*, include_tabs: bool = True) -> bool:
            return focus_results.pop(0) if focus_results else False

        def _fake_launch(url: str, **kwargs: object) -> tuple[bool, str, None]:
            launch_calls.append(url)
            return True, "mock-app", None

        tmp_inst_dir = Path(self._tmp.name) / "gui_inst"
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.dict(os.environ, {"LTS_GUI_INSTANCE_DIR": str(tmp_inst_dir), "LOCALAPPDATA": str(tmp_inst_dir)}),
            mock.patch.object(gui_server, "create_tray_controller", side_effect=_fake_create_tray),
            mock.patch.object(gui_server, "focus_existing_ui_window", side_effect=_fake_focus),
            mock.patch.object(gui_server, "launch_ui_window", side_effect=_fake_launch),
            mock.patch.object(gui_server, "close_existing_ui_windows", side_effect=lambda: (close_calls.append(1) or 1)),
            mock.patch.object(gui_server, "_REOPEN_LAUNCH_GRACE_SEC", 0.5),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            t = threading.Thread(
                target=gui_server.run_gui_server,
                kwargs={
                    "config_path": self.cfg_path,
                    "host": "127.0.0.1",
                    "port": 0,
                    "open_browser": False,
                    "allow_multiple": False,
                    "reuse_existing": False,
                    "enable_tray": True,
                },
                daemon=True,
            )
            t.start()
            deadline = time.monotonic() + 5.0
            while "on_open_ui" not in captured and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertIn("on_open_ui", captured)
            on_open_ui = captured["on_open_ui"]
            on_quit_gui = captured["on_quit_gui"]

            # First click: window already exists -> focus without launching
            on_open_ui()
            self.assertEqual(len(launch_calls), 0)

            # Second click: no window exists -> launches once
            on_open_ui()
            self.assertEqual(len(launch_calls), 1)

            # Rapid third click inside grace window: polls focus instead of launching duplicate
            on_open_ui()
            self.assertEqual(len(launch_calls), 1)

            # Quit from tray -> closes app window(s) and shuts server down cleanly
            on_quit_gui()
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())
            self.assertEqual(len(close_calls), 1)

        # 4) Instance reuse focuses existing window when running instance reports live UI/tray
        with (
            mock.patch.object(
                gui_server,
                "_probe_existing_instance_info",
                return_value=("http://127.0.0.1:41234", "http://127.0.0.1:41234/#bootstrap=abc", True),
            ),
            mock.patch.object(gui_server, "focus_existing_ui_window", return_value=True) as m_focus,
            mock.patch.object(gui_server, "launch_ui_window") as m_launch,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = gui_server.run_gui_server(
                config_path=self.cfg_path,
                host="127.0.0.1",
                port=0,
                open_browser=True,
                reuse_existing=True,
                enable_tray=False,
            )
        self.assertEqual(rc, 0)
        m_focus.assert_called_once_with(include_tabs=True)
        m_launch.assert_not_called()

        # 5) /api/health reports ui_active and shutting_down; /api/overview reports shutting_down
        srv, client, tok = self._start_server()
        st_h1, _, raw_h1 = client.request("GET", "/api/health")
        self.assertEqual(st_h1, 200)
        h1 = json.loads(raw_h1)
        self.assertIs(h1["ui_active"], False)
        self.assertIs(h1["shutting_down"], False)

        st_ov, _, raw_ov = client.request("GET", "/api/overview?window_minutes=20", headers={"X-LTS-Token": tok})
        self.assertEqual(st_ov, 200)
        ov = json.loads(raw_ov)
        self.assertIs(ov["shutting_down"], False)

        st_h2, _, raw_h2 = client.request("GET", "/api/health")
        self.assertEqual(st_h2, 200)
        self.assertIs(json.loads(raw_h2)["ui_active"], True)

        # 6) POST /api/shutdown closes standalone app window synchronously once (both tray and non-tray managed runs)
        orig_create_srv = gui_server.create_gui_server
        for use_tray, open_browser in ((True, False), (False, True)):
            srv_box: list[gui_server.FleetGuiServer] = []
            sync_close_events: list[str] = []

            def _wrap_create(*args: object, **kwargs: object) -> gui_server.FleetGuiServer:
                s = orig_create_srv(*args, **kwargs)
                srv_box.append(s)
                return s

            def _fake_create_tray2(service: object, **kwargs: object) -> object:
                class _Tray2:
                    def start(self) -> bool:
                        return True
                    def stop(self) -> None:
                        return None
                return _Tray2()

            launched_ev = threading.Event()
            with (
                mock.patch.object(sys, "platform", "win32"),
                mock.patch.dict(os.environ, {"LTS_GUI_INSTANCE_DIR": str(tmp_inst_dir), "LOCALAPPDATA": str(tmp_inst_dir)}),
                mock.patch.object(gui_server, "create_gui_server", side_effect=_wrap_create),
                mock.patch.object(gui_server, "create_tray_controller", side_effect=_fake_create_tray2),
                mock.patch.object(
                    gui_server,
                    "launch_ui_window",
                    side_effect=lambda *a, **kw: (launched_ev.set(), (True, "mock-app", None))[1],
                ),
                mock.patch.object(
                    gui_server,
                    "close_existing_ui_windows",
                    side_effect=lambda: (sync_close_events.append("closed") or 1),
                ),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                t2 = threading.Thread(
                    target=gui_server.run_gui_server,
                    kwargs={
                        "config_path": self.cfg_path,
                        "host": "127.0.0.1",
                        "port": 0,
                        "open_browser": open_browser,
                        "allow_multiple": False,
                        "reuse_existing": False,
                        "enable_tray": use_tray,
                    },
                    daemon=True,
                )
                t2.start()
                dl = time.monotonic() + 5.0
                while (not srv_box or not srv_box[0]._serving_event.is_set()) and time.monotonic() < dl:
                    time.sleep(0.02)
                self.assertEqual(len(srv_box), 1)
                msrv = srv_box[0]
                if use_tray:
                    dl_tray = time.monotonic() + 2.0
                    while not getattr(msrv, "tray_active", False) and time.monotonic() < dl_tray:
                        time.sleep(0.01)
                if open_browser:
                    self.assertTrue(
                        launched_ev.wait(timeout=3.0),
                        "Expected startup _open_browser_bg launch to complete before shutdown",
                    )
                c2 = http.client.HTTPConnection("127.0.0.1", msrv.bound_port, timeout=5.0)
                try:
                    c2.request(
                        "POST",
                        "/api/shutdown",
                        body=b"{}",
                        headers={"X-LTS-Token": msrv.auth_token, "Content-Type": "application/json"},
                    )
                    r2 = c2.getresponse()
                    self.assertEqual(r2.status, 200)
                    r2.read()
                finally:
                    c2.close()
                t2.join(timeout=5.0)
                self.assertFalse(t2.is_alive())
                expected_closes = ["closed", "closed"] if open_browser else ["closed"]
                self.assertEqual(sync_close_events, expected_closes)

    def test_duplicate_window_guards_startup_cleanup_and_reuse_grace(self) -> None:
        from lts_fleet import gui_server

        # 1) Redirect launch page title is recognized for both standalone app and tab windows
        self.assertEqual(
            gui_server._classify_ui_window("Opening LeftToSolve Fleet", "Chrome_WidgetWin_1", "msedge.exe"),
            "app",
        )
        self.assertEqual(
            gui_server._classify_ui_window(
                "Opening LeftToSolve Fleet - Microsoft Edge",
                "Chrome_WidgetWin_1",
                "msedge.exe",
            ),
            "tab",
        )

        inst_dir = Path(self._tmp.name) / "ui_inst_dedupe"
        inst_dir.mkdir(parents=True, exist_ok=True)
        orig_create_srv = gui_server.create_gui_server

        # 2) Fresh single-instance startup closes orphaned app windows BEFORE launching only when
        #    no other workspace has a live GUI instance.
        for other_live in (False, True):
            events: list[str] = []
            launch_done = threading.Event()
            srv_box: list[gui_server.FleetGuiServer] = []

            def _wrap_create(*args: object, **kwargs: object) -> gui_server.FleetGuiServer:
                s = orig_create_srv(*args, **kwargs)
                srv_box.append(s)
                return s

            def _fake_close() -> int:
                events.append("close")
                return 1

            def _fake_launch(url: str, **kwargs: object) -> tuple[bool, str, None]:
                events.append("launch")
                launch_done.set()
                return True, "mock-app", None

            with (
                mock.patch.object(gui_server, "_instance_dir", return_value=inst_dir),
                mock.patch.object(
                    gui_server,
                    "_probe_existing_instance_info",
                    return_value=(None, None, False),
                ),
                mock.patch.object(gui_server, "_has_other_live_gui_instance", return_value=other_live),
                mock.patch.object(gui_server, "create_gui_server", side_effect=_wrap_create),
                mock.patch.object(gui_server, "close_existing_ui_windows", side_effect=_fake_close),
                mock.patch.object(gui_server, "launch_ui_window", side_effect=_fake_launch),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                t = threading.Thread(
                    target=gui_server.run_gui_server,
                    kwargs={
                        "config_path": self.cfg_path,
                        "host": "127.0.0.1",
                        "port": 0,
                        "open_browser": True,
                        "allow_multiple": False,
                        "enable_tray": False,
                    },
                    daemon=True,
                )
                t.start()
                self.assertTrue(launch_done.wait(timeout=5.0))
                dl = time.monotonic() + 5.0
                while not srv_box and time.monotonic() < dl:
                    time.sleep(0.01)
                self.assertEqual(len(srv_box), 1)
                if other_live:
                    self.assertEqual(events[0], "launch")
                else:
                    self.assertEqual(events[:2], ["close", "launch"])
                srv_box[0].stop_event.set()
                srv_box[0].request_shutdown()
                t.join(timeout=5.0)
                self.assertFalse(t.is_alive())

        # 3) Managed GUI server with tray_active=False and stale ui_active (throttled tab >30s)
        #    still reports has_live_ui=True and focuses without launching a duplicate window.
        srv, _client, _tok = self._start_server()
        srv._ui_window_managed = True
        srv.tray_active = False
        srv._last_ui_activity_ts = 0.0
        with mock.patch.object(gui_server, "_instance_dir", return_value=inst_dir):
            rec_path = gui_server._write_instance_record(self.ws, srv)
            self.assertIsNotNone(rec_path)
            base_url, relaunch_url, has_live_ui = gui_server._probe_existing_instance_info(self.ws)
            self.assertEqual(base_url, srv.base_url)
            self.assertTrue(relaunch_url)
            self.assertTrue(has_live_ui)
            with (
                mock.patch.object(gui_server, "focus_existing_ui_window", return_value=True) as m_focus,
                mock.patch.object(gui_server, "launch_ui_window") as m_launch,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = gui_server.run_gui_server(
                    config_path=self.cfg_path,
                    host="127.0.0.1",
                    port=0,
                    open_browser=True,
                    reuse_existing=True,
                    enable_tray=False,
                )
            self.assertEqual(rc, 0)
            m_focus.assert_called_once_with(include_tabs=True)
            m_launch.assert_not_called()

            # 4) Rapid double-launch during active ui_launching grace polls focus and avoids duplicate launch.
            srv.mark_ui_launch(True)
            focus_seq = [False, True]

            def _focus_poll(*, include_tabs: bool = True) -> bool:
                return focus_seq.pop(0) if focus_seq else False

            with (
                mock.patch.object(gui_server, "focus_existing_ui_window", side_effect=_focus_poll),
                mock.patch.object(gui_server, "launch_ui_window") as m_launch2,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc2 = gui_server.run_gui_server(
                    config_path=self.cfg_path,
                    host="127.0.0.1",
                    port=0,
                    open_browser=True,
                    reuse_existing=True,
                    enable_tray=False,
                )
            self.assertEqual(rc2, 0)
            self.assertEqual(focus_seq, [])
            m_launch2.assert_not_called()
            gui_server._remove_instance_record(rec_path, srv.relaunch_secret)

    def test_codex_cli_log_parses_mcp_web_search_and_strips_pwsh_preamble(self) -> None:
        from lts_fleet import transcript_feed as tf

        sample = "\n".join(
            [
                "=== lts-fleet pool start @ 2026-12-30T15:00:00Z | cwd=C:\\ws ===",
                "codex",
                "Checking repo state now.",
                "mcp: codex_apps/github.fetch_file started",
                "mcp: codex_apps/github.fetch_file started",
                "mcp: codex_apps/github.fetch_file (completed)",
                "mcp: codex_apps/github.fetch_file (completed)",
                "web search: ",
                'web search: "Erdos Problem 243" rational sum',
                "exec",
                '"C:\\Program Files\\PowerShell\\7\\pwsh.exe" -Command \'[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); python scratch/check.py\' in C:\\ws\\workers\\solver-a',
                " succeeded in 412ms:",
                "mcp: should_stay_in_output started",
                "hook: PostToolUse",
                "hook: PostToolUse Completed",
            ]
        )
        entries, _meta = tf.parse_cli_session_log(sample, harness="codex", is_running=True)
        # No mcp: or web search: lines leaked into assistant prose
        assistant_bodies = "\n".join(e["body"] for e in entries if e["kind"] == "assistant")
        self.assertIn("Checking repo state now.", assistant_bodies)
        self.assertNotIn("mcp:", assistant_bodies)
        self.assertNotIn("web search:", assistant_bodies)

        # Consecutive github.fetch_file completed calls fold with ×2 and ok status
        mcp_entries = [e for e in entries if e["kind"] == "tool" and e["title"].startswith("MCP: ")]
        self.assertEqual(len(mcp_entries), 1)
        self.assertEqual(mcp_entries[0]["title"], "MCP: github.fetch_file")
        self.assertEqual(mcp_entries[0]["status"], "ok")
        self.assertIn("×2", mcp_entries[0]["meta"])

        # Non-empty web search becomes tool entry; blank one is skipped
        ws_entries = [e for e in entries if e["kind"] == "tool" and e["title"].startswith("Web search:")]
        self.assertEqual(len(ws_entries), 1)
        self.assertIn("Erdos Problem 243", ws_entries[0]["title"])

        # Exec command strips pwsh preamble and trailing ` in C:\ws\...` cwd suffix, keeps literal stdout
        exec_entries = [e for e in entries if e["kind"] == "tool" and "check.py" in e["title"]]
        self.assertEqual(len(exec_entries), 1)
        self.assertEqual(exec_entries[0]["title"], "python scratch/check.py")
        self.assertIn("mcp: should_stay_in_output started", exec_entries[0]["output"])

    def test_mandatory_release_harvest_gate_and_receipt_validation(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("release_harvest", REPO_ROOT / "scripts" / "release_harvest.py")
        assert spec is not None and spec.loader is not None
        rh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rh)

        # 1) release.yml and build_release_bundle.py enforce mandatory harvest check
        wf_text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("release_harvest.py", wf_text)
        self.assertIn("--verify", wf_text)
        brb_text = (REPO_ROOT / "scripts" / "build_release_bundle.py").read_text(encoding="utf-8")
        self.assertIn("verify_release_harvest", brb_text)
        self.assertIn("--skip-harvest-check", brb_text)

        # 2) Mandatory full-repo privacy scan & pack_pin.json pass on the real repo, and v0.4.5 receipt passes
        real_scan = rh.scan_repo_privacy(REPO_ROOT)
        self.assertTrue(real_scan["passed"], real_scan["findings"])
        self.assertGreaterEqual(real_scan["files_scanned"], 50)
        self.assertEqual(rh.verify_release_harvest(REPO_ROOT, __version__), [])
        self.assertEqual(rh.verify_release_harvest(REPO_ROOT, "0.4.5"), [])
        self.assertEqual(rh.verify_release_harvest(REPO_ROOT, "0.5.0", require_receipt=True), [])
        self.assertEqual(rh.verify_pack_pin(REPO_ROOT), [])
        self.assertEqual(rh.verify_agents_docs_freshness(REPO_ROOT), [])

        stale_repo = Path(self._tmp.name) / "rh_stale_agents"
        (stale_repo / "prompts").mkdir(parents=True)
        (stale_repo / "prompts" / "AGENT_INSTRUCTIONS.md").write_text(
            "Consult docs/LEAN4_PATTERNS.md (26 patterns)\n",
            encoding="utf-8",
        )
        stale_errs = rh.verify_agents_docs_freshness(stale_repo)
        self.assertTrue(any("26 patterns" in e for e in stale_errs), stale_errs)
        self.assertTrue(any("fleet_overseer_strategy_set" in e for e in stale_errs), stale_errs)

        # 3) Core releases without a receipt pass when privacy + pack_pin.json pass; --require-receipt enforces receipt
        self.assertEqual(rh.verify_release_harvest(REPO_ROOT, "9.9.9"), [])
        missing_errs = rh.verify_release_harvest(REPO_ROOT, "9.9.9", require_receipt=True)
        self.assertTrue(any("Missing mandatory harvest receipt" in e for e in missing_errs), missing_errs)

        # 4) Synthetic repo: leak scan + missing required source + failed privacy_scan fail; clean round-trip passes
        fake_repo = Path(self._tmp.name) / "rh_repo"
        fake_ws = Path(self._tmp.name) / "rh_ws"
        (fake_repo / "docs").mkdir(parents=True)
        (fake_repo / "prompts").mkdir(parents=True)
        (fake_repo / "rules").mkdir(parents=True)
        (fake_ws / "docs").mkdir(parents=True)
        (fake_ws / "claims").mkdir(parents=True)
        (fake_ws / "extras" / "windows").mkdir(parents=True)
        (fake_ws / "plugins").mkdir(parents=True)
        (fake_ws / "plugins" / "lts_myprivsched.py").write_text("# custom plugin\n", encoding="utf-8")
        (fake_repo / "AGENTS.md").write_text(
            "# Agents\nCargo Pack (`cargo-pack`), `strategy.json`, `release_harvest.py`, "
            "`--host 127.0.0.1 --port 8790`, `LTS_WORKER_TOKEN`.\n",
            encoding="utf-8",
        )
        (fake_repo / "CLAUDE.md").write_text("# Claude\nSee AGENTS.md.\n", encoding="utf-8")
        (fake_repo / "prompts" / "AGENT_INSTRUCTIONS.md").write_text(
            "# Instructions\nUse `fleet_overseer_strategy_set`.\n",
            encoding="utf-8",
        )
        (fake_repo / "docs" / "LEAN4_PATTERNS.md").write_text("# Patterns\n", encoding="utf-8")
        (fake_repo / "docs" / "FLEET_SOP.md").write_text("# SOP\n", encoding="utf-8")
        fc_bytes = b'{"schema_version": 1, "clusters": []}\n'
        dp_bytes = b'{"schema_version": 1, "priors": {}}\n'
        (fake_repo / "rules" / "failure_clusters.json").write_bytes(fc_bytes)
        (fake_repo / "rules" / "discovery_priors.json").write_bytes(dp_bytes)
        (fake_repo / "pack_pin.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "repo": "ordinarybob/lefttosolve-fleet-pack",
                    "pack_version": "0.1.0",
                    "ref": "v0.1.0",
                    "manifest_sha256": "0" * 64,
                    "files": {
                        "knowledge/LEAN4_PATTERNS.md": hashlib.sha256(b"# Patterns\n").hexdigest(),
                        "knowledge/FLEET_SOP.md": hashlib.sha256(b"# SOP\n").hexdigest(),
                        "rules/failure_clusters.json": hashlib.sha256(fc_bytes).hexdigest(),
                        "rules/discovery_priors.json": hashlib.sha256(dp_bytes).hexdigest(),
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (fake_ws / "docs" / "LEAN4_PATTERNS.md").write_text("# Patterns\n\n## New Pattern\n", encoding="utf-8")
        (fake_ws / "claims" / "systematization_ledger.jsonl").write_text(
            json.dumps({"type": "harvest", "pattern": "P1"}) + "\n",
            encoding="utf-8",
        )
        (fake_ws / "extras" / "windows" / "helper.py").write_text("# helper\n", encoding="utf-8")

        summary = rh.collect_workspace_harvest(fake_repo, fake_ws, since_tag="v0.4.4")
        receipt = rh.write_harvest_receipt(
            fake_repo,
            version="0.4.6",
            since_tag="v0.4.5",
            summary=summary,
            absorbed=["docs/LEAN4_PATTERNS.md: Absorbed P1"],
            deferred=["extras/windows/helper.py: Workspace-only"],
        )
        self.assertTrue(receipt.is_file())
        self.assertEqual(rh.verify_release_harvest(fake_repo, "0.4.6"), [])

        bad_data = json.loads(receipt.read_text(encoding="utf-8"))
        bad_data["sources_checked"].pop("reap")
        bad_data["sources_checked"]["privacy_scan"] = {"files_scanned": 0, "passed": False}
        bad_data["absorbed"].append(
            "leaked ../" + "workers/solver-a/foo.lean and C:\\" + "Users\\bob\\x"
        )
        receipt.write_text(json.dumps(bad_data), encoding="utf-8")
        bad_errs = rh.verify_release_harvest(fake_repo, "0.4.6")
        self.assertTrue(any("reap" in e for e in bad_errs), bad_errs)
        self.assertTrue(any("privacy_scan" in e for e in bad_errs), bad_errs)
        self.assertTrue(any("workspace_worker_rel_link" in e for e in bad_errs), bad_errs)
        self.assertTrue(any("windows_users_path" in e for e in bad_errs), bad_errs)
        self.assertTrue(any("windows_abs_path" in e for e in bad_errs), bad_errs)

        # Drift in pinned doc fails verify_release_harvest even without --require-receipt
        (fake_repo / "docs" / "LEAN4_PATTERNS.md").write_text("# Drifted\n", encoding="utf-8")
        drift_errs = rh.verify_release_harvest(fake_repo, "9.9.9")
        self.assertTrue(any("sha256 mismatch" in e for e in drift_errs), drift_errs)
        (fake_repo / "docs" / "LEAN4_PATTERNS.md").write_text("# Patterns\n", encoding="utf-8")

        # 5) Dynamic runtime terms catch private LAN IP, custom plugin stem, and local denylist entries
        deny_file = Path(self._tmp.name) / "deny.txt"
        deny_file.write_text("# local terms\nSecretLabHost\n", encoding="utf-8")
        leak_note = fake_repo / "docs" / "note.md"
        leak_note.write_text("ip=192." + "168.1.50 host=SecretLabHost plugin=myprivsched\n", encoding="utf-8")
        extra_pats = rh.derive_runtime_privacy_terms(fake_ws, deny_file, repo_root=fake_repo)
        leak_scan = rh.scan_repo_privacy(fake_repo, extra_patterns=extra_pats)
        self.assertFalse(leak_scan["passed"])
        joined = "\n".join(leak_scan["findings"])
        self.assertIn("private_lan_ip", joined)
        self.assertIn("workspace_plugin_name", joined)
        self.assertIn("local_denylist", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
