"""Unit and lifecycle tests for the dual-role shared loopback HTTP MCP server."""
from __future__ import annotations

import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from lts_fleet.config import FleetConfig
from lts_fleet.daemon_ctl import (
    classify_daemon_record_name,
    daemon_status,
    down_fleet,
    ensure_shared_mcp_daemon,
    expected_daemons,
    mcp_endpoint_path,
    read_live_shared_mcp_endpoint,
)
from lts_fleet.harnesses.dispatch import (
    _ensure_claude_fleet_mcp,
    build_overseer_launch_bundle,
    build_worker_launch_bundle,
)
from lts_fleet.harnesses.registry import CLAUDE_WORKSPACE_DENY_RULES, MCP_SERVER_NAME
from lts_fleet.mcp_server import FleetMcpHttpServer
from lts_fleet.resources import terminate_process_tree


def _make_cfg(root: Path) -> FleetConfig:
    cfg = FleetConfig(
        {
            "schema_version": 2,
            "workspace": str(root),
            "github_handle": "tester",
            "pools": [
                {
                    "name": "codex-pool",
                    "harness": "codex",
                    "workers": 1,
                    "worker_names": ["solver-a"],
                    "model": "default",
                    "tier": "any",
                },
                {
                    "name": "claude-pool",
                    "harness": "claude-code",
                    "workers": 1,
                    "worker_names": ["solver-b"],
                    "model": "default",
                    "tier": "any",
                },
            ],
        },
        root / "fleet.config.json",
    )
    cfg.paths.ensure_runtime_dirs()
    cfg.save()
    return cfg


def _http_req(
    port: int,
    method: str,
    path: str,
    *,
    body: dict | None = None,
    token: str | None = None,
) -> tuple[int, dict[str, str], str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        headers: dict[str, str] = {}
        payload: bytes | None = None
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, raw
    finally:
        conn.close()


class TestSharedMcpHttp(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
        self.cfg = _make_cfg(self.ws)

    def tearDown(self) -> None:
        try:
            down_fleet(self.cfg, timeout_sec=3.0)
        except Exception:
            pass
        self._tmp.cleanup()

    def test_dual_role_http_isolation_routes_and_methods(self) -> None:
        with self.assertRaises(ValueError):
            FleetMcpHttpServer(
                ("127.0.0.1", 0),
                self.cfg,
                shared_roles=True,
                solver_token="same",
                overseer_token="same",
            )

        srv = FleetMcpHttpServer(("127.0.0.1", 0), self.cfg, shared_roles=True)
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()

        def _cleanup() -> None:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3.0)

        self.addCleanup(_cleanup)

        self.assertNotEqual(srv.solver_token, srv.overseer_token)
        self.assertEqual(srv.auth_token, "")

        # /health reports shared_roles=True and pid, never tokens
        st, _hdrs, raw = _http_req(srv.bound_port, "GET", "/health")
        self.assertEqual(st, 200)
        health = json.loads(raw)
        self.assertTrue(health["ok"])
        self.assertTrue(health["shared_roles"])
        self.assertEqual(health["pid"], os.getpid())
        self.assertNotIn(srv.solver_token, raw)
        self.assertNotIn(srv.overseer_token, raw)

        # /mcp is disabled in shared_roles mode
        st, _hdrs, _raw = _http_req(
            srv.bound_port,
            "POST",
            "/mcp",
            body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            token=srv.solver_token,
        )
        self.assertEqual(st, 404)

        # GET on role routes returns 405 with Allow: POST
        for route in ("/mcp/solver", "/mcp/overseer"):
            st, hdrs, _raw = _http_req(srv.bound_port, "GET", route)
            self.assertEqual(st, 405)
            self.assertEqual(hdrs.get("allow"), "POST")

        # Cross-token rejection (401)
        st, _hdrs, _raw = _http_req(
            srv.bound_port,
            "POST",
            "/mcp/solver",
            body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            token=srv.overseer_token,
        )
        self.assertEqual(st, 401)
        st, _hdrs, _raw = _http_req(
            srv.bound_port,
            "POST",
            "/mcp/overseer",
            body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            token=srv.solver_token,
        )
        self.assertEqual(st, 401)

        # Solver endpoint exposes only solver tools
        st, _hdrs, raw = _http_req(
            srv.bound_port,
            "POST",
            "/mcp/solver",
            body={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            token=srv.solver_token,
        )
        self.assertEqual(st, 200)
        solver_tools = {t["name"] for t in json.loads(raw)["result"]["tools"]}
        self.assertIn("fleet_claim", solver_tools)
        self.assertNotIn("fleet_overseer_post_advisory", solver_tools)

        # Overseer endpoint exposes full overseer tools
        st, _hdrs, raw = _http_req(
            srv.bound_port,
            "POST",
            "/mcp/overseer",
            body={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            token=srv.overseer_token,
        )
        self.assertEqual(st, 200)
        ov_tools = {t["name"] for t in json.loads(raw)["result"]["tools"]}
        self.assertIn("fleet_overseer_post_advisory", ov_tools)

        # Notification returns 202
        st, _hdrs, _raw = _http_req(
            srv.bound_port,
            "POST",
            "/mcp/solver",
            body={"jsonrpc": "2.0", "method": "notifications/initialized"},
            token=srv.solver_token,
        )
        self.assertEqual(st, 202)

        # DELETE checks auth and returns 204
        st, _hdrs, _raw = _http_req(srv.bound_port, "DELETE", "/mcp/solver", token=srv.overseer_token)
        self.assertEqual(st, 401)
        st, _hdrs, _raw = _http_req(srv.bound_port, "DELETE", "/mcp/solver", token=srv.solver_token)
        self.assertEqual(st, 204)

    def test_daemon_classification_and_expected_daemons_compatibility(self) -> None:
        self.assertEqual(classify_daemon_record_name("mcp"), ("core", "mcp"))
        self.assertIsNone(classify_daemon_record_name("mcp_endpoint"))
        self.assertEqual([sp.name for sp in expected_daemons(self.cfg)], ["refresher", "submitter", "hygiene"])
        mcp_specs = expected_daemons(self.cfg, only="mcp")
        self.assertEqual([sp.name for sp in mcp_specs], ["mcp"])
        self.assertIn("--shared-roles", mcp_specs[0].cmd)
        self.assertIn("Read(**/claims/daemons/mcp_endpoint.json)", CLAUDE_WORKSPACE_DENY_RULES)
        self.assertIn("Edit(**/claims/daemons/mcp_endpoint.json)", CLAUDE_WORKSPACE_DENY_RULES)
        self.assertIn("Read(**/claims/.mcp_fleet_*.json)", CLAUDE_WORKSPACE_DENY_RULES)
        self.assertIn("Edit(**/claims/.mcp_fleet_*.json)", CLAUDE_WORKSPACE_DENY_RULES)

    def test_daemon_lifecycle_dispatch_configs_crash_resume_and_stdio_fallback(self) -> None:
        ep1 = ensure_shared_mcp_daemon(self.cfg, startup_wait_sec=10.0)
        self.assertIsNotNone(ep1, "Expected shared MCP HTTP daemon to start")
        assert ep1 is not None
        self.assertEqual(read_live_shared_mcp_endpoint(self.cfg, probe_health=True)["pid"], ep1["pid"])

        # daemon_status(only="all") must treat the live on-demand shared mcp daemon as configured
        # without inflating expected_count/running_count for core daemons.
        st_all = daemon_status(self.cfg)
        by_name = {d["name"]: d for d in st_all["daemons"]}
        self.assertIn("mcp", by_name)
        self.assertTrue(by_name["mcp"]["running"])
        self.assertTrue(by_name["mcp"]["configured"])
        self.assertTrue(by_name["mcp"].get("on_demand"))
        self.assertEqual(st_all["expected_count"], 3)
        self.assertEqual(st_all["running_count"], 0)
        self.assertEqual(st_all["running_total"], 1)

        st_mcp = daemon_status(self.cfg, only="mcp")
        self.assertEqual(st_mcp["expected_count"], 1)
        self.assertEqual(st_mcp["running_count"], 1)
        self.assertTrue(st_mcp["daemons"][0]["configured"])
        self.assertNotIn("on_demand", st_mcp["daemons"][0])

        # Idempotent second call keeps same PID & port
        ep2 = ensure_shared_mcp_daemon(self.cfg, startup_wait_sec=5.0)
        assert ep2 is not None
        self.assertEqual(ep2["pid"], ep1["pid"])
        self.assertEqual(ep2["port"], ep1["port"])

        # Codex solver & overseer bundles use shared HTTP endpoint and pass token via env (never argv)
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="codex.exe"):
            sb = build_worker_launch_bundle(self.cfg, "solver-a")
            self.assertEqual(sb["env"].get("LTS_MCP_TOKEN"), ep1["solver_token"])
            cmd_s = " ".join(sb["command"])
            self.assertIn(f"mcp_servers.{MCP_SERVER_NAME}.enabled=false", cmd_s)
            self.assertIn(f"mcp_servers.{MCP_SERVER_NAME}-shared=", cmd_s)
            self.assertIn(ep1["solver_url"], cmd_s)
            self.assertNotIn(ep1["solver_token"], cmd_s)

            ob = build_overseer_launch_bundle(self.cfg, "codex")
            self.assertEqual(ob["env"].get("LTS_MCP_TOKEN"), ep1["overseer_token"])
            cmd_o = " ".join(ob["command"])
            self.assertIn(ep1["overseer_url"], cmd_o)
            self.assertNotIn(ep1["overseer_token"], cmd_o)

        # Claude fleet MCP configs use HTTP transport with role-specific URL & bearer token
        cl_s = _ensure_claude_fleet_mcp(self.cfg, role="solver")
        cl_o = _ensure_claude_fleet_mcp(self.cfg, role="overseer")
        assert cl_s is not None and cl_o is not None
        cfg_s = json.loads(cl_s.read_text(encoding="utf-8"))["mcpServers"][MCP_SERVER_NAME]
        cfg_o = json.loads(cl_o.read_text(encoding="utf-8"))["mcpServers"][MCP_SERVER_NAME]
        self.assertEqual(cfg_s["type"], "http")
        self.assertEqual(cfg_s["url"], ep1["solver_url"])
        self.assertEqual(cfg_s["headers"]["Authorization"], f"Bearer {ep1['solver_token']}")
        self.assertEqual(cfg_o["type"], "http")
        self.assertEqual(cfg_o["url"], ep1["overseer_url"])
        self.assertEqual(cfg_o["headers"]["Authorization"], f"Bearer {ep1['overseer_token']}")

        # Crash-resume: kill daemon abruptly (leaving mcp_endpoint.json) and verify port/token reuse
        ep_file = mcp_endpoint_path(self.cfg)
        saved_ep_text = ep_file.read_text(encoding="utf-8")
        terminate_process_tree(int(ep1["pid"]), expected_start_id=str(ep1.get("proc_start") or ""), grace_sec=0.0)
        for _ in range(40):
            if read_live_shared_mcp_endpoint(self.cfg, probe_health=False) is None:
                break
            time.sleep(0.05)
        ep_file.write_text(saved_ep_text, encoding="utf-8")

        ep3 = ensure_shared_mcp_daemon(self.cfg, startup_wait_sec=10.0)
        self.assertIsNotNone(ep3, "Expected shared MCP HTTP daemon to restart after crash")
        assert ep3 is not None
        self.assertNotEqual(ep3["pid"], ep1["pid"])
        self.assertEqual(ep3["port"], ep1["port"])
        self.assertEqual(ep3["solver_token"], ep1["solver_token"])
        self.assertEqual(ep3["overseer_token"], ep1["overseer_token"])

        # down_fleet(only="all") stops mcp and removes both mcp.json and mcp_endpoint.json
        dn = down_fleet(self.cfg, only="all", timeout_sec=5.0)
        self.assertTrue(dn["ok"], dn)
        self.assertFalse((self.cfg.paths.daemons_dir / "mcp.json").exists())
        self.assertFalse(ep_file.exists())

        # Clean fallback to stdio when shared HTTP MCP daemon is stopped
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="codex.exe"):
            sb_fb = build_worker_launch_bundle(self.cfg, "solver-a")
            self.assertNotIn("LTS_MCP_TOKEN", sb_fb["env"])
            self.assertIn(f"mcp_servers.{MCP_SERVER_NAME}.args=", " ".join(sb_fb["command"]))
        cl_fb = _ensure_claude_fleet_mcp(self.cfg, role="solver")
        assert cl_fb is not None
        cfg_fb = json.loads(cl_fb.read_text(encoding="utf-8"))["mcpServers"][MCP_SERVER_NAME]
        self.assertNotIn("type", cfg_fb)
        self.assertIn("command", cfg_fb)


if __name__ == "__main__":
    unittest.main()
