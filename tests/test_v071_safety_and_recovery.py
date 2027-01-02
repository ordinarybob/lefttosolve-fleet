"""Offline v0.7.1 safety, security, hygiene, recovery, and service regression suite (`-W error` safe)."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import io
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet import claims, daemon_ctl, hygiene, lean_ops, overseer, rescue, submitter
from lts_fleet.backend import LocalBackend, VerifyRequest
from lts_fleet.backends import CompileWorkerServer, HTTPCompileBackend, SSHCompileBackend
from lts_fleet.cli import main as cli_main
from lts_fleet.config import (
    FleetConfig,
    build_clean_subprocess_env,
    is_workspace_trusted_for_plugins,
    trust_workspace_plugins,
)
from lts_fleet.events import post_inbox_message
from lts_fleet.gui_server import create_gui_server
from lts_fleet.harnesses import codex_home, dispatch
from lts_fleet.resources import host_boot_id, process_start_id
from lts_fleet.service import FleetService

_ISOLATED_ENV_KEYS = (
    "OMA_GITHUB_HANDLE",
    "LTS_AGGRESSIVENESS",
    "LTS_FLEET_CONFIG",
    "OMA_SUBMIT",
    "OMA_SUBMIT_KEY",
    "OMA_SSH_KEY",
    "ELAN_HOME",
    "LTS_WORKER_TOKEN",
    "LTS_MCP_TOKEN",
    "LTS_TOKEN",
    "LTS_UI_PREFS_PATH",
    "LTS_FLEET_ALLOW_PLUGINS",
    "LTS_FLEET_TRUSTED_PLUGIN_ROOTS",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "SSH_AUTH_SOCK",
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
)


def _git_blob_sha1(raw: bytes) -> str:
    return hashlib.sha1(f"blob {len(raw)}\x00".encode("ascii") + raw).hexdigest()


def _create_dir_link_or_junction(link_path: Path, target_dir: Path) -> None:
    """Create a directory junction on Windows (unprivileged) or symlink on POSIX."""
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target_dir), str(link_path))
    else:
        os.symlink(target_dir, link_path, target_is_directory=True)


def _remove_dir_link_or_junction(link_path: Path) -> None:
    if not link_path.exists() and not link_path.is_symlink():
        return
    try:
        if sys.platform == "win32":
            os.rmdir(link_path)
        else:
            os.unlink(link_path)
    except OSError:
        pass


class _LoopbackHttpClient:
    """Minimal stdlib HTTP/1.1 client closing every socket cleanly."""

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
            conn.request(method, path, body=body, headers=dict(headers or {}))
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, data
        finally:
            conn.close()


class _IsolatedFleetTestCase(unittest.TestCase):
    """Base test case isolating env vars, plugin trust env keys, home dir, and workspace."""

    def setUp(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k not in _ISOLATED_ENV_KEYS}
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp_root = Path(self._tmp.name)
        self.fake_home = self.tmp_root / "home"
        self.fake_home.mkdir()
        clean_env["LTS_UI_PREFS_PATH"] = str(self.tmp_root / "ui_prefs.json")

        env_patch = mock.patch.dict(os.environ, clean_env, clear=True)
        env_patch.start()
        self.addCleanup(env_patch.stop)

        home_patch = mock.patch("pathlib.Path.home", return_value=self.fake_home)
        home_patch.start()
        self.addCleanup(home_patch.stop)

        self.ws = self.tmp_root / "ws"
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
                        "workers": 2,
                        "worker_names": ["a", "b"],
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
        for w in ("a", "b"):
            (self.cfg.paths.worker_oma(w) / "proofs").mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.worker_oma(w) / "reductions").mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.worker_oma(w) / "statements").mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.worker_oma(w) / "tools").mkdir(parents=True, exist_ok=True)
            self.cfg.paths.worker_fc(w).mkdir(parents=True, exist_ok=True)
            self.cfg.paths.worker_scratch(w).mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.submitter_oma("submitter") / "proofs").mkdir(parents=True, exist_ok=True)
        self.cfg.paths.fc_root.mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.fc_root / "lean-toolchain").write_text("leanprover/lean4:v4.16.0\n", encoding="utf-8")

    def _start_gui_server(
        self,
        cfg_path: Path | None = None,
        *,
        auth_token: str = "v071-gui-tok-98765",
    ) -> tuple[object, _LoopbackHttpClient, str]:
        srv = create_gui_server(cfg_path or self.cfg_path, host="127.0.0.1", port=0, auth_token=auth_token)
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()

        def _cleanup() -> None:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=3)

        self.addCleanup(_cleanup)
        return srv, _LoopbackHttpClient(srv.bound_host, srv.bound_port), srv.auth_token


# =============================================================================
# 1. Trust & Security Regression Suite
# =============================================================================


class TrustAndSecurityRegressionTests(_IsolatedFleetTestCase):
    """Verify plugin trust scoping, redirect refusal, tool/doctor gating, redaction, and path confinement."""

    def test_plugin_trust_roots_scoping_and_unc_rejection(self) -> None:
        trusted_root = self.tmp_root / "trusted_root"
        child_ws = trusted_root / "nested" / "ws_child"
        sibling_prefix_ws = self.tmp_root / "trusted_root_evil"
        unlisted_ws = self.tmp_root / "unlisted_ws"
        for d in (trusted_root, child_ws, sibling_prefix_ws, unlisted_ws):
            d.mkdir(parents=True, exist_ok=True)

        # LTS_FLEET_ALLOW_PLUGINS=1 alone must never trust an unlisted local workspace or UNC path.
        with mock.patch.dict(os.environ, {"LTS_FLEET_ALLOW_PLUGINS": "1"}, clear=False):
            self.assertFalse(is_workspace_trusted_for_plugins(unlisted_ws))
            self.assertFalse(is_workspace_trusted_for_plugins(trusted_root))
            self.assertFalse(is_workspace_trusted_for_plugins(Path("//server/share/ws")))

        # Path-scoped LTS_FLEET_TRUSTED_PLUGIN_ROOTS trusts exact + child, rejects sibling prefix & UNC.
        roots_val = os.pathsep.join([str(trusted_root), "//server/share", r"\\server\share"])
        with mock.patch.dict(
            os.environ,
            {
                "LTS_FLEET_ALLOW_PLUGINS": "1",
                "LTS_FLEET_TRUSTED_PLUGIN_ROOTS": roots_val,
            },
            clear=False,
        ):
            self.assertFalse(is_workspace_trusted_for_plugins(Path("//server/share/ws")))
            self.assertFalse(is_workspace_trusted_for_plugins(Path(r"\\server\share\ws")))
            self.assertFalse(is_workspace_trusted_for_plugins(unlisted_ws))
            self.assertFalse(is_workspace_trusted_for_plugins(sibling_prefix_ws))
            self.assertTrue(is_workspace_trusted_for_plugins(trusted_root))
            self.assertTrue(is_workspace_trusted_for_plugins(child_ws))

            cleaned_env = build_clean_subprocess_env(os.environ)
            self.assertNotIn("LTS_FLEET_ALLOW_PLUGINS", cleaned_env)
            self.assertNotIn("LTS_FLEET_TRUSTED_PLUGIN_ROOTS", cleaned_env)

    def test_untrusted_config_workspace_dir_redirect_rejected(self) -> None:
        trusted_ws = self.tmp_root / "trusted_target"
        untrusted_dir = self.tmp_root / "untrusted_origin"
        trusted_ws.mkdir()
        untrusted_dir.mkdir()
        trust_workspace_plugins(trusted_ws)

        redirect_cfg_path = untrusted_dir / "fleet.config.json"
        redirect_payload = {"schema_version": 2, "workspace_dir": str(trusted_ws), "github_handle": "mallory"}
        redirect_cfg_path.write_text(json.dumps(redirect_payload), encoding="utf-8")

        with self.assertRaises(ValueError):
            FleetConfig(redirect_payload, redirect_cfg_path)

        with self.assertRaises(ValueError):
            FleetConfig.load(explicit_path=redirect_cfg_path, allow_corrupt=True)

        # Valid local config loads, then tampering on disk to redirect workspace_dir fails in reload_if_changed().
        local_payload = {"schema_version": 2, "workspace_dir": str(untrusted_dir), "github_handle": "alice"}
        redirect_cfg_path.write_text(json.dumps(local_payload), encoding="utf-8")
        cfg = FleetConfig.load(explicit_path=redirect_cfg_path, allow_corrupt=False)
        self.assertEqual(cfg.paths.root, untrusted_dir.resolve())

        redirect_cfg_path.write_text(json.dumps(redirect_payload), encoding="utf-8")
        future_ts = time.time() + 10.0
        os.utime(redirect_cfg_path, (future_ts, future_ts))
        with self.assertRaises(ValueError):
            cfg.reload_if_changed()

        # Once the config directory itself is explicitly trusted, redirect succeeds cleanly.
        trust_workspace_plugins(untrusted_dir)
        cfg_ok = FleetConfig.load(explicit_path=redirect_cfg_path, allow_corrupt=False)
        self.assertEqual(cfg_ok.paths.root, trusted_ws.resolve())
        self.assertTrue(cfg_ok.is_trusted_for_plugins())

    def test_untrusted_tools_elan_home_git_bin_and_doctor_override(self) -> None:
        fake_elan = self.tmp_root / "custom_elan"
        fake_elan_bin = fake_elan / "bin"
        fake_elan_bin.mkdir(parents=True)
        lake_name = "lake.exe" if sys.platform == "win32" else "lake"
        fake_lake = fake_elan_bin / lake_name
        fake_lake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        if sys.platform != "win32":
            fake_lake.chmod(0o755)

        fake_git_root = self.tmp_root / "custom_git"
        fake_git_exe = fake_git_root / "cmd" / "git.exe"
        fake_git_bash = fake_git_root / "usr" / "bin" / "bash.exe"
        fake_git_exe.parent.mkdir(parents=True)
        fake_git_bash.parent.mkdir(parents=True)
        fake_git_exe.write_bytes(b"MZ")
        fake_git_bash.write_bytes(b"MZ")

        self.cfg.data.setdefault("tools", {})["elan_home"] = str(fake_elan)
        self.cfg.data["tools"]["git_bin"] = str(fake_git_exe)
        self.cfg.save()

        # Untrusted workspace ignores configured tools.elan_home and Windows tools.git_bin in resolve_bash().
        elan_env_untrusted = self.cfg.resolve_elan_env()
        self.assertNotEqual(
            os.path.normcase(str(elan_env_untrusted.get("ELAN_HOME") or "")),
            os.path.normcase(str(fake_elan.resolve())),
        )
        self.assertNotIn(
            os.path.normcase(str(fake_elan_bin.resolve())),
            os.path.normcase(str(elan_env_untrusted.get("PATH") or "")),
        )

        with mock.patch("lts_fleet.config.sys.platform", "win32"), mock.patch(
            "lts_fleet.config.which_no_cwd", return_value=None
        ):
            bash_untrusted = self.cfg.resolve_bash()
            self.assertNotEqual(
                os.path.normcase(str(bash_untrusted or "")),
                os.path.normcase(str(fake_git_bash)),
            )

        # GET /api/doctor?elan_home=<custom> rejects custom override when workspace is untrusted, accepts when trusted.
        _srv, client, tok = self._start_gui_server()
        fake_report = {"ok": True, "checks": [{"id": "lake", "status": "ok"}], "summary": {"ok": 1, "warn": 0, "err": 0}}
        encoded_elan = urllib.parse.quote(str(fake_elan), safe="")
        with mock.patch("lts_fleet.service.collect_doctor_report", return_value=fake_report), mock.patch(
            "lts_fleet.service.detect_gh_handle", return_value=""
        ), mock.patch.object(
            FleetService, "_get_backend_health_for_cfg", return_value={"ok": True, "provider": "local"}
        ):
            status_u, _hdrs_u, raw_u = client.request(
                "GET",
                f"/api/doctor?elan_home={encoded_elan}",
                headers={"X-LTS-Token": tok},
            )
            self.assertEqual(status_u, 200)
            body_u = json.loads(raw_u.decode("utf-8"))
            self.assertIn("untrusted", str(body_u.get("elan_override_error") or "").lower())
            self.assertNotEqual(
                os.path.normcase(str(body_u.get("elan_home") or "")),
                os.path.normcase(str(fake_elan.resolve())),
            )

            # Trust workspace: tools.elan_home, Windows tools.git_bin in resolve_bash(), and GET /api/doctor?elan_home= all work.
            trust_workspace_plugins(self.ws)
            self.cfg._elan_cache.clear()
            self.cfg._tool_bin_cache.clear()

            elan_env_trusted = self.cfg.resolve_elan_env()
            self.assertEqual(
                os.path.normcase(str(elan_env_trusted.get("ELAN_HOME") or "")),
                os.path.normcase(str(fake_elan.resolve())),
            )

            with mock.patch("lts_fleet.config.sys.platform", "win32"), mock.patch(
                "lts_fleet.config.which_no_cwd", return_value=None
            ):
                bash_trusted = self.cfg.resolve_bash()
                self.assertEqual(
                    os.path.normcase(str(bash_trusted or "")),
                    os.path.normcase(str(fake_git_bash)),
                )

            status_t, _hdrs_t, raw_t = client.request(
                "GET",
                f"/api/doctor?elan_home={encoded_elan}",
                headers={"X-LTS-Token": tok},
            )
            self.assertEqual(status_t, 200)
            body_t = json.loads(raw_t.decode("utf-8"))
            self.assertEqual(body_t.get("elan_override_error"), "")
            self.assertEqual(
                os.path.normcase(str(body_t.get("elan_home") or "")),
                os.path.normcase(str(fake_elan.resolve())),
            )

    def test_post_inbox_message_redacts_secrets_bounds_sender_and_sanitizes_hook_env(self) -> None:
        gh_secret = "ghp_" + "A" * 28
        sk_secret = "sk-" + "B" * 28
        mcp_secret = "mcp-secret-token-value-999"
        long_sender = "overseer_" + ("z" * 200) + "_" + gh_secret

        rec = post_inbox_message(
            self.cfg,
            "a",
            f"Credentials leaked: {gh_secret} and {sk_secret}",
            sender=long_sender,
            severity="warn",
        )
        self.assertLessEqual(len(rec["sender"]), 120)
        self.assertNotIn(gh_secret, rec["sender"])
        self.assertNotIn(gh_secret, rec["message"])
        self.assertNotIn(sk_secret, rec["message"])

        msg_files = list((self.cfg.paths.inbox_dir / "a" / "new").glob("*.json"))
        self.assertEqual(len(msg_files), 1)
        disk_raw = msg_files[0].read_text(encoding="utf-8")
        self.assertNotIn(gh_secret, disk_raw)
        self.assertNotIn(sk_secret, disk_raw)
        disk_obj = json.loads(disk_raw)
        self.assertLessEqual(len(disk_obj["sender"]), 120)

        # Trusted nudge_command_argv hook receives clean env without GH_TOKEN/LTS_MCP_TOKEN/OPENAI_API_KEY.
        trust_workspace_plugins(self.ws)
        self.cfg.data.setdefault("overseer", {})["nudge_command_argv"] = [sys.executable, "-c", "pass"]
        captured: list[dict[str, str]] = []

        def _fake_run(argv, **kwargs):
            captured.append(dict(kwargs.get("env") or {}))
            return SimpleNamespace(returncode=0, stdout="", stderr="", timed_out=False)

        with mock.patch.dict(
            os.environ,
            {
                "GH_TOKEN": gh_secret,
                "LTS_MCP_TOKEN": mcp_secret,
                "OPENAI_API_KEY": sk_secret,
            },
            clear=False,
        ), mock.patch("lts_fleet.events.run_managed_subprocess", side_effect=_fake_run):
            post_inbox_message(self.cfg, "a", f"Notify {sk_secret}", sender="overseer")

        self.assertEqual(len(captured), 1)
        hook_env = captured[0]
        self.assertNotIn("GH_TOKEN", hook_env)
        self.assertNotIn("LTS_MCP_TOKEN", hook_env)
        self.assertNotIn("OPENAI_API_KEY", hook_env)
        self.assertEqual(hook_env.get("LTS_WORKER"), "a")
        self.assertNotIn(sk_secret, hook_env.get("LTS_MESSAGE", ""))

    def test_codex_sanitize_model_providers_allowlist_and_url_scrubbing(self) -> None:
        inline_sk = "sk-" + "Q" * 24
        providers = {
            "custom": {
                # 8 allowlisted fields
                "name": "Custom Gateway",
                "base_url": (
                    "https://alice:topsecretpw@api.example.com/v1"
                    f"?api_key=leak1&token=leak2&version=2025&region=us#access_token={inline_sk}"
                ),
                "env_key": "CUSTOM_API_KEY",
                "wire_api": "responses",
                "requires_openai_auth": True,
                "request_max_retries": 4,
                "stream_max_retries": 2,
                "stream_idle_timeout_ms": 30000,
                # Disallowed fields that must be stripped
                "headers": {"X-Api-Key": inline_sk},
                "query_params": {"api_key": "secret_qp"},
                "extra_headers": {"Authorization": f"Bearer {inline_sk}"},
                "env_http_headers": {"Authorization": "MY_AUTH_ENV"},
                "authorization": f"Bearer {inline_sk}",
                "api_key": inline_sk,
            }
        }
        cleaned = codex_home._sanitize_model_providers(providers)
        self.assertIn("custom", cleaned)
        out = cleaned["custom"]

        expected_keys = {
            "name",
            "base_url",
            "env_key",
            "wire_api",
            "requires_openai_auth",
            "request_max_retries",
            "stream_max_retries",
            "stream_idle_timeout_ms",
        }
        self.assertEqual(set(out.keys()), expected_keys)
        self.assertEqual(out["name"], "Custom Gateway")
        self.assertEqual(out["env_key"], "CUSTOM_API_KEY")
        self.assertEqual(out["wire_api"], "responses")
        self.assertIs(out["requires_openai_auth"], True)
        self.assertEqual(out["request_max_retries"], 4)
        self.assertEqual(out["stream_max_retries"], 2)
        self.assertEqual(out["stream_idle_timeout_ms"], 30000)

        sanitized_url = out["base_url"]
        self.assertIn("api.example.com/v1", sanitized_url)
        self.assertIn("version=2025", sanitized_url)
        self.assertIn("region=us", sanitized_url)
        for leaked in ("topsecretpw", "api_key", "leak1", "token=", "leak2", inline_sk):
            self.assertNotIn(leaked, sanitized_url)

    def test_http_and_ssh_verify_fail_closed_on_outside_and_linked_proof_paths(self) -> None:
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        outside_dir = self.tmp_root / "outside_secret_dir"
        outside_dir.mkdir()
        outside_proof = outside_dir / "P1.lean"
        outside_proof.write_text("-- secret outside proof bytes\n", encoding="utf-8")

        linked_subdir = sub_oma / "proofs" / "linked_escape"
        _create_dir_link_or_junction(linked_subdir, outside_dir)
        self.addCleanup(_remove_dir_link_or_junction, linked_subdir)
        linked_proof = linked_subdir / "P1.lean"

        http_be = HTTPCompileBackend(
            self.cfg,
            options={"url": "http://127.0.0.1:1", "token": "tok-test"},
        )
        ssh_be = SSHCompileBackend(
            self.cfg,
            options={"host": "user@example.com", "remote_fc_dir": "/tmp/fc", "remote_oma_dir": "/tmp/oma"},
        )

        read_targets: list[Path] = []
        orig_read_bytes = Path.read_bytes

        def _spy_read_bytes(path_self: Path) -> bytes:
            read_targets.append(path_self)
            return orig_read_bytes(path_self)

        with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=_spy_read_bytes):
            for backend in (http_be, ssh_be):
                for bad_path in (outside_proof, linked_proof):
                    res = backend.verify(
                        VerifyRequest(
                            submitter_name="submitter",
                            problem_id="P1",
                            proof_path=bad_path,
                            oma_dir=sub_oma,
                            fc_dir=self.cfg.paths.fc_root,
                        )
                    )
                    self.assertEqual(res.exit_code, 2, msg=f"{backend.name} failed to reject {bad_path}: {res.output}")

        outside_resolved = outside_proof.resolve()
        for p in read_targets:
            try:
                self.assertNotEqual(p.resolve(), outside_resolved)
            except OSError:
                pass

    def test_compile_worker_and_index_track_git_use_clean_env_and_no_lazy_fetch(self) -> None:
        wk_secret = "worker-secret-token-777"
        gh_secret = "ghp_" + "C" * 28
        sk_secret = "sk-" + "D" * 28

        # Part A: CompileWorkerServer.handle_verify git indexing of oma:statements/*
        w_fc = self.tmp_root / "cw_fc"
        w_oma = self.tmp_root / "cw_oma"
        (w_fc).mkdir()
        (w_oma / ".git").mkdir(parents=True)
        (w_oma / "tools").mkdir(parents=True)
        (w_oma / "tools" / "oma.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (w_fc / "lean-toolchain").write_text("leanprover/lean4:v4.16.0\n", encoding="utf-8")

        srv = CompileWorkerServer(
            ("127.0.0.1", 0),
            self.cfg,
            token=wk_secret,
            node_id="cw-test-1",
            fc_dir=w_fc,
            oma_dir=w_oma,
            max_slots=1,
        )
        self.addCleanup(srv.server_close)

        cw_calls: list[tuple[list[str], dict[str, str]]] = []

        def _fake_cw_tracked(cmd, **kwargs):
            cw_calls.append((list(cmd), dict(kwargs.get("env") or {})))
            if "ls-files" in cmd:
                return SimpleNamespace(returncode=1, stdout="", stderr="", timed_out=False)
            if "add" in cmd and "--sparse" in cmd:
                return SimpleNamespace(returncode=0, stdout="", stderr="", timed_out=False)
            return SimpleNamespace(returncode=0, stdout="ok", stderr="", timed_out=False)

        with mock.patch.dict(
            os.environ,
            {"LTS_WORKER_TOKEN": wk_secret, "GH_TOKEN": gh_secret, "OPENAI_API_KEY": sk_secret},
            clear=False,
        ), mock.patch.object(self.cfg, "resolve_bash", return_value="bash"), mock.patch.object(
            srv, "_run_tracked_subprocess", side_effect=_fake_cw_tracked
        ):
            srv.handle_verify(
                {
                    "submitter_name": "submitter",
                    "problem_id": "P1",
                    "target_rel": "proofs/P1.lean",
                    "target_b64": base64.b64encode(b"theorem t : True := trivial\n").decode("ascii"),
                    "prereqs": [
                        {
                            "rel": "oma:statements/P1.lean",
                            "b64": base64.b64encode(b"theorem s : True := trivial\n").decode("ascii"),
                        }
                    ],
                }
            )

        git_cw_calls = [(c, e) for c, e in cw_calls if ("ls-files" in c or "add" in c)]
        self.assertGreaterEqual(len(git_cw_calls), 2)
        for cmd, env in git_cw_calls:
            self.assertEqual(env.get("GIT_NO_LAZY_FETCH"), "1", msg=f"Missing GIT_NO_LAZY_FETCH for {cmd}")
            self.assertNotIn("LTS_WORKER_TOKEN", env)
            self.assertNotIn("GH_TOKEN", env)
            self.assertNotIn("OPENAI_API_KEY", env)

        # Part B: lean_ops.index_track_upstream_statement git calls
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        (sub_oma / ".git").mkdir(exist_ok=True)
        stmt_dir = sub_oma / "statements"
        stmt_dir.mkdir(exist_ok=True)
        stmt_bytes = b"theorem stmt99 : True := trivial\n"
        (stmt_dir / "P99.lean").write_bytes(stmt_bytes)
        stmt_oid = _git_blob_sha1(stmt_bytes)

        idx_calls: list[tuple[list[str], dict[str, str]]] = []

        def _fake_lean_git(cmd, **kwargs):
            idx_calls.append((list(cmd), dict(kwargs.get("env") or {})))
            if "ls-files" in cmd:
                return SimpleNamespace(returncode=1, stdout="", stderr="", timed_out=False)
            if "add" in cmd and "--sparse" not in cmd:
                return SimpleNamespace(
                    returncode=1,
                    stdout="",
                    stderr="The following paths are ignored by sparse-checkout",
                    timed_out=False,
                )
            if "ls-tree" in cmd:
                return SimpleNamespace(
                    returncode=0,
                    stdout=f"100644 blob {stmt_oid}\tstatements/P99.lean\n",
                    stderr="",
                    timed_out=False,
                )
            if "add" in cmd and "--sparse" in cmd:
                return SimpleNamespace(returncode=0, stdout="", stderr="", timed_out=False)
            return SimpleNamespace(returncode=0, stdout="", stderr="", timed_out=False)

        with mock.patch.dict(
            os.environ,
            {"LTS_WORKER_TOKEN": wk_secret, "GH_TOKEN": gh_secret, "OPENAI_API_KEY": sk_secret},
            clear=False,
        ), mock.patch("lts_fleet.lean_ops.run_managed_subprocess", side_effect=_fake_lean_git):
            ok = lean_ops.index_track_upstream_statement(self.cfg, sub_oma, "P99")

        self.assertTrue(ok)
        self.assertEqual(len(idx_calls), 4)
        for cmd, env in idx_calls:
            self.assertEqual(env.get("GIT_NO_LAZY_FETCH"), "1", msg=f"Missing GIT_NO_LAZY_FETCH for {cmd}")
            self.assertNotIn("LTS_WORKER_TOKEN", env)
            self.assertNotIn("GH_TOKEN", env)
            self.assertNotIn("OPENAI_API_KEY", env)


# =============================================================================
# 2. Hygiene & Destructive-Safety Suite
# =============================================================================


class HygieneAndDestructiveSafetyTests(_IsolatedFleetTestCase):
    """Verify non-destructive failed-handoff retention, worktree draft archiving, batch quarantine, and submitter wedge checks."""

    def test_failed_handoff_pruning_skipped_by_hygiene_tick_and_guarded_directly(self) -> None:
        fdir = self.cfg.paths.handoff_failed
        fdir.mkdir(parents=True, exist_ok=True)
        now = time.time()
        old_ts = now - 12.0 * 3600.0

        def _make(name: str, content: str, mtime: float) -> Path:
            p = fdir / name
            p.write_text(content, encoding="utf-8")
            os.utime(p, (mtime, mtime))
            return p

        pres_json = _make("pres.json", json.dumps({"problem": "P_PRES", "_lease_preserved": True}), old_ts)
        pres_log = _make("pres.log", "failed log", old_ts)
        pres_stage = _make("pres_01_P_PRES.lean", "-- preserved proof", old_ts)

        attn_json = _make("attn.json", json.dumps({"problem": "P_ATTN", "_status": "quarantine_needs_attention"}), old_ts)
        attn_log = _make("attn.log", "attention log", old_ts)

        locked_json = _make("locked.json", json.dumps({"problem": "P_LOCK"}), old_ts)
        (self.cfg.paths.claims_dir / "P_LOCK.lock").write_text(
            json.dumps({"problem": "P_LOCK", "solver": "a", "ts_epoch": now}),
            encoding="utf-8",
        )

        old_json = _make("olditem.json", json.dumps({"problem": "P_OLD"}), old_ts)
        old_log = _make("olditem.log", "old log", old_ts)
        newer_sibling = _make("olditem_01_P_OLD.lean", "-- newer sibling", now)

        # run_hygiene_tick must NOT run 60s failed-handoff pruning at all.
        fake_audit = {
            "ts_epoch": now,
            "window_minutes": 20,
            "workers": [],
            "fleet_flags": ["NO_AUTO_FLAGS"],
            "submitter": {"handoff": {"pending": 0, "processing": 0, "done": 0, "failed": 4}, "heartbeats": {}},
        }
        with mock.patch("lts_fleet.overseer.run_audit", return_value=fake_audit), mock.patch(
            "lts_fleet.setup_init.auto_heal_workspace", return_value=[]
        ), mock.patch("lts_fleet.setup_init.recover_interrupted_workspace", return_value={}):
            snap = hygiene.run_hygiene_tick(self.cfg, state={"last_prune_epoch": now})
        self.assertNotIn("failed_handoffs_pruned", snap)
        for p in (pres_json, pres_log, pres_stage, attn_json, attn_log, locked_json, old_json, old_log, newer_sibling):
            self.assertTrue(p.is_file(), msg=f"run_hygiene_tick unexpectedly deleted {p.name}")

        # Direct _prune_old_failed_handoffs respects PAUSED.flag.
        self.cfg.paths.paused_flag.write_text("paused\n", encoding="utf-8")
        self.assertEqual(hygiene._prune_old_failed_handoffs(self.cfg, max_age_hours=6.0), 0)
        self.assertTrue(old_json.is_file())
        self.cfg.paths.paused_flag.unlink()

        # Without PAUSED.flag, direct call prunes only normal old record + old matching log, preserving all guarded/newer files.
        pruned = hygiene._prune_old_failed_handoffs(self.cfg, max_age_hours=6.0)
        self.assertEqual(pruned, 1)
        self.assertFalse(old_json.exists())
        self.assertFalse(old_log.exists())
        self.assertTrue(newer_sibling.is_file())
        for p in (pres_json, pres_log, pres_stage, attn_json, attn_log, locked_json):
            self.assertTrue(p.is_file(), msg=f"_prune_old_failed_handoffs unexpectedly deleted {p.name}")

    def test_clean_unclaimed_worktrees_aborts_on_unreadable_lock_and_archives_dirty_drafts(self) -> None:
        now = time.time()
        old_ts = now - 7200.0

        # Part A: Abort fail-closed when any active lock is marked unreadable.
        with mock.patch(
            "lts_fleet.claims.list_active_locks",
            return_value=[{"problem": "P1", "solver": "<unreadable>", "unreadable": True}],
        ):
            res_abort = hygiene._clean_unclaimed_solver_worktrees(self.cfg, now=now)
        self.assertEqual(res_abort.get("aborted"), "unreadable_claim_lock")
        self.assertEqual(res_abort.get("workers_cleaned"), [])

        # Part B: Archive dirty non-starter drafts under claims/archived_drafts/<worker>/ before git reset/clean.
        oma_a = self.cfg.paths.worker_oma("a")
        (oma_a / ".git").mkdir(exist_ok=True)
        substantive_draft = oma_a / "proofs" / "P42.lean"
        substantive_bytes = (
            b"import Mathlib\n\n"
            b"lemma helper_progress : 1 + 1 = 2 := by norm_num\n\n"
            b"theorem P42 : True := by sorry\n"
        )
        substantive_draft.write_bytes(substantive_bytes)
        os.utime(substantive_draft, (old_ts, old_ts))

        starter_draft = oma_a / "proofs" / "P43.lean"
        starter_draft.write_text("import Mathlib\n\ntheorem OMA.solution : True := by\n  sorry\n", encoding="utf-8")
        os.utime(starter_draft, (old_ts, old_ts))

        def _fake_git_run(cmd, **kwargs):
            if "status" in cmd:
                return SimpleNamespace(returncode=0, stdout="?? proofs/P42.lean\x00?? proofs/P43.lean\x00", stderr="")
            if "checkout" in cmd:
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if "clean" in cmd:
                substantive_draft.unlink(missing_ok=True)
                starter_draft.unlink(missing_ok=True)
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch("lts_fleet.hygiene.subprocess.run", side_effect=_fake_git_run):
            res_clean = hygiene._clean_unclaimed_solver_worktrees(self.cfg, now=now)

        self.assertEqual(res_clean["workers_cleaned"], ["a"])
        archived = res_clean.get("archived_drafts") or []
        self.assertEqual(len(archived), 1)
        arch_path = Path(archived[0])
        self.assertTrue(arch_path.is_file())
        self.assertEqual(arch_path.parent, self.cfg.paths.claims_dir / "archived_drafts" / "a")
        self.assertEqual(arch_path.read_bytes(), substantive_bytes)

    def test_quarantine_stale_batch_queue_rows_backoff_tree_tsv_parsing_and_native_schema(self) -> None:
        now = 1_750_000_000.0
        old_ep = int(now - 40.0 * 3600.0)
        fresh_ep = int(now - 1800.0)
        bdir = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch"
        bdir.mkdir(parents=True, exist_ok=True)
        q_path = bdir / "queue.tsv"
        quar_path = bdir / "quarantined.tsv"

        sha_a = "a" * 40
        sha_b = "b" * 40
        sha_c = "c" * 40
        row_old_standalone = f"{old_ep}\tproofs/P20.lean\t{sha_a}\tP20"

        # 1. Active site_upload_backoff.json skips age-based quarantine completely.
        q_path.write_text(row_old_standalone + "\n", encoding="utf-8")
        backoff_path = self.cfg.paths.claims_dir / "site_upload_backoff.json"
        backoff_path.write_text(json.dumps({"until_epoch": now + 1800.0, "reason": "site_pending_cap"}), encoding="utf-8")
        res_bo = hygiene._quarantine_stale_batch_queue_rows(self.cfg, max_age_hours=30.0, now=now)
        self.assertEqual(res_bo.get("skipped"), "site_upload_backoff")
        self.assertEqual(res_bo["quarantined_rows"], 0)
        self.assertIn("proofs/P20.lean", q_path.read_text(encoding="utf-8"))
        backoff_path.unlink()

        # 2. Whole reduction tree kept together when any descendant is fresh; native schema preserved in quarantined.tsv.
        row_tree_parent = f"{old_ep}\treductions/P10.R1.lean\t{sha_b}\tP10.R1"
        row_tree_fresh_leaf = f"{fresh_ep}\tproofs/P10.R1.H1.lean\t{sha_c}\tP10.R1.H1"
        q_path.write_text("\n".join([row_tree_parent, row_tree_fresh_leaf, row_old_standalone]) + "\n", encoding="utf-8")

        res_age = hygiene._quarantine_stale_batch_queue_rows(self.cfg, max_age_hours=30.0, now=now)
        self.assertEqual(res_age["quarantined_rows"], 1)
        kept_txt = q_path.read_text(encoding="utf-8")
        self.assertIn("reductions/P10.R1.lean", kept_txt)
        self.assertIn("proofs/P10.R1.H1.lean", kept_txt)
        self.assertNotIn("proofs/P20.lean", kept_txt)

        quar_lines = [ln for ln in quar_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(quar_lines, [row_old_standalone])
        self.assertTrue(quar_lines[0].split("\t")[0].isdigit(), msg="quarantined.tsv must not prepend ISO timestamp")

        # 3. 4-column sent.tsv and site.tsv parsed via claims.parse_batch_tsv_entries (ignoring rejected site.tsv rows).
        quar_path.unlink(missing_ok=True)
        self.cfg.paths.handoff_results.write_text(
            "\n".join(
                [
                    json.dumps({"event": "send", "output": "reductions/P30.R1.lean waits until H2"}),
                    json.dumps({"event": "send", "output": "reductions/P31.R1.lean waits until H2"}),
                    json.dumps({"event": "send", "output": "reductions/P32.R1.lean waits until H2"}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        # P30.R1 has H2 in 4-col sent.tsv -> 2 leaves total -> kept!
        (bdir / "sent.tsv").write_text(
            f"{fresh_ep}\tsubmitter\tproofs/P30.R1.H2.lean\t{sha_a}\n",
            encoding="utf-8",
        )
        # P31.R1 has only a REJECTED row in site.tsv -> ignored -> still 1 leaf -> quarantined!
        # P32.R1 has an ACCEPTED `receipt ` row in site.tsv -> 2 leaves -> kept!
        (bdir / "site.tsv").write_text(
            "\n".join(
                [
                    f"{fresh_ep}\tsubmitter\tproofs/P31.R1.H2.lean\tidentical_to_a_queued_receipt",
                    f"{fresh_ep}\tsubmitter\tproofs/P32.R1.H2.lean\treceipt 9001",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        q_rows = [
            f"{fresh_ep}\treductions/P30.R1.lean\t{sha_a}\tP30.R1",
            f"{fresh_ep}\tproofs/P30.R1.H1.lean\t{sha_b}\tP30.R1.H1",
            f"{fresh_ep}\treductions/P31.R1.lean\t{sha_a}\tP31.R1",
            f"{fresh_ep}\tproofs/P31.R1.H1.lean\t{sha_b}\tP31.R1.H1",
            f"{fresh_ep}\treductions/P32.R1.lean\t{sha_a}\tP32.R1",
            f"{fresh_ep}\tproofs/P32.R1.H1.lean\t{sha_b}\tP32.R1.H1",
        ]
        q_path.write_text("\n".join(q_rows) + "\n", encoding="utf-8")

        res_wait = hygiene._quarantine_stale_batch_queue_rows(self.cfg, max_age_hours=30.0, now=now)
        self.assertEqual(res_wait["quarantined_rows"], 2)
        kept_after = q_path.read_text(encoding="utf-8")
        self.assertIn("reductions/P30.R1.lean", kept_after)
        self.assertIn("reductions/P32.R1.lean", kept_after)
        self.assertNotIn("reductions/P31.R1.lean", kept_after)
        self.assertNotIn("proofs/P31.R1.H1.lean", kept_after)
        quar_after = [ln for ln in quar_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(quar_after), 2)
        for qln in quar_after:
            self.assertTrue(qln.split("\t")[0].isdigit())

    def test_local_backend_slot_worker_and_wedged_submitter_recovery(self) -> None:
        # Part A: LocalBackend.verify passes worker=req.submitter_name to CompileSlotGate.
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        (sub_oma / "tools").mkdir(parents=True, exist_ok=True)
        (sub_oma / "tools" / "oma.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        proof_p = sub_oma / "proofs" / "P77.lean"
        proof_p.write_text("theorem P77 : True := trivial\n", encoding="utf-8")
        gate_kwargs_seen: list[dict[str, object]] = []

        class _StopEarly(RuntimeError):
            pass

        def _fake_gate(*args, **kwargs):
            gate_kwargs_seen.append(dict(kwargs))
            raise _StopEarly("captured")

        local_be = LocalBackend(self.cfg)
        with mock.patch("lts_fleet.backend.CompileSlotGate", side_effect=_fake_gate), mock.patch.object(
            self.cfg, "resolve_bash", return_value="bash"
        ), mock.patch.object(self.cfg, "resolve_oma_env", return_value={}):
            with self.assertRaises(_StopEarly):
                local_be.verify(
                    VerifyRequest(
                        submitter_name="submitter-2",
                        problem_id="P77",
                        proof_path=proof_p,
                        oma_dir=sub_oma,
                        fc_dir=self.cfg.paths.fc_root,
                    )
                )
        self.assertEqual(len(gate_kwargs_seen), 1)
        self.assertEqual(gate_kwargs_seen[0].get("worker"), "submitter-2")
        self.assertEqual(gate_kwargs_seen[0].get("label"), "verify:submitter-2")

        # Part B: _active_submitter_compile_workers recognizes both `worker` and `verify:` labels.
        slots_dir = self.cfg.paths.slots_dir
        slots_dir.mkdir(parents=True, exist_ok=True)
        my_pid = os.getpid()
        boot_id = host_boot_id()
        proc_start = process_start_id(my_pid)
        slot1 = slots_dir / "slot_1.lock"
        slot2 = slots_dir / "slot_2.lock"
        slot1.write_text(
            json.dumps({"pid": my_pid, "boot_id": boot_id, "proc_start": proc_start, "worker": "submitter"}),
            encoding="utf-8",
        )
        slot2.write_text(
            json.dumps({"pid": my_pid, "boot_id": boot_id, "proc_start": proc_start, "label": "verify:submitter-2"}),
            encoding="utf-8",
        )
        active = hygiene._active_submitter_compile_workers(self.cfg)
        self.assertIn("submitter", active)
        self.assertIn("submitter-2", active)

        # Part C: _recover_wedged_submitters skips active slot, live send.lock, and fresh heartbeat,
        # and reconciles via _recover_orphaned_processing instead of blind replace().
        now = time.time()
        self.assertEqual(overseer.stale_processing_threshold_sec(submitter_slot_live=True), 3600.0)
        self.assertEqual(overseer.stale_processing_threshold_sec(submitter_slot_live=False), 2400.0)

        stage_bytes = b"theorem P88 : True := trivial\n"
        stage_sha1 = _git_blob_sha1(stage_bytes)
        stage_name = "item88.lean"
        (self.cfg.paths.handoff_pending / stage_name).write_bytes(stage_bytes)
        proc_file = self.cfg.paths.handoff_processing / "submitter__item88.json"
        proc_file.write_text(
            json.dumps(
                {
                    "bundle_type": "single",
                    "problem": "P88",
                    "solver": "a",
                    "proof_stage": stage_name,
                    "sha256": hashlib.sha256(stage_bytes).hexdigest(),
                }
            ),
            encoding="utf-8",
        )
        os.utime(proc_file, (now - 1500.0, now - 1500.0))

        log_p = self.cfg.paths.daemon_logs_dir / "submitter.log"
        log_p.parent.mkdir(parents=True, exist_ok=True)
        log_p.write_text("silent\n", encoding="utf-8")
        os.utime(log_p, (now - 1500.0, now - 1500.0))

        (self.cfg.paths.daemons_dir / "submitter.json").write_text(
            json.dumps({"pid": my_pid, "started_epoch": now - 2000.0}),
            encoding="utf-8",
        )
        running_dstat = {"daemons": [{"name": "submitter", "running": True, "pid": my_pid}]}

        # 1) Active compile slot protects submitter.
        with mock.patch("lts_fleet.daemon_ctl.daemon_status", return_value=running_dstat):
            self.assertEqual(
                hygiene._recover_wedged_submitters(self.cfg, now=now, halt={}, prov_live=False, state={}),
                [],
            )
        slot1.unlink()
        slot2.unlink()

        # 2) Live claims/send.lock owned by submitter protects submitter.
        self.cfg.paths.send_lock.write_text(
            json.dumps({"pid": my_pid, "boot_id": boot_id, "proc_start": proc_start, "sub": "submitter"}),
            encoding="utf-8",
        )
        with mock.patch("lts_fleet.daemon_ctl.daemon_status", return_value=running_dstat):
            self.assertEqual(
                hygiene._recover_wedged_submitters(self.cfg, now=now, halt={}, prov_live=False, state={}),
                [],
            )
        self.cfg.paths.send_lock.unlink()

        # 3) Fresh heartbeat protects submitter even when daemon log is silent >= 900s.
        hb_p = self.cfg.paths.handoff_dir / "daemon_submitter.heartbeat"
        hb_p.write_text(
            json.dumps({"pid": my_pid, "boot_id": boot_id, "proc_start": proc_start, "ts_epoch": now - 10.0}),
            encoding="utf-8",
        )
        with mock.patch("lts_fleet.daemon_ctl.daemon_status", return_value=running_dstat):
            self.assertEqual(
                hygiene._recover_wedged_submitters(self.cfg, now=now, halt={}, prov_live=False, state={}),
                [],
            )
        hb_p.unlink()

        # 4) Once wedged with committed row in sent.tsv, recovery promotes to done/ via _recover_orphaned_processing.
        bdir = sub_oma / ".oma" / "batch"
        (bdir / "sent.tsv").write_text(
            f"{int(now)}\tsubmitter\tproofs/P88.lean\t{stage_sha1}\n",
            encoding="utf-8",
        )
        with mock.patch("lts_fleet.daemon_ctl.daemon_status", return_value=running_dstat), mock.patch(
            "lts_fleet.daemon_ctl.stop_named_daemon", return_value={"ok": True}
        ), mock.patch("lts_fleet.daemon_ctl.up_fleet", return_value={"ok": True}), contextlib.redirect_stdout(
            io.StringIO()
        ):
            rec = hygiene._recover_wedged_submitters(self.cfg, now=now, halt={}, prov_live=False, state={})

        self.assertEqual(len(rec), 1)
        self.assertEqual(rec[0]["submitter"], "submitter")
        self.assertIn("item88.json", rec[0].get("promoted", []))
        self.assertTrue((self.cfg.paths.handoff_done / "item88.json").is_file())
        self.assertFalse((self.cfg.paths.handoff_pending / "item88.json").exists())


# =============================================================================
# 3. Submitter Crash-Recovery & Rescue-Lifecycle Suite
# =============================================================================


class SubmitterRecoveryAndRescueLifecycleTests(_IsolatedFleetTestCase):
    """Verify deferred rescue resolution, atomic journal & processing recovery, rescue lifecycle, and CLI guards."""

    def _write_partial_proof(self, path: Path, *, helpers: int = 1, sorries: int = 1, tag: str = "v1") -> Path:
        lines = ["import Mathlib", ""]
        for i in range(helpers):
            lines.append(f"lemma helper_{tag}_{i} : {i} + 1 = {i + 1} := by norm_num")
        lines.append(f"theorem main_{tag} : True := by")
        for _ in range(sorries):
            lines.append("  have _h : True := by sorry")
        lines.append("  trivial")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_handoff_proof_keeps_open_rescue_until_post_verification_acceptance(self) -> None:
        w_oma = self.cfg.paths.worker_oma("a")
        partial_p = self._write_partial_proof(w_oma / "proofs" / "P55_partial.lean", helpers=1, sorries=1)
        created = rescue.create_rescue_bundle(self.cfg, "a", "P55", partial_p, reason="timeout")
        self.assertTrue(created.get("ok"))
        self.assertEqual((rescue.get_rescue_bundle(self.cfg, "P55") or {}).get("status"), "open")

        full_proof = w_oma / "proofs" / "P55.lean"
        full_bytes = b"import Mathlib\n\ntheorem P55 : True := trivial\n"
        full_proof.write_bytes(full_bytes)

        with mock.patch("lts_fleet.submitter._call_run_upstream_lint", return_value=(0, "")), mock.patch(
            "lts_fleet.submitter.check_local_upstream_merged", return_value=None
        ), mock.patch("lts_fleet.submitter._sync_prereqs_to_submitters", return_value=True), contextlib.redirect_stdout(
            io.StringIO()
        ):
            rc = submitter.handoff_proof(self.cfg, "a", "P55")

        self.assertEqual(rc, 0)
        pending_jsons = list(self.cfg.paths.handoff_pending.glob("*.json"))
        self.assertEqual(len(pending_jsons), 1)
        # Rescue MUST remain open after handoff_proof (before submitter verification accepts it into done/).
        open_bundle = rescue.get_rescue_bundle(self.cfg, "P55")
        self.assertIsNotNone(open_bundle)
        self.assertEqual(open_bundle["status"], "open")

        # Once accepted into handoff/done/ (here via recovery promotion matching committed queue.tsv blob), rescue resolves.
        orig_name = pending_jsons[0].name
        proc_dst = self.cfg.paths.handoff_processing / f"submitter__{orig_name}"
        pending_jsons[0].replace(proc_dst)
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        (sub_oma / ".oma" / "batch" / "queue.tsv").write_text(
            f"{int(time.time())}\tproofs/P55.lean\t{_git_blob_sha1(full_bytes)}\tP55\n",
            encoding="utf-8",
        )
        with contextlib.redirect_stdout(io.StringIO()):
            rec = submitter._recover_orphaned_processing(self.cfg, "submitter", sub_oma, periodic=False)
        self.assertIn(orig_name, rec["promoted"])
        self.assertTrue((self.cfg.paths.handoff_done / orig_name).is_file())
        self.assertIsNone(rescue.get_rescue_bundle(self.cfg, "P55"))
        closed_json = self.cfg.paths.rescue_dir / "closed" / "P55.json"
        self.assertTrue(closed_json.is_file())
        self.assertEqual(json.loads(closed_json.read_text(encoding="utf-8"))["status"], "solved")

    def test_recover_atomic_journals_and_orphaned_processing_manifests(self) -> None:
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        bdir = sub_oma / ".oma" / "batch"
        bdir.mkdir(parents=True, exist_ok=True)
        now_i = int(time.time())

        # Part A: _recover_atomic_journals recognizes committed sent.tsv (cols[2]/cols[3]) and quarantined.tsv (+/- ISO).
        b1 = b"theorem P100 : True := trivial\n"
        b2 = b"theorem P101 : True := trivial\n"
        b3 = b"theorem P102 : True := trivial\n"
        s1, s2, s3 = _git_blob_sha1(b1), _git_blob_sha1(b2), _git_blob_sha1(b3)

        wt_p100 = sub_oma / "proofs" / "P100.lean"
        wt_p100.write_bytes(b1)
        (bdir / "sent.tsv").write_text(f"{now_i}\tsubmitter\tproofs/P100.lean\t{s1}\n", encoding="utf-8")
        (bdir / "quarantined.tsv").write_text(
            "\n".join(
                [
                    f"{now_i}\tproofs/P101.lean\t{s2}\tP101",
                    f"2026-01-01T00:00:00Z\t{now_i}\tproofs/P102.lean\t{s3}\tP102",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        submitter._write_atomic_journal(
            sub_oma,
            "j100.json",
            {
                "bundle": "j100.json",
                "owner": "submitter",
                "phase": "committing",
                "bundle_row_keys": [["proofs/P100.lean", s1, "P100"]],
                "worktree_backups": [{"path": "proofs/P100.lean", "existed": False}],
            },
        )
        submitter._write_atomic_journal(
            sub_oma,
            "j101.json",
            {
                "bundle": "j101.json",
                "owner": "submitter",
                "phase": "committing",
                "bundle_row_keys": [["proofs/P101.lean", s2, "P101"]],
            },
        )
        submitter._write_atomic_journal(
            sub_oma,
            "j102.json",
            {
                "bundle": "j102.json",
                "owner": "submitter",
                "phase": "committing",
                "bundle_row_keys": [["proofs/P102.lean", s3, "P102"]],
            },
        )

        with contextlib.redirect_stderr(io.StringIO()):
            recovered_j, deferred_j = submitter._recover_atomic_journals(self.cfg, sub_oma, safe_sub="submitter")
        self.assertEqual(recovered_j, [])
        self.assertEqual(deferred_j, set())
        self.assertTrue(wt_p100.is_file(), msg="Committed sent.tsv journal must not roll back worktree file")
        for bn in ("j100.json", "j101.json", "j102.json"):
            self.assertFalse(submitter._atomic_journal_path(sub_oma, bn).exists())

        # Part B: _recover_orphaned_processing respects deferred journals, site.tsv (receipt only),
        # quarantined.tsv / dropped.tsv, and handoff/raced/.
        def _stage_processing(orig_name: str, pid: str, content: bytes) -> str:
            st_name = f"st_{pid}.lean"
            (self.cfg.paths.handoff_pending / st_name).write_bytes(content)
            (self.cfg.paths.handoff_processing / f"submitter__{orig_name}").write_text(
                json.dumps(
                    {
                        "bundle_type": "single",
                        "problem": pid,
                        "solver": "a",
                        "proof_stage": st_name,
                        "sha256": hashlib.sha256(content).hexdigest(),
                    }
                ),
                encoding="utf-8",
            )
            return _git_blob_sha1(content)

        # 1) Deferred journal (live owner on another submitter or live batch lock): item stays in processing/
        _stage_processing("def_item.json", "P200", b"theorem P200 : True := trivial\n")
        submitter._write_atomic_journal(
            sub_oma,
            "def_item.json",
            {
                "bundle": "def_item.json",
                "owner": "submitter-live",
                "phase": "staging",
                "bundle_row_keys": [],
            },
        )
        # 2) Accepted site.tsv (`receipt ` prefix) -> promoted to done/
        _stage_processing("site_ok.json", "P201", b"theorem P201 : True := trivial\n")
        # 3) Rejected site.tsv (no `receipt ` prefix) -> NOT promoted, requeued to pending/
        _stage_processing("site_rej.json", "P202", b"theorem P202 : True := trivial\n")
        # 4) quarantined.tsv & dropped.tsv -> recorded terminal in failed/ with _lease_preserved=True
        sha_q = _stage_processing("quar_item.json", "P203", b"theorem P203 : True := trivial\n")
        sha_d = _stage_processing("drop_item.json", "P204", b"theorem P204 : True := trivial\n")
        # 5) handoff/raced/ duplicate -> unlinked from processing/, neither promoted nor requeued
        _stage_processing("raced_item.json", "P205", b"theorem P205 : True := trivial\n")
        self.cfg.paths.handoff_raced.mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.handoff_raced / "raced_item.json").write_text(json.dumps({"problem": "P205"}), encoding="utf-8")

        (bdir / "site.tsv").write_text(
            "\n".join(
                [
                    f"{now_i}\tsubmitter\tproofs/P201.lean\treceipt 4242",
                    f"{now_i}\tsubmitter\tproofs/P202.lean\tidentical_to_a_queued_receipt",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (bdir / "quarantined.tsv").write_text(f"{now_i}\tproofs/P203.lean\t{sha_q}\tP203\n", encoding="utf-8")
        (bdir / "dropped.tsv").write_text(f"{now_i}\tproofs/P204.lean\t{sha_d}\tP204\n", encoding="utf-8")

        with mock.patch("lts_fleet.submitter._daemon_owner_is_dead", return_value=False), contextlib.redirect_stdout(
            io.StringIO()
        ), contextlib.redirect_stderr(io.StringIO()):
            rec_out = submitter._recover_orphaned_processing(self.cfg, "submitter", sub_oma, periodic=False)

        self.assertIn("def_item.json", rec_out["journals_deferred"])
        self.assertTrue((self.cfg.paths.handoff_processing / "submitter__def_item.json").is_file())

        self.assertIn("site_ok.json", rec_out["promoted"])
        self.assertTrue((self.cfg.paths.handoff_done / "site_ok.json").is_file())

        self.assertIn("site_rej.json", rec_out["recovered"])
        self.assertTrue((self.cfg.paths.handoff_pending / "site_rej.json").is_file())
        self.assertFalse((self.cfg.paths.handoff_done / "site_rej.json").exists())

        self.assertIn("quar_item.json", rec_out["terminal"])
        self.assertIn("drop_item.json", rec_out["terminal"])
        quar_failed = json.loads((self.cfg.paths.handoff_failed / "quar_item.json").read_text(encoding="utf-8"))
        drop_failed = json.loads((self.cfg.paths.handoff_failed / "drop_item.json").read_text(encoding="utf-8"))
        self.assertTrue(quar_failed.get("_lease_preserved"))
        self.assertEqual(quar_failed.get("_status"), "quarantine_needs_attention")
        self.assertTrue(drop_failed.get("_lease_preserved"))
        self.assertEqual(drop_failed.get("_status"), "dropped_batch_row")

        self.assertFalse((self.cfg.paths.handoff_processing / "submitter__raced_item.json").exists())
        self.assertFalse((self.cfg.paths.handoff_pending / "raced_item.json").exists())
        self.assertFalse((self.cfg.paths.handoff_done / "raced_item.json").exists())

    def test_rescue_prune_eviction_order_versioned_writes_and_deferred_eviction(self) -> None:
        now = time.time()
        old_ts = now - 48.0 * 3600.0
        w_oma = self.cfg.paths.worker_oma("a")

        def _backdate_rescue(pid: str, ts: float, *, closed: bool = False) -> None:
            rdir = (self.cfg.paths.rescue_dir / "closed") if closed else self.cfg.paths.rescue_dir
            jp = rdir / f"{pid}.json"
            obj = json.loads(jp.read_text(encoding="utf-8"))
            obj["created_epoch"] = ts
            obj["updated_epoch"] = ts
            jp.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
            os.utime(jp, (ts, ts))

        # Part A: prune_stale_rescues(..., defect_only=True) keeps valid helper-bearing > 36h, retains closed/*.json, supports dry_run.
        p301 = self._write_partial_proof(w_oma / "proofs" / "P301.lean", helpers=1, sorries=1, tag="p301")
        p302 = self._write_partial_proof(w_oma / "proofs" / "P302.lean", helpers=0, sorries=1, tag="p302")
        p303 = self._write_partial_proof(w_oma / "proofs" / "P303.lean", helpers=1, sorries=1, tag="p303")
        p304 = self._write_partial_proof(w_oma / "proofs" / "P304.lean", helpers=1, sorries=1, tag="p304")
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "P301", p301)["ok"])
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "P302", p302, force=True)["ok"])
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "P303", p303)["ok"])
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "P304", p304)["ok"])
        self.assertTrue(rescue.resolve_rescue_bundle(self.cfg, "P304", status="solved", worker="a"))

        _backdate_rescue("P301", old_ts)
        _backdate_rescue("P302", old_ts)
        _backdate_rescue("P304", now - 72.0 * 3600.0, closed=True)
        self.assertTrue(
            claims.add_fleet_skip(
                self.cfg,
                "P303",
                "a",
                "false_statement: verified counterexample",
                permanent=True,
            )
        )

        dry_cnt = rescue.prune_stale_rescues(self.cfg, max_age_hours=36.0, defect_only=True, dry_run=True, now=now)
        self.assertEqual(dry_cnt, 2)
        self.assertTrue((self.cfg.paths.rescue_dir / "P302.json").is_file())
        self.assertTrue((self.cfg.paths.rescue_dir / "P303.json").is_file())

        pruned_cnt = rescue.prune_stale_rescues(self.cfg, max_age_hours=36.0, defect_only=True, dry_run=False, now=now)
        self.assertEqual(pruned_cnt, 2)
        self.assertIsNotNone(rescue.get_rescue_bundle(self.cfg, "P301"))
        self.assertIsNone(rescue.get_rescue_bundle(self.cfg, "P302"))
        self.assertIsNone(rescue.get_rescue_bundle(self.cfg, "P303"))
        self.assertTrue((self.cfg.paths.rescue_dir / "closed" / "P304.json").is_file())

        # Clean P301 before Part B
        rescue.resolve_rescue_bundle(self.cfg, "P301", status="abandoned", worker="a", force=True)

        # Part B: enforce_rescue_cap evicts 0-helper shallow bundle ahead of deep helper-bearing bundle.
        p401 = self._write_partial_proof(w_oma / "proofs" / "P401.lean", helpers=0, sorries=1, tag="p401")
        p402 = self._write_partial_proof(w_oma / "proofs" / "P402.R1.R2.lean", helpers=2, sorries=1, tag="p402")
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "P401", p401, force=True)["ok"])
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "P402.R1.R2", p402)["ok"])
        self.assertEqual(rescue.enforce_rescue_cap(self.cfg, max_open=1), 1)
        self.assertIsNone(rescue.get_rescue_bundle(self.cfg, "P401"))
        self.assertIsNotNone(rescue.get_rescue_bundle(self.cfg, "P402.R1.R2"))
        rescue.resolve_rescue_bundle(self.cfg, "P402.R1.R2", status="abandoned", worker="a", force=True)

        # Part C: Versioned .lean filename on update preserves prior checkpoint if crash occurs before JSON commit.
        p501_v1 = self._write_partial_proof(w_oma / "proofs" / "P501_v1.lean", helpers=1, sorries=2, tag="v1")
        p501_v2 = self._write_partial_proof(w_oma / "proofs" / "P501_v2.lean", helpers=2, sorries=1, tag="v2")
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "P501", p501_v1)["ok"])
        b_v1 = rescue.get_rescue_bundle(self.cfg, "P501")
        assert b_v1 is not None
        orig_lean_file = b_v1["lean_file"]
        orig_lean_bytes = Path(b_v1["lean_path"]).read_bytes()

        with mock.patch("lts_fleet.rescue.atomic_write_text", side_effect=OSError("simulated crash before json commit")):
            with self.assertRaises(OSError):
                rescue.create_rescue_bundle(self.cfg, "a", "P501", p501_v2)

        b_after_crash = rescue.get_rescue_bundle(self.cfg, "P501")
        assert b_after_crash is not None
        self.assertEqual(b_after_crash["lean_file"], orig_lean_file)
        self.assertEqual(Path(b_after_crash["lean_path"]).read_bytes(), orig_lean_bytes)

        # Succeeding update writes a versioned filename and replaces cleanly.
        up_res = rescue.create_rescue_bundle(self.cfg, "a", "P501", p501_v2)
        self.assertTrue(up_res["ok"])
        self.assertNotEqual(up_res["bundle"]["lean_file"], orig_lean_file)
        self.assertTrue(up_res["bundle"]["lean_file"].startswith("P501."))
        self.assertFalse((self.cfg.paths.rescue_dir / orig_lean_file).exists())

        # Part D: Deferred eviction until commit succeeds (simulated crash keeps existing bundle intact).
        rescue.resolve_rescue_bundle(self.cfg, "P501", status="abandoned", worker="a", force=True)
        p601 = self._write_partial_proof(w_oma / "proofs" / "P601.lean", helpers=0, sorries=1, tag="p601")
        p602 = self._write_partial_proof(w_oma / "proofs" / "P602.lean", helpers=1, sorries=1, tag="p602")
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "P601", p601, force=True)["ok"])
        with mock.patch.object(rescue, "_MAX_OPEN_RESCUES", 1), mock.patch(
            "lts_fleet.rescue.atomic_write_text", side_effect=OSError("simulated commit failure")
        ):
            with self.assertRaises(OSError):
                rescue.create_rescue_bundle(self.cfg, "a", "P602", p602)
        self.assertIsNotNone(rescue.get_rescue_bundle(self.cfg, "P601"))

    def test_cli_rescue_show_resolve_and_prune_guards(self) -> None:
        w_oma = self.cfg.paths.worker_oma("a")
        p701 = self._write_partial_proof(w_oma / "proofs" / "P701.lean", helpers=1, sorries=1, tag="p701")
        p702 = self._write_partial_proof(w_oma / "proofs" / "P702.lean", helpers=1, sorries=1, tag="p702")
        p703 = self._write_partial_proof(w_oma / "proofs" / "P703.lean", helpers=0, sorries=1, tag="p703")
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "P701", p701)["ok"])
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "P702", p702)["ok"])
        self.assertTrue(rescue.create_rescue_bundle(self.cfg, "a", "P703", p703, force=True)["ok"])
        self.assertIsNotNone(rescue.claim_rescue_bundle(self.cfg, "a", "P701"))

        old_ts = time.time() - 48.0 * 3600.0
        for pid in ("P702", "P703"):
            jp = self.cfg.paths.rescue_dir / f"{pid}.json"
            obj = json.loads(jp.read_text(encoding="utf-8"))
            obj["created_epoch"] = old_ts
            obj["updated_epoch"] = old_ts
            jp.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
            os.utime(jp, (old_ts, old_ts))

        def _run_cli(argv: list[str]) -> tuple[int, str, str]:
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = cli_main(["--config", str(self.cfg_path), *argv])
            return rc, out_buf.getvalue(), err_buf.getvalue()

        # 1. Simultaneous --problem and positional target rejected (exit 2) for both show and resolve.
        rc_show, _, err_show = _run_cli(["rescue", "show", "--problem", "P701", "P701"])
        self.assertEqual(rc_show, 2)
        self.assertIn("cannot specify both", err_show.lower())

        rc_res_both, _, err_res_both = _run_cli(["rescue", "resolve", "--problem", "P701", "P701"])
        self.assertEqual(rc_res_both, 2)
        self.assertIn("cannot specify both", err_res_both.lower())

        # 2. Foreign claim/lock refused without --force, allowed with --force.
        rc_refused, _, err_refused = _run_cli(["rescue", "resolve", "--problem", "P701", "--status", "abandoned", "--worker", "b"])
        self.assertEqual(rc_refused, 1)
        self.assertIn("RESCUE_RESOLVE_REFUSED", err_refused)
        self.assertIsNotNone(rescue.get_rescue_bundle(self.cfg, "P701"))

        rc_forced, out_forced, _ = _run_cli(
            ["rescue", "resolve", "--problem", "P701", "--status", "abandoned", "--worker", "b", "--force"]
        )
        self.assertEqual(rc_forced, 0)
        self.assertIn("RESCUE_RESOLVED", out_forced)
        self.assertIsNone(rescue.get_rescue_bundle(self.cfg, "P701"))

        # 3. rescue prune rejects --hours < 1.0 without --force (exit 2).
        rc_floor, _, err_floor = _run_cli(["rescue", "prune", "--hours", "0.5"])
        self.assertEqual(rc_floor, 2)
        self.assertIn("1.0h", err_floor)

        # 4. rescue prune defaults to 36h and supports --dry-run and --defect-only.
        rc_dry, out_dry, _ = _run_cli(["rescue", "prune", "--dry-run", "--json"])
        self.assertEqual(rc_dry, 0)
        dry_obj = json.loads(out_dry)
        self.assertEqual(dry_obj["max_age_hours"], 36.0)
        self.assertTrue(dry_obj["dry_run"])
        self.assertEqual(dry_obj["pruned"], 0)
        self.assertEqual(dry_obj["would_prune"], 2)
        self.assertIsNotNone(rescue.get_rescue_bundle(self.cfg, "P702"))
        self.assertIsNotNone(rescue.get_rescue_bundle(self.cfg, "P703"))

        rc_def, out_def, _ = _run_cli(["rescue", "prune", "--defect-only", "--json"])
        self.assertEqual(rc_def, 0)
        def_obj = json.loads(out_def)
        self.assertEqual(def_obj["max_age_hours"], 36.0)
        self.assertTrue(def_obj["defect_only"])
        self.assertEqual(def_obj["pruned"], 1)
        self.assertIsNotNone(rescue.get_rescue_bundle(self.cfg, "P702"))
        self.assertIsNone(rescue.get_rescue_bundle(self.cfg, "P703"))


# =============================================================================
# 4. Deadlocks, MCP Restart, Auth-Switch & Service Snapshot/Settings Suite
# =============================================================================


class DeadlocksMcpRestartAndServiceTests(_IsolatedFleetTestCase):
    """Verify overseer wake guards, fast-wake backoff, Codex auth switch recovery, MCP restart, and service semantics."""

    def _configure_codex_pool(self, workers: list[str]) -> None:
        self.cfg.data["pools"] = [
            {
                "name": "codex",
                "harness": "codex",
                "model": "default",
                "workers": len(workers),
                "worker_names": list(workers),
                "tier": "any",
            }
        ]
        self.cfg.save()
        for w in workers:
            (self.cfg.paths.worker_oma(w) / "proofs").mkdir(parents=True, exist_ok=True)
            self.cfg.paths.worker_fc(w).mkdir(parents=True, exist_ok=True)

    def test_overseer_loop_ignores_unrelated_wake_and_rc0_and_fast_wake_backs_off(self) -> None:
        self._configure_codex_pool(["a", "b"])
        wake_path = self.cfg.paths.daemons_dir / "overseer_codex.wake"
        wake_path.parent.mkdir(parents=True, exist_ok=True)
        wake_path.write_text(json.dumps({"reason": "manual_nudge", "ts": time.time()}), encoding="utf-8")

        stopped_pool_rt = {
            "pools": [
                {
                    "name": "codex",
                    "harness": "codex",
                    "paused": False,
                    "cooling_down": False,
                    "binary_available": True,
                    "running_count": 0,
                    "workers": [
                        {"worker": "a", "running": False, "cooling_down": False, "stale": False, "exit_code": None},
                        {"worker": "b", "running": False, "cooling_down": False, "stale": False, "exit_code": 0},
                    ],
                }
            ]
        }
        rc0_stale_rt = {
            "pools": [
                {
                    "name": "codex",
                    "harness": "codex",
                    "paused": False,
                    "cooling_down": False,
                    "binary_available": True,
                    "running_count": 0,
                    "workers": [
                        {"worker": "a", "running": False, "cooling_down": False, "stale": True, "exit_code": 0},
                        {"worker": "b", "running": False, "cooling_down": False, "stale": False, "exit_code": 0},
                    ],
                }
            ]
        }

        for rt_fixture in (stopped_pool_rt, rc0_stale_rt):
            wake_path.write_text(json.dumps({"reason": "manual_nudge", "ts": time.time()}), encoding="utf-8")
            with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="/bin/codex"), mock.patch(
                "lts_fleet.harnesses.dispatch.codex_global_auth_changed", return_value=(False, "")
            ), mock.patch(
                "lts_fleet.harnesses.dispatch.prepare_fleet_codex_home_with_status",
                return_value={"auth_updated": False, "auth_error": ""},
            ), mock.patch(
                "lts_fleet.harnesses.dispatch.pool_runtime_status", return_value=rt_fixture
            ), mock.patch(
                "lts_fleet.harnesses.dispatch.start_pool_workers"
            ) as mock_start, mock.patch(
                "lts_fleet.harnesses.dispatch.build_overseer_launch_bundle",
                return_value={"command": [], "binary_available": False, "prompt_path": ""},
            ):
                rc = dispatch.run_overseer_loop(self.cfg, "codex", max_cycles=1)
                self.assertEqual(rc, 0)
                mock_start.assert_not_called()

        # _hygiene_fast_wake_needed returns True for crashed worker, then backs off after failing start in run_hygiene_tick.
        self._configure_codex_pool(["a"])
        rec_p = self.cfg.paths.daemons_dir / "pool_codex_a.json"
        rec_p.write_text(
            json.dumps(
                {
                    "pool": "codex",
                    "worker": "a",
                    "harness": "codex",
                    "pid": 99999999,
                    "boot_id": "stale-boot",
                    "exit_code": 1,
                }
            ),
            encoding="utf-8",
        )
        state: dict[str, object] = {}
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="/bin/codex"):
            self.assertTrue(hygiene._hygiene_fast_wake_needed(self.cfg, state))

        crashed_rt = {
            "pools": [
                {
                    "name": "codex",
                    "harness": "codex",
                    "paused": False,
                    "cooling_down": False,
                    "binary_available": True,
                    "running_count": 0,
                    "workers": [
                        {
                            "worker": "a",
                            "running": False,
                            "cooling_down": False,
                            "stale": True,
                            "exit_code": 1,
                            "record_path": str(rec_p),
                        }
                    ],
                }
            ]
        }
        now = time.time()
        fake_audit = {
            "ts_epoch": now,
            "window_minutes": 20,
            "workers": [],
            "fleet_flags": ["NO_AUTO_FLAGS"],
            "submitter": {"handoff": {"pending": 0, "processing": 0, "done": 0, "failed": 0}, "heartbeats": {}},
        }
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="/bin/codex"), mock.patch(
            "lts_fleet.harnesses.dispatch.pool_runtime_status", return_value=crashed_rt
        ), mock.patch(
            "lts_fleet.harnesses.dispatch.overseer_runtime_status",
            return_value={"overseers": [], "running_overseers": 0, "stray_records": []},
        ), mock.patch(
            "lts_fleet.harnesses.dispatch.start_pool_workers",
            return_value={"ok": False, "workers": [{"worker": "a", "status": "failed"}]},
        ), mock.patch("lts_fleet.overseer.run_audit", return_value=fake_audit), mock.patch(
            "lts_fleet.setup_init.auto_heal_workspace", return_value=[]
        ), mock.patch("lts_fleet.setup_init.recover_interrupted_workspace", return_value={}):
            state["last_prune_epoch"] = now
            hygiene.run_hygiene_tick(self.cfg, state=state)

        self.assertIn("codex:a", state.get("worker_auto_restarts", {}))
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="/bin/codex"):
            self.assertFalse(hygiene._hygiene_fast_wake_needed(self.cfg, state))

    def test_codex_four_worker_auth_switch_recovery_via_public_api(self) -> None:
        self._configure_codex_pool(["a", "b", "c", "d"])
        global_codex_dir = self.fake_home / ".codex"
        global_codex_dir.mkdir(parents=True, exist_ok=True)
        global_auth = global_codex_dir / "auth.json"
        global_auth.write_text(json.dumps({"tokens": {"id_token": "account-one"}}), encoding="utf-8")

        codex_home.prepare_fleet_codex_home(self.cfg, prune_sqlite=False)
        old_sha = hashlib.sha256(global_auth.read_bytes()).hexdigest()

        # Put pool into auth-paused + cooldown + auth_waiting state.
        dispatch.set_pool_paused(self.cfg, "codex", reason="auth quota exhausted")
        claims.set_worker_cooldown(self.cfg, worker="a", seconds=3600, reason="auth_401")
        hyg_state_path = self.cfg.paths.claims_dir / ".hygiene_state.json"
        hyg_state_path.write_text(
            json.dumps(
                {
                    "auth_waiting_pools": {
                        "codex": {"harness": "codex", "reason": "401", "failed_sha": old_sha, "since_epoch": time.time() - 60}
                    }
                }
            ),
            encoding="utf-8",
        )

        # Public clear_harness_auth_recovery_state clears cooldowns, auth pause, and auth_waiting_pools.
        cleared = dispatch.clear_harness_auth_recovery_state(self.cfg, "codex", reason="codex_auth_switched")
        self.assertIn("codex", cleared["unpaused_pools"])
        self.assertIn("codex", cleared["cleared_auth_waiting"])
        self.assertEqual(claims.get_active_cooldowns(self.cfg, prune_expired=False)["workers"], {})

        # Simulate 4-worker Codex pool switching global auth.json and recovering all 4 workers across 2 hygiene ticks.
        global_auth.write_text(json.dumps({"tokens": {"id_token": "account-two"}}), encoding="utf-8")
        running_workers: set[str] = set()
        hyg_state: dict[str, object] = {
            "auth_waiting_pools": {
                "codex": {"harness": "codex", "reason": "401", "failed_sha": old_sha, "since_epoch": time.time() - 60}
            },
            "last_prune_epoch": time.time(),
        }

        def _fake_pool_rt(_cfg):
            w_entries = []
            for wid in ("a", "b", "c", "d"):
                is_run = wid in running_workers
                w_entries.append(
                    {
                        "worker": wid,
                        "running": is_run,
                        "cooling_down": False,
                        "stale": not is_run,
                        "exit_code": None if is_run else 1,
                    }
                )
            return {
                "pools": [
                    {
                        "name": "codex",
                        "harness": "codex",
                        "paused": False,
                        "cooling_down": False,
                        "binary_available": True,
                        "running_count": len(running_workers),
                        "workers": w_entries,
                    }
                ]
            }

        def _fake_start(_cfg, pool_name, *, workers=None):
            started = sorted(workers or [])
            running_workers.update(started)
            return {"ok": True, "pool": pool_name, "workers": [{"worker": w, "status": "started"} for w in started]}

        now = time.time()
        fake_audit = {
            "ts_epoch": now,
            "window_minutes": 20,
            "workers": [],
            "fleet_flags": ["NO_AUTO_FLAGS"],
            "submitter": {"handoff": {"pending": 0, "processing": 0, "done": 0, "failed": 0}, "heartbeats": {}},
        }
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="/bin/codex"), mock.patch(
            "lts_fleet.harnesses.dispatch.pool_runtime_status", side_effect=_fake_pool_rt
        ), mock.patch(
            "lts_fleet.harnesses.dispatch.overseer_runtime_status",
            return_value={"overseers": [], "running_overseers": 0, "stray_records": []},
        ), mock.patch("lts_fleet.harnesses.dispatch.start_pool_workers", side_effect=_fake_start), mock.patch(
            "lts_fleet.harnesses.dispatch.wake_harness_overseer", return_value=True
        ), mock.patch("lts_fleet.overseer.run_audit", return_value=fake_audit), mock.patch(
            "lts_fleet.setup_init.auto_heal_workspace", return_value=[]
        ), mock.patch("lts_fleet.setup_init.recover_interrupted_workspace", return_value={}):
            # Tick 1 syncs new auth and wakes the per-tick cap (3 workers).
            hygiene.run_hygiene_tick(self.cfg, state=hyg_state)
            self.assertEqual(len(running_workers), 3)
            # Tick 2 wakes the 4th remaining worker cleanly.
            hygiene.run_hygiene_tick(self.cfg, state=hyg_state)
            self.assertEqual(running_workers, {"a", "b", "c", "d"})

    def test_restart_fleet_preserves_mcp_endpoint_and_down_mcp_unlinks_it(self) -> None:
        my_pid = os.getpid()
        boot_id = host_boot_id()
        proc_start = process_start_id(my_pid)

        mcp_rec_path = self.cfg.paths.daemons_dir / "mcp.json"
        mcp_rec_path.parent.mkdir(parents=True, exist_ok=True)
        mcp_rec_path.write_text(
            json.dumps(
                {
                    "name": "mcp",
                    "kind": "mcp",
                    "pid": my_pid,
                    "boot_id": boot_id,
                    "proc_start": proc_start,
                }
            ),
            encoding="utf-8",
        )
        ep_path = daemon_ctl.mcp_endpoint_path(self.cfg)
        ep_payload = {
            "pid": my_pid,
            "boot_id": boot_id,
            "proc_start": proc_start,
            "port": 41234,
            "url": "http://127.0.0.1:41234/mcp",
            "solver_token": "sol-tok-keep-123",
            "overseer_token": "ov-tok-keep-456",
        }
        ep_path.write_text(json.dumps(ep_payload), encoding="utf-8")

        preserve_seen_during_stop: list[bool] = []
        up_scopes: list[str] = []

        def _fake_stop(meta, **kwargs):
            preserve_seen_during_stop.append(daemon_ctl.mcp_endpoint_preserve_path(self.cfg).is_file())
            return {"ok": True, "status": "stopped", "pid": meta.get("pid")}

        def _fake_up(_cfg, *, only="all", **kwargs):
            up_scopes.append(only)
            return {"ok": True, "daemons": [{"name": only, "status": "started"}], "warnings": []}

        with mock.patch("lts_fleet.daemon_ctl._stop_verified_daemon", side_effect=_fake_stop), mock.patch(
            "lts_fleet.daemon_ctl._up_fleet_unlocked", side_effect=_fake_up
        ), mock.patch("lts_fleet.daemon_ctl._maybe_sync_missing_worktrees", return_value=""):
            res = daemon_ctl.restart_fleet(self.cfg, only="all")

        self.assertTrue(res["ok"])
        self.assertTrue(any(preserve_seen_during_stop), msg="Expected preserve sentinel during restart_fleet stop")
        self.assertEqual(up_scopes, ["all", "mcp"])
        self.assertTrue(ep_path.is_file(), msg="restart_fleet(only='all') must preserve mcp_endpoint.json")
        preserved = json.loads(ep_path.read_text(encoding="utf-8"))
        self.assertEqual(preserved["port"], 41234)
        self.assertEqual(preserved["solver_token"], "sol-tok-keep-123")
        self.assertEqual(preserved["overseer_token"], "ov-tok-keep-456")
        self.assertFalse(daemon_ctl.mcp_endpoint_preserve_path(self.cfg).exists())

        # Explicit down_fleet(only="mcp") unlinks mcp_endpoint.json.
        mcp_rec_path.write_text(
            json.dumps(
                {
                    "name": "mcp",
                    "kind": "mcp",
                    "pid": my_pid,
                    "boot_id": boot_id,
                    "proc_start": proc_start,
                }
            ),
            encoding="utf-8",
        )
        with mock.patch(
            "lts_fleet.daemon_ctl._stop_verified_daemon",
            return_value={"ok": True, "status": "stopped", "pid": my_pid},
        ):
            down_res = daemon_ctl.down_fleet(self.cfg, only="mcp")
        self.assertTrue(down_res["ok"])
        self.assertFalse(ep_path.exists())

    def test_service_save_settings_local_nodes_noop_and_snapshot_overlay_semantics(self) -> None:
        # Part A: save_settings changing local nodes from default single local node to [] triggers NO daemon/pool restarts.
        self.cfg.data["backend"] = {
            "provider": "local",
            "fallback_local": True,
            "nodes": [{"id": "local", "transport": "local", "tags": ["default"]}],
            "options": {},
        }
        self.cfg.save()
        svc = FleetService(self.cfg_path)

        payload = {
            "schema_version": 2,
            "github_handle": "testuser",
            "aggressiveness": "balanced",
            "pools": self.cfg.data["pools"],
            "resources": self.cfg.data["resources"],
            "submission": self.cfg.data["submission"],
            "discovery": self.cfg.data["discovery"],
            "hygiene": self.cfg.data["hygiene"],
            "overseer": self.cfg.data["overseer"],
            "backend": {
                "provider": "local",
                "fallback_local": True,
                "nodes": [],
                "options": {},
            },
            "tools": self.cfg.data["tools"],
        }
        live_dstat = {
            "running_total": 2,
            "running_count": 2,
            "daemons": [
                {"name": "hygiene", "kind": "hygiene", "running": True, "pid": 111},
                {"name": "submitter", "kind": "submitter", "running": True, "pid": 222},
            ],
        }
        live_pools = {
            "pools": [{"name": "default", "running_count": 2, "workers": [{"worker": "a", "running": True}]}]
        }
        live_ov = {"running_overseers": 0, "overseers": [], "stray_records": []}

        with mock.patch("lts_fleet.service.daemon_status", return_value=live_dstat), mock.patch(
            "lts_fleet.service.pool_runtime_status", return_value=live_pools
        ), mock.patch("lts_fleet.service.overseer_runtime_status", return_value=live_ov):
            save_res = svc.save_settings(payload, auto_regen_prompts=False)

        self.assertTrue(save_res["ok"], msg=f"save_settings failed: {save_res}")
        impact = save_res["reload_impact"]
        self.assertFalse(impact["needs_daemon_restart"])
        self.assertEqual(impact["daemons_to_restart"], [])
        self.assertEqual(impact["affected_running_pools"], [])

        # Part B: Snapshot overlay honors 3600s STALE_PROCESSING slot grace, preserves stale heartbeat
        # liveness on hung live submitters, and includes sent in pending_handoff_total.
        now = time.time()
        cfg_now = FleetConfig.load(explicit_path=self.cfg_path, allow_corrupt=False)
        snap_path = cfg_now.paths.claims_dir / "hygiene_snapshot.json"
        live_ext_daemons = {
            "running_total": 1,
            "running_count": 1,
            "daemons": [{"name": "submitter", "kind": "submitter", "running": True, "pid": 12345}],
        }

        def _write_snap(*, slot_live: bool, oldest_proc: float, hb_state: str, hb_age: float) -> None:
            snap_obj = {
                "ts_epoch": now,
                "window_minutes": 20,
                "backend": "local",
                "backend_provider": "local",
                "workers": [],
                "fleet_flags": ["NO_AUTO_FLAGS"],
                "host": {"aggressiveness": cfg_now.aggressiveness, "compile_slots_active": 1 if slot_live else 0},
                "submitter": {
                    "submitter_slot_live": slot_live,
                    "oldest_processing_sec": oldest_proc,
                    "handoff": {"pending": 0, "processing": 1, "done": 0, "failed": 0},
                    "batch": {"per_repo_unsent": {}},
                    "heartbeats": {
                        "submitter": {
                            "alive": True,
                            "state": hb_state,
                            "age_sec": hb_age,
                            "pid": 12345,
                        }
                    },
                },
            }
            snap_path.write_text(json.dumps(snap_obj), encoding="utf-8")
            os.utime(snap_path, (now + 1.0, now + 1.0))

        fake_rt_metrics = {
            "pending_proofs_queued": 2,
            "pending_proofs_uploading": 1,
            "pending_proofs_sent": 4,
            "verified_solves_total": 10,
        }

        with mock.patch("lts_fleet.service.extended_daemon_status", return_value=live_ext_daemons), mock.patch.object(
            svc, "_get_backend_health_for_cfg", return_value={"ok": True, "provider": "local"}
        ), mock.patch(
            "lts_fleet.service.compute_realtime_metrics", side_effect=lambda *a, **k: dict(fake_rt_metrics)
        ), mock.patch("lts_fleet.service.pool_runtime_status", return_value={"pools": []}), mock.patch(
            "lts_fleet.service.overseer_runtime_status",
            return_value={"overseers": [], "running_overseers": 0, "stray_records": []},
        ):
            # Case 1: Active compile slot grants 3600s grace (3000s processing + verifying hb is alive & not stale).
            _write_snap(slot_live=True, oldest_proc=3000.0, hb_state="verifying", hb_age=3000.0)
            ov1 = svc.get_overview()
            self.assertTrue(ov1["audit"]["from_snapshot"])
            self.assertTrue(ov1["audit"]["submitter"]["heartbeats"]["submitter"]["alive"])
            self.assertFalse(any(f.startswith("STALE_PROCESSING") for f in ov1["audit"]["fleet_flags"]))
            # pending_handoff_total includes sent (2 + 1 + 4 = 7) while in_flight_count stays 2 + 1 = 3.
            self.assertEqual(ov1["realtime_metrics"]["in_flight_count"], 3)
            self.assertEqual(ov1["realtime_metrics"]["pending_handoff_total"], 7)

            # Case 2: Hung live submitter (PID alive, but idle heartbeat age 400s >= 300s) preserves alive=False and flags STALE_PROCESSING.
            _write_snap(slot_live=False, oldest_proc=100.0, hb_state="idle", hb_age=400.0)
            ov2 = svc.get_overview()
            self.assertTrue(ov2["audit"]["from_snapshot"])
            self.assertFalse(ov2["audit"]["submitter"]["heartbeats"]["submitter"]["alive"])
            self.assertIn("STALE_PROCESSING (1)", ov2["audit"]["fleet_flags"])


if __name__ == "__main__":
    unittest.main()
