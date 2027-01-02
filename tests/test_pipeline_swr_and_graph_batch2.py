"""Strictly offline regression suite for backend routing, Lean ops, claims/CLI, service SWR, and solver graph."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet import (
    backend as backend_mod,
    claims as claims_mod,
    cli as cli_mod,
    config as config_mod,
    gui_server as gui_server_mod,
    http_util,
    hygiene as hygiene_mod,
    lean_ops as lean_ops_mod,
    resources as resources_mod,
    service as service_mod,
    solver_graph,
    submitter as submitter_mod,
)
from lts_fleet.backend import (
    CompileRequest,
    CompileResult,
    LocalBackend,
    VerifyRequest,
    VerifyResult,
    _activate_workspace_plugins,
    _is_verified_user_private_group,
    ancestor_stage_lock_path,
)
from lts_fleet.backends import http_worker as http_worker_mod
from lts_fleet.backends import hybrid as hybrid_mod
from lts_fleet.backends import ssh_offload as ssh_offload_mod
from lts_fleet.backends.http_worker import HTTPCompileBackend
from lts_fleet.backends.hybrid import HybridBackend
from lts_fleet.backends.ssh_offload import SSHCompileBackend
from lts_fleet.config import DEFAULT_MAX_NON_PROOF_BYTES, FleetConfig
from lts_fleet.gui_server import create_gui_server
from lts_fleet.resources import ManagedProcResult
from lts_fleet.service import FleetService

_ENV_KEYS_TO_STRIP: tuple[str, ...] = (
    "OMA_GITHUB_HANDLE",
    "LTS_AGGRESSIVENESS",
    "LTS_FLEET_CONFIG",
    "OMA_SUBMIT",
    "OMA_SUBMIT_KEY",
    "ELAN_HOME",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_HOST",
    "LTS_WORKER_TOKEN",
    "LTS_UI_PREFS_PATH",
    "LTS_FLEET_ALLOW_PLUGINS",
    "LTS_FLEET_TRUSTED_PLUGIN_ROOTS",
    "GIT_CURL_VERBOSE",
    "GIT_TRACE_CURL",
    "GIT_TRACE_CURL_NO_DATA",
    "GIT_TRACE_CONFIG",
    "GIT_TRACE_PACKET",
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
    "GEMINI_CLI_HOME",
)


class _LoopbackHttpClient:
    """Thin stdlib HTTP client preserving status codes, headers, and bodies without redirects."""

    def __init__(self, host: str, port: int) -> None:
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
        max_attempts = 3 if (sys.platform == "win32" and body) else 1
        for attempt in range(max_attempts):
            conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
            try:
                conn.request(method, path, body=body, headers=dict(headers or {}))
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


def _make_fleet_config(
    ws: Path,
    *,
    handle: str = "testuser",
    worker_names: list[str] | None = None,
    backend_cfg: dict[str, Any] | None = None,
    overseer_cfg: dict[str, Any] | None = None,
    save: bool = True,
) -> FleetConfig:
    ws.mkdir(parents=True, exist_ok=True)
    names = list(worker_names) if worker_names is not None else ["a", "b"]
    data: dict[str, Any] = {
        "schema_version": 2,
        "workspace_dir": str(ws),
        "github_handle": handle,
        "aggressiveness": "balanced",
        "pools": [
            {
                "name": "default",
                "harness": "claude-code",
                "mode": "mcp_attached",
                "workers": len(names),
                "worker_names": names,
                "tier": "any",
            }
        ],
        "submission": {
            "mode": "site",
            "submitters": 1,
        },
        "backend": backend_cfg
        if backend_cfg is not None
        else {
            "provider": "local",
            "fallback_local": True,
            "nodes": [],
        },
        "hygiene": {"enabled": True, "interval_sec": 60},
    }
    if overseer_cfg is not None:
        data["overseer"] = overseer_cfg
    cfg_path = ws / "fleet.config.json"
    cfg = FleetConfig(data, cfg_path)
    if save:
        cfg.save()
    cfg.paths.ensure_runtime_dirs()
    return cfg


def _init_fake_oma_and_fc(oma_dir: Path, fc_dir: Path) -> None:
    (oma_dir / "tools").mkdir(parents=True, exist_ok=True)
    (oma_dir / "data").mkdir(parents=True, exist_ok=True)
    (oma_dir / "proofs").mkdir(parents=True, exist_ok=True)
    (oma_dir / "reductions").mkdir(parents=True, exist_ok=True)
    (oma_dir / "statements").mkdir(parents=True, exist_ok=True)
    (oma_dir / ".oma" / "batch").mkdir(parents=True, exist_ok=True)
    (oma_dir / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\n# verdict.json\n", encoding="utf-8")
    (oma_dir / "tools" / "lint.py").write_text("import sys; sys.exit(0)\n", encoding="utf-8")
    (oma_dir / "data" / "catalog.json").write_text(json.dumps({"problems": []}), encoding="utf-8")
    fc_dir.mkdir(parents=True, exist_ok=True)
    (fc_dir / "lean-toolchain").write_text("leanprover/lean4:v4.20.0\n", encoding="utf-8")
    (fc_dir / "lakefile.toml").write_text('name = "fc"\n', encoding="utf-8")


class _IsolatedFleetTestCase(unittest.TestCase):
    """Base TestCase with temp workspace and stripped plugin/fleet environment variables."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.ws = self.root / "ws"
        self.ws.mkdir(parents=True, exist_ok=True)

        clean_env = {k: v for k, v in os.environ.items() if k not in _ENV_KEYS_TO_STRIP}
        clean_env["LTS_UI_PREFS_PATH"] = str(self.root / "ui_prefs.json")
        env_patch = mock.patch.dict(os.environ, clean_env, clear=True)
        env_patch.start()
        self.addCleanup(env_patch.stop)


# =============================================================================
# 1. backend.py, backends/*, submitter.py
# =============================================================================


class TestBackendRoutingAndSubmitterScopes(_IsolatedFleetTestCase):
    def test_local_verify_c2_missing_ancestor_no_nameerror_and_no_hybrid_cooldown_poison(self) -> None:
        cfg = _make_fleet_config(
            self.ws,
            backend_cfg={
                "provider": "hybrid",
                "fallback_local": False,
                "nodes": [
                    {"id": "local-node", "transport": "local", "tags": ["default"]},
                ],
            },
        )
        oma_dir = cfg.paths.submitter_oma("submitter")
        fc_dir = cfg.paths.submitter_fc("submitter")
        _init_fake_oma_and_fc(oma_dir, fc_dir)

        # Target is a -c2 correction whose on-disk ancestor statements/erdos-1.lean is absent.
        (oma_dir / "statements" / "erdos-1-c2.lean").write_text("-- c2 statement\n", encoding="utf-8")
        proof_path = oma_dir / "proofs" / "erdos-1-c2.lean"
        proof_path.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        anc_path = oma_dir / "statements" / "erdos-1.lean"
        self.assertFalse(anc_path.exists())

        anc_bytes = b"-- recovered ancestor erdos-1\n"
        seen_anc_bytes: list[bytes] = []

        def _fake_subprocess(cmd: list[str], **kwargs: Any) -> ManagedProcResult:
            self.assertTrue(anc_path.is_file(), "ancestor statement should be staged before oma.sh runs")
            seen_anc_bytes.append(anc_path.read_bytes())
            verdict = oma_dir / ".oma" / "verdict.json"
            verdict.parent.mkdir(parents=True, exist_ok=True)
            verdict.write_text(
                json.dumps({"file": "proofs/erdos-1-c2.lean", "verdict": "accepted"}),
                encoding="utf-8",
            )
            return ManagedProcResult(returncode=0, stdout="accepted", stderr="")

        req = VerifyRequest(
            submitter_name="submitter",
            problem_id="erdos-1-c2",
            proof_path=proof_path,
            oma_dir=oma_dir,
            fc_dir=fc_dir,
            check_only=True,
        )

        # Direct LocalBackend.verify() check
        local_be = LocalBackend(cfg)
        with (
            mock.patch.object(cfg, "resolve_bash", return_value="/bin/bash"),
            mock.patch.object(cfg, "resolve_oma_env", return_value={"OMA_SANDBOX": "off"}),
            mock.patch.object(lean_ops_mod, "read_oma_git_blob", return_value=anc_bytes),
            mock.patch.object(backend_mod, "run_managed_subprocess", side_effect=_fake_subprocess),
        ):
            res_local = local_be.verify(req)

        self.assertEqual(res_local.exit_code, 0)
        self.assertEqual(res_local.backend_name, "local")
        self.assertEqual(seen_anc_bytes, [anc_bytes])
        self.assertFalse(anc_path.exists(), "temporary ancestor statement should be unlinked after verify")

        # Routed through HybridBackend: no NameError, no local node cooldown poisoning
        seen_anc_bytes.clear()
        hybrid = HybridBackend(cfg)
        with (
            mock.patch.object(hybrid_mod, "has_functional_local_lake", return_value=True),
            mock.patch.object(cfg, "resolve_bash", return_value="/bin/bash"),
            mock.patch.object(cfg, "resolve_oma_env", return_value={"OMA_SANDBOX": "off"}),
            mock.patch.object(lean_ops_mod, "read_oma_git_blob", return_value=anc_bytes),
            mock.patch.object(backend_mod, "run_managed_subprocess", side_effect=_fake_subprocess),
        ):
            res_hybrid = hybrid.verify(req)

        self.assertEqual(res_hybrid.exit_code, 0)
        self.assertEqual(res_hybrid.backend_name, "local")
        self.assertEqual(res_hybrid.via_backend, "hybrid")
        self.assertEqual(res_hybrid.node_id, "local-node")
        self.assertEqual(seen_anc_bytes, [anc_bytes])
        self.assertFalse(anc_path.exists())

        local_entry = hybrid._nodes[0]
        self.assertTrue(local_entry.healthy)
        self.assertEqual(local_entry.consecutive_failures, 0)
        self.assertEqual(local_entry.cooldown_until_wall, 0.0)

        # Even when ancestor blob is absent and oma.sh returns a normal proof failure (rc=1),
        # HybridBackend must not poison local cooldown.
        def _fake_proof_fail(cmd: list[str], **kwargs: Any) -> ManagedProcResult:
            return ManagedProcResult(returncode=1, stdout="proof failed", stderr="")

        with (
            mock.patch.object(hybrid_mod, "has_functional_local_lake", return_value=True),
            mock.patch.object(cfg, "resolve_bash", return_value="/bin/bash"),
            mock.patch.object(cfg, "resolve_oma_env", return_value={"OMA_SANDBOX": "off"}),
            mock.patch.object(lean_ops_mod, "read_oma_git_blob", return_value=None),
            mock.patch.object(backend_mod, "run_managed_subprocess", side_effect=_fake_proof_fail),
        ):
            res_fail = hybrid.verify(req)

        self.assertEqual(res_fail.exit_code, 1)
        self.assertTrue(local_entry.healthy)
        self.assertEqual(local_entry.consecutive_failures, 0)
        self.assertEqual(local_entry.cooldown_until_wall, 0.0)

    def test_activate_workspace_plugins_security_and_append_order(self) -> None:
        orig_sys_path = list(sys.path)
        orig_path_env = os.environ.get("PATH", "")

        def _restore_paths() -> None:
            sys.path[:] = orig_sys_path
            os.environ["PATH"] = orig_path_env

        self.addCleanup(_restore_paths)

        # 1. UNC paths rejected BEFORE .is_dir() or os.lstat()
        class _ProbeTrapPath(type(Path())):
            def is_dir(self) -> bool:
                raise AssertionError("is_dir() must not be called on UNC paths")

        unc_samples = [
            _ProbeTrapPath(r"\\evil-server\share\plugins"),
            _ProbeTrapPath("//evil-server/share/plugins"),
        ]
        stderr_buf = io.StringIO()
        with (
            mock.patch("os.lstat", side_effect=AssertionError("os.lstat() must not be called on UNC paths")),
            contextlib.redirect_stderr(stderr_buf),
        ):
            for unc_p in unc_samples:
                _activate_workspace_plugins(unc_p)
        self.assertEqual(sys.path, orig_sys_path)
        self.assertEqual(os.environ.get("PATH", ""), orig_path_env)

        # 2. Ancestor symlink / junction rejected
        parent_link = self.ws / "linked_parent"
        plugins_under_link = parent_link / "plugins"
        (plugins_under_link / "bin").mkdir(parents=True, exist_ok=True)
        norm_parent_link = os.path.normcase(os.path.normpath(str(parent_link)))

        def _fake_link_check(p: Path) -> bool:
            return os.path.normcase(os.path.normpath(str(p))) == norm_parent_link

        with (
            mock.patch.object(backend_mod, "is_link_or_junction", side_effect=_fake_link_check),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            _activate_workspace_plugins(plugins_under_link)
        self.assertEqual(sys.path, orig_sys_path)
        self.assertEqual(os.environ.get("PATH", ""), orig_path_env)

        # 3. Mocked POSIX mode checks: reject 0o777 and non-UPG 0o775; accept verified UPG 0o775 and 0o755
        posix_plugins = self.ws / "posix_plugins"
        posix_plugins.mkdir(parents=True, exist_ok=True)
        real_lstat = os.lstat

        def _make_fake_pwd_grp(*, gr_name: str, gr_mem: list[str], other_same_gid: bool = False) -> tuple[Any, Any]:
            alice = types.SimpleNamespace(pw_name="alice", pw_uid=1000, pw_gid=1000)
            users = [alice]
            if other_same_gid:
                users.append(types.SimpleNamespace(pw_name="bob", pw_uid=1001, pw_gid=1000))
            else:
                users.append(types.SimpleNamespace(pw_name="bob", pw_uid=1001, pw_gid=1001))

            fake_pwd = types.ModuleType("pwd")
            fake_pwd.getpwuid = lambda uid: alice if uid == 1000 else None  # type: ignore[attr-defined]
            fake_pwd.getpwall = lambda: list(users)  # type: ignore[attr-defined]

            fake_grp = types.ModuleType("grp")
            fake_grp.getgrgid = lambda gid: types.SimpleNamespace(  # type: ignore[attr-defined]
                gr_name=gr_name,
                gr_gid=gid,
                gr_mem=list(gr_mem),
            )
            return fake_pwd, fake_grp

        def _run_posix_mode_case(mode: int, *, gr_name: str, gr_mem: list[str], other_same_gid: bool = False) -> bool:
            sys.path[:] = orig_sys_path
            os.environ["PATH"] = orig_path_env
            norm_target = os.path.normcase(os.path.normpath(str(posix_plugins)))
            fake_pwd, fake_grp = _make_fake_pwd_grp(
                gr_name=gr_name,
                gr_mem=gr_mem,
                other_same_gid=other_same_gid,
            )

            def _fake_lstat(p: Any) -> Any:
                if os.path.normcase(os.path.normpath(os.fspath(p))) == norm_target:
                    return types.SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_uid=1000, st_gid=1000)
                return real_lstat(p)

            with (
                mock.patch.object(os, "name", "posix"),
                mock.patch.object(os, "getuid", return_value=1000, create=True),
                mock.patch.object(os, "getgid", return_value=1000, create=True),
                mock.patch.dict(sys.modules, {"pwd": fake_pwd, "grp": fake_grp}),
                mock.patch("os.lstat", side_effect=_fake_lstat),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                if mode == 0o775:
                    upg_ok = _is_verified_user_private_group(1000)
                    expected_upg = (gr_name == "alice" and not gr_mem and not other_same_gid)
                    self.assertEqual(upg_ok, expected_upg)
                _activate_workspace_plugins(posix_plugins)
            resolved_str = str(posix_plugins.resolve())
            return resolved_str in sys.path

        # Reject 0o777 (world-writable)
        self.assertFalse(_run_posix_mode_case(0o777, gr_name="alice", gr_mem=[]))
        # Reject non-UPG 0o775 (shared group name, extra member, or second user sharing primary gid)
        self.assertFalse(_run_posix_mode_case(0o775, gr_name="developers", gr_mem=[]))
        self.assertFalse(_run_posix_mode_case(0o775, gr_name="alice", gr_mem=["bob"]))
        self.assertFalse(_run_posix_mode_case(0o775, gr_name="alice", gr_mem=[], other_same_gid=True))
        # Accept verified UPG 0o775
        self.assertTrue(_run_posix_mode_case(0o775, gr_name="alice", gr_mem=[]))
        # Accept 0o755 even when group is shared
        self.assertTrue(_run_posix_mode_case(0o755, gr_name="developers", gr_mem=["bob"]))

        # 4. Appends (never prepends at index 0) to sys.path and PATH
        sys.path[:] = orig_sys_path
        base_first_path = str(self.root / "sentinel_path_first")
        os.environ["PATH"] = os.pathsep.join([base_first_path, orig_path_env]) if orig_path_env else base_first_path

        clean_plugins = self.ws / "clean_plugins"
        bin_dir = clean_plugins / "bin"
        scripts_dir = clean_plugins / "Scripts"
        bin_dir.mkdir(parents=True, exist_ok=True)
        scripts_dir.mkdir(parents=True, exist_ok=True)

        first_sys_entry = sys.path[0]
        _activate_workspace_plugins(clean_plugins)
        res_plugins = str(clean_plugins.resolve())
        res_bin = str(bin_dir.resolve())
        res_scripts = str(scripts_dir.resolve())

        self.assertEqual(sys.path[0], first_sys_entry)
        self.assertNotEqual(sys.path[0], res_plugins)
        self.assertEqual(sys.path[-1], res_plugins)

        path_entries = os.environ["PATH"].split(os.pathsep)
        self.assertEqual(path_entries[0], base_first_path)
        self.assertNotIn(res_bin, path_entries[:1])
        self.assertNotIn(res_scripts, path_entries[:1])
        self.assertEqual(path_entries[-2:], [res_bin, res_scripts])

        # Idempotent on repeated activation
        path_before = os.environ["PATH"]
        sys_len_before = len(sys.path)
        _activate_workspace_plugins(clean_plugins)
        self.assertEqual(len(sys.path), sys_len_before)
        self.assertEqual(os.environ["PATH"], path_before)

    def test_hybrid_verify_child_backend_name_fallback_from_and_submitter_cache_scope(self) -> None:
        oma_dir = self.ws / "open-math-agents"
        fc_dir = self.ws / "formal-conjectures"
        _init_fake_oma_and_fc(oma_dir, fc_dir)
        proof_path = oma_dir / "proofs" / "erdos-10.lean"
        proof_path.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        vreq = VerifyRequest(
            submitter_name="submitter",
            problem_id="erdos-10",
            proof_path=proof_path,
            oma_dir=oma_dir,
            fc_dir=fc_dir,
            check_only=True,
        )
        creq = CompileRequest(
            worker="a",
            file_path=proof_path,
            fc_dir=fc_dir,
            oma_dir=oma_dir,
        )

        # A. HybridBackend.verify() preserves child backend_name ("local" / "ssh" / "http") + via_backend == "hybrid"
        hybrid_cfg = _make_fleet_config(
            self.ws,
            backend_cfg={
                "provider": "hybrid",
                "fallback_local": True,
                "nodes": [
                    {"id": "loc-node", "transport": "local", "tags": ["verify", "pick-local"]},
                    {
                        "id": "ssh-node",
                        "transport": "ssh",
                        "host": "builder.internal",
                        "remote_fc_dir": "/srv/fc",
                        "tags": ["verify", "pick-ssh"],
                    },
                    {
                        "id": "http-node",
                        "transport": "http",
                        "url": "http://127.0.0.1:18422",
                        "token": "test-http-secret-token-1234",
                        "tags": ["verify", "pick-http"],
                    },
                ],
            },
        )
        hybrid = HybridBackend(hybrid_cfg)
        by_id = {n.node_id: n for n in hybrid._nodes}

        for affinity, nid, expected_be in (
            ("pick-local", "loc-node", "local"),
            ("pick-ssh", "ssh-node", "ssh"),
            ("pick-http", "http-node", "http"),
        ):
            hybrid.options["verify_node_affinity"] = affinity
            child = by_id[nid].backend
            fake_res = VerifyResult(
                exit_code=0,
                elapsed_sec=0.1,
                wait_sec=0.0,
                output="accepted",
                backend_name=expected_be,
                node_id=nid,
            )
            with (
                mock.patch.object(hybrid_mod, "has_functional_local_lake", return_value=True),
                mock.patch.object(child, "verify", return_value=fake_res),
            ):
                vres = hybrid.verify(vreq)
            self.assertEqual(vres.exit_code, 0)
            self.assertEqual(vres.backend_name, expected_be)
            self.assertEqual(vres.via_backend, "hybrid")
            self.assertEqual(vres.node_id, nid)
            self.assertEqual(vres.fallback_from, "")

            # submitter._verify_cache_save_scope() returns the executing child's exact scope
            save_scope = submitter_mod._verify_cache_save_scope(hybrid_cfg, hybrid, vres)
            expected_scope = submitter_mod._verify_cache_backend_scope(hybrid_cfg, child)
            self.assertEqual(save_scope, expected_scope)
            self.assertIsNotNone(save_scope)
            assert save_scope is not None
            self.assertEqual(save_scope[0], expected_be)

        # B. SSHCompileBackend fallback_local sets fallback_from == "ssh" on both compile and verify
        ssh_cfg = _make_fleet_config(
            self.ws,
            backend_cfg={
                "provider": "ssh",
                "fallback_local": True,
                "options": {
                    "host": "unreachable.internal",
                    "remote_fc_dir": "/srv/fc",
                    "fallback_local": True,
                },
            },
        )
        ssh_be = SSHCompileBackend(
            ssh_cfg,
            options={"host": "unreachable.internal", "remote_fc_dir": "/srv/fc", "fallback_local": True},
        )
        local_compile_ok = CompileResult(
            exit_code=0, elapsed_sec=0.1, wait_sec=0.0, output="ok", backend_name="local", node_id="local"
        )
        local_verify_ok = VerifyResult(
            exit_code=0, elapsed_sec=0.1, wait_sec=0.0, output="accepted", backend_name="local", node_id="local"
        )
        with (
            mock.patch.object(ssh_be, "_invoke_remote_bundle", return_value=(None, "SSH transport failed (exit 255)")),
            mock.patch.object(ssh_offload_mod, "has_functional_local_lake", return_value=True),
            mock.patch.object(LocalBackend, "compile", return_value=local_compile_ok),
            mock.patch.object(LocalBackend, "verify", return_value=local_verify_ok),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            ssh_cres = ssh_be.compile(creq)
            ssh_vres = ssh_be.verify(vreq)

        self.assertEqual(ssh_cres.backend_name, "local")
        self.assertEqual(ssh_cres.node_id, "local")
        self.assertEqual(ssh_cres.fallback_from, "ssh")
        self.assertEqual(ssh_vres.backend_name, "local")
        self.assertEqual(ssh_vres.node_id, "local")
        self.assertEqual(ssh_vres.fallback_from, "ssh")

        # submitter._verify_cache_save_scope() maps fallback_local result to local scope
        local_scope = submitter_mod._verify_cache_backend_scope(
            ssh_cfg, submitter_mod._SYNTHETIC_LOCAL_SCOPE_BACKEND
        )
        self.assertEqual(submitter_mod._verify_cache_save_scope(ssh_cfg, ssh_be, ssh_vres), local_scope)

        # C. HTTPCompileBackend fallback_local sets fallback_from == "http" on both compile and verify
        http_cfg = _make_fleet_config(
            self.ws,
            backend_cfg={
                "provider": "http",
                "fallback_local": True,
                "options": {
                    "url": "http://127.0.0.1:18423",
                    "token": "test-http-secret-token-5678",
                    "fallback_local": True,
                },
            },
        )
        http_be = HTTPCompileBackend(
            http_cfg,
            options={
                "url": "http://127.0.0.1:18423",
                "token": "test-http-secret-token-5678",
                "fallback_local": True,
            },
        )
        with (
            mock.patch.object(http_be, "_request_json", return_value=(503, None, "service unavailable")),
            mock.patch.object(http_worker_mod, "has_functional_local_lake", return_value=True),
            mock.patch.object(LocalBackend, "compile", return_value=local_compile_ok),
            mock.patch.object(LocalBackend, "verify", return_value=local_verify_ok),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            http_cres = http_be.compile(creq)
            http_vres = http_be.verify(vreq)

        self.assertEqual(http_cres.backend_name, "local")
        self.assertEqual(http_cres.node_id, "local")
        self.assertEqual(http_cres.fallback_from, "http")
        self.assertEqual(http_vres.backend_name, "local")
        self.assertEqual(http_vres.node_id, "local")
        self.assertEqual(http_vres.fallback_from, "http")
        http_local_scope = submitter_mod._verify_cache_backend_scope(
            http_cfg, submitter_mod._SYNTHETIC_LOCAL_SCOPE_BACKEND
        )
        self.assertEqual(submitter_mod._verify_cache_save_scope(http_cfg, http_be, http_vres), http_local_scope)

        # D. Remote-only HybridBackend fallback_local also maps to local cache save scope
        remote_hybrid_cfg = _make_fleet_config(
            self.ws,
            backend_cfg={
                "provider": "hybrid",
                "fallback_local": True,
                "nodes": [
                    {
                        "id": "only-http",
                        "transport": "http",
                        "url": "http://127.0.0.1:18424",
                        "token": "test-http-secret-token-9999",
                        "tags": ["verify"],
                    }
                ],
            },
        )
        remote_hybrid = HybridBackend(remote_hybrid_cfg)
        fail_remote = VerifyResult(
            exit_code=75,
            elapsed_sec=0.1,
            wait_sec=0.0,
            output="REMOTE_UNAVAILABLE",
            backend_name="http",
            node_id="only-http",
        )
        with (
            mock.patch.object(remote_hybrid._nodes[0].backend, "verify", return_value=fail_remote),
            mock.patch.object(hybrid_mod, "has_functional_local_lake", return_value=True),
            mock.patch.object(LocalBackend, "verify", return_value=local_verify_ok),
        ):
            rh_vres = remote_hybrid.verify(vreq)
        self.assertEqual(rh_vres.backend_name, "local")
        self.assertEqual(rh_vres.node_id, "local")
        self.assertEqual(rh_vres.via_backend, "hybrid")
        self.assertEqual(rh_vres.fallback_from, "hybrid")
        rh_local_scope = submitter_mod._verify_cache_backend_scope(
            remote_hybrid_cfg, submitter_mod._SYNTHETIC_LOCAL_SCOPE_BACKEND
        )
        self.assertEqual(
            submitter_mod._verify_cache_save_scope(remote_hybrid_cfg, remote_hybrid, rh_vres),
            rh_local_scope,
        )

    def test_collect_item_prereq_hashes_missing_c2_ancestor_via_read_oma_git_blob(self) -> None:
        cfg = _make_fleet_config(self.ws)
        oma_dir = cfg.paths.worker_oma("a")
        fc_dir = cfg.paths.worker_fc("a")
        _init_fake_oma_and_fc(oma_dir, fc_dir)

        c2_stmt = oma_dir / "statements" / "erdos-42-c2.lean"
        c2_stmt.write_text("-- erdos-42-c2 statement\n", encoding="utf-8")
        anc_stmt = oma_dir / "statements" / "erdos-42.lean"
        self.assertFalse(anc_stmt.exists())

        anc_blob = b"-- erdos-42 ancestor from git blob\n"
        expected_sha = hashlib.sha256(anc_blob).hexdigest()
        cache_ctx: dict[str, Any] = {}

        with mock.patch.object(submitter_mod, "read_oma_git_blob", return_value=anc_blob) as mock_read_blob:
            hashes1 = submitter_mod._collect_item_prereq_hashes(
                oma_dir,
                "erdos-42-c2",
                fc_dir=fc_dir,
                file_bytes=b"theorem OMA.solution : True := trivial\n",
                cache_ctx=cache_ctx,
                cfg=cfg,
            )
            hashes2 = submitter_mod._collect_item_prereq_hashes(
                oma_dir,
                "erdos-42-c2",
                fc_dir=fc_dir,
                file_bytes=b"theorem OMA.solution : True := trivial\n",
                cache_ctx=cache_ctx,
                cfg=cfg,
            )

        self.assertEqual(hashes1.get("statements/erdos-42.lean"), expected_sha)
        self.assertEqual(hashes2.get("statements/erdos-42.lean"), expected_sha)
        self.assertEqual(mock_read_blob.call_count, 1)
        self.assertEqual(mock_read_blob.call_args.args[:2], (oma_dir, "statements/erdos-42.lean"))


# =============================================================================
# 2. lean_ops.py
# =============================================================================


class TestLeanOpsCorrectionsGitBlobAndAreaCase(_IsolatedFleetTestCase):
    def setUp(self) -> None:
        super().setUp()
        self._clear_lean_ops_caches()
        self.addCleanup(self._clear_lean_ops_caches)

    @staticmethod
    def _clear_lean_ops_caches() -> None:
        with lean_ops_mod._OMA_GIT_BLOB_CACHE_LOCK:
            lean_ops_mod._OMA_GIT_BLOB_CACHE.clear()
        with lean_ops_mod._GIT_COMMON_DIR_CACHE_LOCK:
            lean_ops_mod._GIT_COMMON_DIR_CACHE.clear()

    def test_correction_ancestor_ids_erdos_1_c100_returns_99_ordered_ancestors(self) -> None:
        ancestors = lean_ops_mod.correction_ancestor_ids("erdos-1-c100")
        expected = ["erdos-1", *(f"erdos-1-c{i}" for i in range(2, 100))]
        self.assertEqual(len(ancestors), 99)
        self.assertEqual(ancestors, expected)
        self.assertEqual(ancestors[0], "erdos-1")
        self.assertEqual(ancestors[1], "erdos-1-c2")
        self.assertEqual(ancestors[-1], "erdos-1-c99")

        # Edge cases
        self.assertEqual(lean_ops_mod.correction_ancestor_ids("erdos-1"), [])
        self.assertEqual(lean_ops_mod.correction_ancestor_ids("erdos-1-c1"), [])
        self.assertEqual(lean_ops_mod.correction_ancestor_ids("erdos-1-c2"), ["erdos-1"])

    def test_run_upstream_lint_acquires_ancestor_stage_lock_preventing_concurrent_unlink_race(self) -> None:
        cfg = _make_fleet_config(self.ws)
        oma_dir = cfg.paths.worker_oma("a")
        fc_dir = cfg.paths.worker_fc("a")
        _init_fake_oma_and_fc(oma_dir, fc_dir)

        (oma_dir / "statements" / "foo-c2.lean").write_text("-- foo-c2 statement\n", encoding="utf-8")
        h1 = oma_dir / "proofs" / "foo-c2.R1.H1.lean"
        h2 = oma_dir / "proofs" / "foo-c2.R1.H2.lean"
        h1.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        h2.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        anc_path = oma_dir / "statements" / "foo.lean"
        self.assertFalse(anc_path.exists())
        anc_bytes = b"-- ancestor foo statement\n"
        expected_lock = ancestor_stage_lock_path(cfg, oma_dir)

        lock_paths_seen: list[Path] = []
        real_file_lock = config_mod.file_lock

        @contextlib.contextmanager
        def _tracking_file_lock(lp: Path, *args: Any, **kwargs: Any):
            lock_paths_seen.append(Path(lp))
            with real_file_lock(lp, *args, **kwargs) as locked:
                yield locked

        state_guard = threading.Lock()
        active_now = 0
        max_concurrent = 0
        saw_missing_ancestor = False
        results: list[tuple[int, str]] = []

        def _fake_lint_proc(cmd: list[str], **kwargs: Any) -> ManagedProcResult:
            nonlocal active_now, max_concurrent, saw_missing_ancestor
            with state_guard:
                active_now += 1
                if active_now > max_concurrent:
                    max_concurrent = active_now
            try:
                if not anc_path.is_file() or anc_path.read_bytes() != anc_bytes:
                    saw_missing_ancestor = True
                time.sleep(0.08)
                if not anc_path.is_file() or anc_path.read_bytes() != anc_bytes:
                    saw_missing_ancestor = True
                return ManagedProcResult(returncode=0, stdout="lint ok", stderr="")
            finally:
                with state_guard:
                    active_now -= 1

        start_barrier = threading.Barrier(2)

        def _worker(target: Path) -> None:
            start_barrier.wait(timeout=5.0)
            res = lean_ops_mod.run_upstream_lint(cfg, oma_dir, target, lint_base="deadbeef" * 5)
            with state_guard:
                results.append(res)

        with (
            mock.patch.object(lean_ops_mod, "file_lock", side_effect=_tracking_file_lock),
            mock.patch.object(lean_ops_mod, "read_oma_git_blob", return_value=anc_bytes),
            mock.patch.object(lean_ops_mod, "run_managed_subprocess", side_effect=_fake_lint_proc),
        ):
            t1 = threading.Thread(target=_worker, args=(h1,))
            t2 = threading.Thread(target=_worker, args=(h2,))
            t1.start()
            t2.start()
            t1.join(timeout=10.0)
            t2.join(timeout=10.0)

        self.assertEqual(len(results), 2)
        self.assertTrue(all(rc == 0 for rc, _ in results))
        self.assertEqual(max_concurrent, 1, "ancestor_stage_lock_path must serialize concurrent lints")
        self.assertFalse(saw_missing_ancestor, "concurrent lint must never unlink ancestor while sibling runs")
        self.assertEqual(lock_paths_seen, [expected_lock, expected_lock])
        self.assertFalse(anc_path.exists(), "temporary ancestor file must be cleaned up afterwards")

    def test_read_oma_git_blob_env_newest_ref_common_dir_dedup_and_caching(self) -> None:
        # Build a main repo plus two linked worktrees sharing one git common dir.
        main_repo = self.root / "oma_main"
        common_git = main_repo / ".git"
        wt_a = self.root / "oma_wt_a"
        wt_b = self.root / "oma_wt_b"
        for d in (main_repo, wt_a, wt_b):
            d.mkdir(parents=True, exist_ok=True)
        (common_git / "refs" / "oma").mkdir(parents=True, exist_ok=True)
        (common_git / "refs" / "remotes" / "upstream").mkdir(parents=True, exist_ok=True)
        (common_git / "refs" / "remotes" / "origin").mkdir(parents=True, exist_ok=True)
        (common_git / "refs" / "heads").mkdir(parents=True, exist_ok=True)

        sha_newest = "a" * 40
        sha_up = "b" * 40
        sha_orig = "c" * 40
        sha_main = "d" * 40
        (common_git / "refs" / "oma" / "newest").write_text(sha_newest + "\n", encoding="utf-8")
        (common_git / "refs" / "remotes" / "upstream" / "main").write_text(sha_up + "\n", encoding="utf-8")
        (common_git / "refs" / "remotes" / "origin" / "main").write_text(sha_orig + "\n", encoding="utf-8")
        (common_git / "refs" / "heads" / "main").write_text(sha_main + "\n", encoding="utf-8")

        for wt_name, wt_dir in (("wa", wt_a), ("wb", wt_b)):
            wt_gitdir = common_git / "worktrees" / wt_name
            wt_gitdir.mkdir(parents=True, exist_ok=True)
            (wt_gitdir / "commondir").write_text("../..\n", encoding="utf-8")
            (wt_dir / ".git").write_text(f"gitdir: {wt_gitdir}\n", encoding="utf-8")

        calls: list[tuple[list[str], dict[str, str]]] = []

        def _fake_subproc(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
            env = dict(kwargs.get("env") or {})
            calls.append((list(cmd), env))
            spec = cmd[-1]
            if spec == "refs/oma/newest:statements/hit.lean":
                return subprocess.CompletedProcess(cmd, 0, stdout=b"-- newest blob\n", stderr=b"")
            return subprocess.CompletedProcess(cmd, 128, stdout=b"", stderr=b"not found")

        with (
            mock.patch.object(lean_ops_mod, "resolve_newest_upstream_ref", return_value="refs/oma/newest"),
            mock.patch.object(lean_ops_mod.subprocess, "run", side_effect=_fake_subproc),
        ):
            # 1. Positive hit consults resolve_newest_upstream_ref first & passes GIT_NO_LAZY_FETCH=1
            got1 = lean_ops_mod.read_oma_git_blob(
                wt_a,
                "statements/hit.lean",
                fallback_dirs=[wt_b, main_repo],
            )
            self.assertEqual(got1, b"-- newest blob\n")
            self.assertEqual(len(calls), 1)
            cmd0, env0 = calls[0]
            self.assertEqual(env0.get("GIT_NO_LAZY_FETCH"), "1")
            self.assertEqual(cmd0[-2:], ["show", "refs/oma/newest:statements/hit.lean"])

            # 2. Positive cache hit from sibling worktree sharing same common dir -> zero new subprocesses
            got2 = lean_ops_mod.read_oma_git_blob(
                wt_b,
                "statements/hit.lean",
                fallback_dirs=[main_repo],
            )
            self.assertEqual(got2, b"-- newest blob\n")
            self.assertEqual(len(calls), 1)

            # 3. Missing blob deduplicates shared common dirs (only 1 repo queried, not 3) & caches negative hits
            calls.clear()
            miss1 = lean_ops_mod.read_oma_git_blob(
                wt_a,
                "statements/missing.lean",
                fallback_dirs=[wt_b, main_repo],
            )
            self.assertIsNone(miss1)
            # Only 1 repo queried across wt_a/wt_b/main_repo (4 distinct refs in that single common dir)
            queried_repos = {c[0][2] for c in calls}
            self.assertEqual(len(queried_repos), 1)
            self.assertEqual(
                [c[0][-1] for c in calls],
                [
                    "refs/oma/newest:statements/missing.lean",
                    "upstream/main:statements/missing.lean",
                    "origin/main:statements/missing.lean",
                    "main:statements/missing.lean",
                ],
            )
            self.assertTrue(all(env.get("GIT_NO_LAZY_FETCH") == "1" for _, env in calls))

            # Repeat miss from sibling worktree hits negative cache with 0 subprocess calls
            miss_call_count = len(calls)
            miss2 = lean_ops_mod.read_oma_git_blob(
                wt_b,
                "statements/missing.lean",
                fallback_dirs=[main_repo],
            )
            self.assertIsNone(miss2)
            self.assertEqual(len(calls), miss_call_count)

    def test_case_insensitive_production_areas_enforce_lint_and_512kib_cap(self) -> None:
        cfg = _make_fleet_config(
            self.ws,
            overseer_cfg={"max_proof_bytes": 1024 * 1024},
        )
        oma_dir = cfg.paths.worker_oma("a")
        fc_dir = cfg.paths.worker_fc("a")
        fc_dir.mkdir(parents=True, exist_ok=True)
        (oma_dir / "tools").mkdir(parents=True, exist_ok=True)
        (oma_dir / "data").mkdir(parents=True, exist_ok=True)
        (oma_dir / "tools" / "lint.py").write_text("import sys; sys.exit(0)\n", encoding="utf-8")
        (oma_dir / "data" / "catalog.json").write_text(json.dumps({"problems": []}), encoding="utf-8")

        # Create mixed-case production directories directly so casing is preserved on disk
        proofs_uc = oma_dir / "PROOFS"
        reds_uc = oma_dir / "REDUCTIONS"
        stmts_mc = oma_dir / "Statements"
        for d in (proofs_uc, reds_uc, stmts_mc):
            d.mkdir(parents=True, exist_ok=True)

        p_file = proofs_uc / "foo.lean"
        r_file = reds_uc / "foo.R1.lean"
        s_file = stmts_mc / "foo.lean"
        small_src = "theorem OMA.solution : True := trivial\n"
        p_file.write_text(small_src, encoding="utf-8")
        r_file.write_text(small_src, encoding="utf-8")
        s_file.write_text(small_src, encoding="utf-8")

        # 1. Production area classification is case-insensitive
        self.assertEqual(lean_ops_mod._production_area(oma_dir, p_file, cfg=cfg), "proofs")
        self.assertEqual(lean_ops_mod._production_area(oma_dir, r_file, cfg=cfg), "reductions")
        self.assertEqual(lean_ops_mod._production_area(oma_dir, s_file, cfg=cfg), "statements")

        # 2. Effective byte limits enforce 512 KiB cap on REDUCTIONS/ and Statements/ even when max_proof_bytes is 1 MiB
        self.assertEqual(DEFAULT_MAX_NON_PROOF_BYTES, 512 * 1024)
        self.assertEqual(
            lean_ops_mod.effective_proof_limit_bytes(p_file, oma_dir=oma_dir, cfg=cfg),
            1024 * 1024,
        )
        self.assertEqual(
            lean_ops_mod.effective_proof_limit_bytes(r_file, oma_dir=oma_dir, cfg=cfg),
            512 * 1024,
        )
        self.assertEqual(
            lean_ops_mod.effective_proof_limit_bytes(s_file, oma_dir=oma_dir, cfg=cfg),
            512 * 1024,
        )

        # 3. compile_lean_file enforces lint even with skip_lint=True across all three mixed-case areas
        fake_be = mock.Mock()
        fake_be.name = "local"
        for target_f in (p_file, r_file, s_file):
            with (
                mock.patch.object(lean_ops_mod, "load_backend", return_value=fake_be),
                mock.patch.object(lean_ops_mod, "run_upstream_lint", return_value=(1, "lint error")) as mock_lint,
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc = lean_ops_mod.compile_lean_file(
                    cfg,
                    "a",
                    str(target_f),
                    skip_lint=True,
                    ignore_race=True,
                )
            self.assertEqual(rc, 1)
            self.assertEqual(mock_lint.call_count, 1)
            fake_be.compile.assert_not_called()

        # 4. Reduction exceeding 512 KiB is rejected before lint or compile
        r_file.write_bytes(b"a" * (512 * 1024 + 1))
        ok_sz, sz_msg = lean_ops_mod.check_max_proof_bytes(cfg, oma_dir, r_file)
        self.assertFalse(ok_sz)
        self.assertIn("OVER_MAX_BYTES", sz_msg)

        stderr_buf = io.StringIO()
        with (
            mock.patch.object(lean_ops_mod, "load_backend", return_value=fake_be),
            mock.patch.object(lean_ops_mod, "run_upstream_lint", side_effect=AssertionError("should fail size cap first")),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(stderr_buf),
        ):
            rc_big = lean_ops_mod.compile_lean_file(cfg, "a", str(r_file), skip_lint=True, ignore_race=True)
        self.assertEqual(rc_big, 2)
        self.assertIn("OVER_MAX_BYTES", stderr_buf.getvalue())
        fake_be.compile.assert_not_called()


# =============================================================================
# 3. claims.py & cli.py
# =============================================================================


class TestClaimsAndCliWorkflows(_IsolatedFleetTestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli_mod.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_claim_release_rescue_immediate_reclaim_by_second_worker_zero_cooldown(self) -> None:
        cfg = _make_fleet_config(self.ws, worker_names=["1", "2"])
        proof_p = cfg.paths.worker_oma("1") / "proofs" / "erdos-501.lean"
        proof_p.parent.mkdir(parents=True, exist_ok=True)
        proof_p.write_text(
            "lemma helper_progress : True := by\n"
            "  trivial\n\n"
            "theorem OMA.solution : True := by\n"
            "  sorry\n",
            encoding="utf-8",
        )

        with mock.patch.object(claims_mod, "_release_worker_desk_lease", return_value=None):
            rc_claim1, _, _ = self._run_cli(
                [
                    "--config",
                    str(cfg.config_path),
                    "claim",
                    "claim",
                    "--worker",
                    "1",
                    "--problem",
                    "erdos-501",
                    "--skip-remote-check",
                ]
            )
            self.assertEqual(rc_claim1, 0)

            rc_rel, out_rel, err_rel = self._run_cli(
                [
                    "--config",
                    str(cfg.config_path),
                    "claim",
                    "release",
                    "--worker",
                    "1",
                    "--problem",
                    "erdos-501",
                    "--rescue",
                    "--breaks-at",
                    "step",
                    "--salvage",
                    "helper",
                ]
            )
            self.assertEqual(rc_rel, 0, f"release failed: stdout={out_rel!r} stderr={err_rel!r}")
            self.assertIn("RESCUE_CREATED: erdos-501", out_rel)

            # Verify structured note persisted with zero cooldown
            note_lines = [
                json.loads(ln)
                for ln in cfg.paths.attempt_notes_file.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            self.assertEqual(len(note_lines), 1)
            self.assertEqual(note_lines[0].get("breaks_at"), "step")
            self.assertEqual(note_lines[0].get("salvage"), "helper")
            self.assertEqual(float(note_lines[0].get("cooldown_until_epoch", -1.0)), 0.0)

            # Worker 2 can immediately claim with exit 0 (zero cooldown lockout)
            rc_claim2, out_c2, err_c2 = self._run_cli(
                [
                    "--config",
                    str(cfg.config_path),
                    "claim",
                    "claim",
                    "--worker",
                    "2",
                    "--problem",
                    "erdos-501",
                    "--skip-remote-check",
                ]
            )
            self.assertEqual(rc_claim2, 0, f"reclaim failed: stdout={out_c2!r} stderr={err_c2!r}")
            self.assertIn("CLAIMED: erdos-501", out_c2)
            lock_meta = claims_mod.read_lock_meta(cfg.paths.claims_dir / "erdos-501.lock")
            self.assertEqual(lock_meta.get("solver"), "2")

    def test_release_problem_timeout_with_breaks_at_preserves_note_with_zero_cooldown(self) -> None:
        cfg = _make_fleet_config(self.ws, worker_names=["1", "2"])
        with mock.patch.object(claims_mod, "_release_worker_desk_lease", return_value=None):
            c_res = claims_mod.claim_problem(cfg, "1", "erdos-502", skip_remote_check=True)
            self.assertTrue(c_res.ok)

            rel = claims_mod.release_problem(
                cfg,
                "1",
                "erdos-502",
                reason="timeout",
                breaks_at="step",
            )
            self.assertTrue(rel.ok)
            self.assertEqual(rel.exit_code, 0)
            self.assertFalse((cfg.paths.claims_dir / "erdos-502.lock").exists())

            note_lines = [
                json.loads(ln)
                for ln in cfg.paths.attempt_notes_file.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            self.assertEqual(len(note_lines), 1)
            self.assertEqual(note_lines[0]["problem"], "erdos-502")
            self.assertEqual(note_lines[0]["breaks_at"], "step")
            self.assertEqual(float(note_lines[0]["cooldown_until_epoch"]), 0.0)
            self.assertFalse(bool(note_lines[0].get("count_attempt")))

            idx = claims_mod.load_attempt_notes_index(cfg)
            self.assertIn("erdos-502", idx)
            self.assertFalse(idx["erdos-502"]["active_cooldown"])

            claim2_err = io.StringIO()
            with contextlib.redirect_stderr(claim2_err):
                c_res2 = claims_mod.claim_problem(cfg, "2", "erdos-502", skip_remote_check=True)
            self.assertTrue(c_res2.ok)
            self.assertIn("breaks_at: step", claim2_err.getvalue())

    def test_claim_skip_routing_lock_contention_and_foreign_lock_guard(self) -> None:
        cfg = _make_fleet_config(self.ws, worker_names=["1", "2"])

        with mock.patch.object(claims_mod, "_release_worker_desk_lease", return_value=None):
            # 1. Non-defect reason prints ROUTED_TO_ATTEMPT_NOTE and does not add to skip_targets.jsonl
            self.assertTrue(claims_mod.claim_problem(cfg, "1", "erdos-503", skip_remote_check=True).ok)
            rc_route, out_route, _ = self._run_cli(
                [
                    "--config",
                    str(cfg.config_path),
                    "claim",
                    "skip",
                    "--worker",
                    "1",
                    "--problem",
                    "erdos-503",
                    "--reason",
                    "stuck on induction strategy",
                ]
            )
            self.assertEqual(rc_route, 0)
            self.assertIn("ROUTED_TO_ATTEMPT_NOTE", out_route)
            self.assertIsNone(claims_mod.find_fleet_skip(cfg, "erdos-503"))
            self.assertIn("erdos-503", claims_mod.load_attempt_notes_index(cfg))

            # 2. Held skip_targets.jsonl.lock exits non-zero and preserves the worker's claim lock
            self.assertTrue(claims_mod.claim_problem(cfg, "1", "erdos-504", skip_remote_check=True).ok)
            lock_504 = cfg.paths.claims_dir / "erdos-504.lock"
            skip_lock = cfg.paths.skip_file.with_name(cfg.paths.skip_file.name + ".lock")
            real_file_lock = config_mod.file_lock

            @contextlib.contextmanager
            def _fast_timeout_lock(lp: Path, *args: Any, **kwargs: Any):
                if os.path.normcase(os.path.abspath(str(lp))) == os.path.normcase(os.path.abspath(str(skip_lock))):
                    kwargs = dict(kwargs)
                    kwargs["timeout_sec"] = 0.05
                with real_file_lock(lp, *args, **kwargs) as acquired:
                    yield acquired

            with real_file_lock(skip_lock, timeout_sec=1.0) as held:
                self.assertTrue(held)
                with mock.patch.object(claims_mod, "file_lock", side_effect=_fast_timeout_lock):
                    rc_busy, _, err_busy = self._run_cli(
                        [
                            "--config",
                            str(cfg.config_path),
                            "claim",
                            "skip",
                            "--worker",
                            "1",
                            "--problem",
                            "erdos-504",
                            "--reason",
                            "statement is false counterexample n=0",
                        ]
                    )
            self.assertNotEqual(rc_busy, 0)
            self.assertIn("SKIP_FAILED", err_busy)
            self.assertTrue(lock_504.is_file(), "claim lock must be preserved when skip lock contention fails")
            self.assertIsNone(claims_mod.find_fleet_skip(cfg, "erdos-504"))

            # 3. Omitting --worker refuses active foreign lock unless --force is supplied
            self.assertTrue(claims_mod.claim_problem(cfg, "2", "erdos-505", skip_remote_check=True).ok)
            lock_505 = cfg.paths.claims_dir / "erdos-505.lock"
            rc_refuse, _, err_refuse = self._run_cli(
                [
                    "--config",
                    str(cfg.config_path),
                    "claim",
                    "skip",
                    "--problem",
                    "erdos-505",
                    "--reason",
                    "statement is false counterexample n=1",
                ]
            )
            self.assertEqual(rc_refuse, claims_mod.RC_ALREADY_CLAIMED)
            self.assertIn("OWNERSHIP_ERROR", err_refuse)
            self.assertTrue(lock_505.is_file())
            self.assertIsNone(claims_mod.find_fleet_skip(cfg, "erdos-505"))

            rc_force, out_force, _ = self._run_cli(
                [
                    "--config",
                    str(cfg.config_path),
                    "claim",
                    "skip",
                    "--problem",
                    "erdos-505",
                    "--reason",
                    "statement is false counterexample n=1",
                    "--force",
                ]
            )
            self.assertEqual(rc_force, 0)
            self.assertIn("SKIPPED: erdos-505", out_force)
            self.assertIsNotNone(claims_mod.find_fleet_skip(cfg, "erdos-505"))

    def test_armada_down_accepts_windows_gt_120s_boot_drift_with_matching_proc_start(self) -> None:
        cfg = _make_fleet_config(self.ws)
        pid_file = cfg.paths.claims_dir / "armada_coordinator.pid"
        rec_boot = "win-1700000000"
        cur_boot = "win-1700000600"  # 600s > 120s drift
        proc_start = "133500000000000000"
        target_pid = 42424

        # Direct unit check on boot_id_matches vs boot_id_or_win_start_matches
        self.assertFalse(resources_mod.boot_id_matches(rec_boot, cur_boot))
        with mock.patch.object(resources_mod, "process_start_id", return_value=proc_start):
            self.assertTrue(
                resources_mod.boot_id_or_win_start_matches(rec_boot, cur_boot, target_pid, proc_start)
            )
            self.assertFalse(
                resources_mod.boot_id_or_win_start_matches(rec_boot, cur_boot, target_pid, "999999999")
            )

        # CLI `armada down` accepts the >120s Windows boot drift when proc_start matches
        pid_file.write_text(
            json.dumps(
                {
                    "pid": target_pid,
                    "boot_id": rec_boot,
                    "proc_start": proc_start,
                    "token": "coord-token",
                }
            ),
            encoding="utf-8",
        )
        with (
            mock.patch.object(resources_mod, "pid_is_alive", return_value=True),
            mock.patch.object(cli_mod, "host_boot_id", return_value=cur_boot),
            mock.patch.object(resources_mod, "process_start_id", return_value=proc_start),
            mock.patch.object(resources_mod, "terminate_process_tree", return_value=True) as mock_term,
        ):
            rc, out, err = self._run_cli(["--config", str(cfg.config_path), "armada", "down", "--json"])

        self.assertEqual(rc, 0, f"armada down failed: out={out!r} err={err!r}")
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["stopped"])
        self.assertEqual(payload["pid"], target_pid)
        mock_term.assert_called_once_with(target_pid, expected_start_id=proc_start, grace_sec=3.0)
        self.assertFalse(pid_file.exists())

        # Negative control: mismatched proc_start refuses termination and keeps pid_file
        pid_file.write_text(
            json.dumps(
                {
                    "pid": target_pid,
                    "boot_id": rec_boot,
                    "proc_start": proc_start,
                    "token": "coord-token",
                }
            ),
            encoding="utf-8",
        )
        with (
            mock.patch.object(resources_mod, "pid_is_alive", return_value=True),
            mock.patch.object(cli_mod, "host_boot_id", return_value=cur_boot),
            mock.patch.object(resources_mod, "process_start_id", return_value="133500000000009999"),
            mock.patch.object(resources_mod, "terminate_process_tree", return_value=True) as mock_term_bad,
        ):
            rc_bad, _, _ = self._run_cli(["--config", str(cfg.config_path), "armada", "down", "--json"])
        self.assertEqual(rc_bad, 1)
        mock_term_bad.assert_not_called()
        self.assertTrue(pid_file.exists())

    def test_rescue_show_and_resolve_parse_cleanly_under_py310_py311_match_arguments_partial(self) -> None:
        cfg = _make_fleet_config(self.ws)

        def _py310_match_arguments_partial(
            self_parser: argparse.ArgumentParser,
            actions: list[argparse.Action],
            arg_strings_pattern: str,
        ) -> list[int]:
            # Exact pre-3.12 implementation (without trailing zero-length optional-arg stripping)
            for i in range(len(actions), 0, -1):
                actions_slice = actions[:i]
                pattern = "".join(self_parser._get_nargs_pattern(action) for action in actions_slice)
                match = re.match(pattern, arg_strings_pattern)
                if match is not None:
                    return [len(s) for s in match.groups()]
            return []

        with mock.patch.object(
            argparse.ArgumentParser,
            "_match_arguments_partial",
            _py310_match_arguments_partial,
        ):
            parser = cli_mod.build_parser()

            a_show_both = parser.parse_args(["rescue", "show", "--problem", "P701", "P701"])
            self.assertEqual(a_show_both.command, "rescue")
            self.assertEqual(a_show_both.action, "show")
            self.assertEqual(a_show_both.problem, "P701")
            self.assertEqual(a_show_both.target, "P701")

            a_show_flag = parser.parse_args(["rescue", "show", "--problem", "P701"])
            self.assertEqual(a_show_flag.problem, "P701")
            self.assertEqual(a_show_flag.target, "")

            a_show_pos = parser.parse_args(["rescue", "show", "P701"])
            self.assertEqual(a_show_pos.problem, "")
            self.assertEqual(a_show_pos.target, "P701")

            a_res_both = parser.parse_args(
                ["rescue", "resolve", "--problem", "P701", "--status", "abandoned", "P701"]
            )
            self.assertEqual(a_res_both.command, "rescue")
            self.assertEqual(a_res_both.action, "resolve")
            self.assertEqual(a_res_both.problem, "P701")
            self.assertEqual(a_res_both.target, "P701")
            self.assertEqual(a_res_both.status, "abandoned")

            a_res_flag = parser.parse_args(["rescue", "resolve", "--problem", "P701", "--force"])
            self.assertEqual(a_res_flag.problem, "P701")
            self.assertEqual(a_res_flag.target, "")
            self.assertTrue(a_res_flag.force)

            a_res_pos = parser.parse_args(["rescue", "resolve", "P701", "--status", "solved"])
            self.assertEqual(a_res_pos.problem, "")
            self.assertEqual(a_res_pos.target, "P701")
            self.assertEqual(a_res_pos.status, "solved")

            # End-to-end CLI invocation handles conflicting --problem + positional without argparse SystemExit
            rc_s, out_s, _ = self._run_cli(
                ["--config", str(cfg.config_path), "rescue", "show", "--problem", "P701", "P701", "--json"]
            )
            self.assertEqual(rc_s, 2)
            self.assertEqual(json.loads(out_s)["error"], "conflicting_target")

            rc_r, out_r, _ = self._run_cli(
                ["--config", str(cfg.config_path), "rescue", "resolve", "--problem", "P701", "P701", "--json"]
            )
            self.assertEqual(rc_r, 2)
            self.assertEqual(json.loads(out_r)["error"], "conflicting_target")


# =============================================================================
# 4. service.py & gui_server.py
# =============================================================================


class TestServiceProvisionSwrAndWorkspaceScoping(_IsolatedFleetTestCase):
    def _wait_provision_done(self, svc: FleetService, timeout: float = 5.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            st = svc.get_provision_job()
            if st.get("status") != "running":
                return st
            time.sleep(0.02)
        return svc.get_provision_job()

    def test_start_provision_job_recovers_corrupt_config_from_bak_and_refuses_unrecoverable_overwrite(self) -> None:
        # Case A: corrupt primary + valid .bak -> restores from .bak, preserves .corrupt.<ts>, inherits handle
        ws_rec = self.root / "ws_recover"
        cfg_good = _make_fleet_config(ws_rec, handle="backupowner", worker_names=["a", "b"])
        cfg_path = cfg_good.config_path
        bak_path = cfg_path.with_suffix(".json.bak")
        bak_path.write_bytes(cfg_path.read_bytes())

        corrupt_bytes = b"{corrupt_primary_json"
        cfg_path.write_bytes(corrupt_bytes)

        svc = FleetService(cfg_path, run_recovery=False)
        self.addCleanup(svc.shutdown)

        prov_seen_handles: list[str] = []

        def _fake_provision(cfg_arg: FleetConfig, **kwargs: Any) -> dict[str, Any]:
            prov_seen_handles.append(cfg_arg.github_handle)
            cfg_arg.save()
            return {"ok": True, "warnings": []}

        with mock.patch.object(service_mod, "provision_workspace", side_effect=_fake_provision):
            started = svc.start_provision_job({"skip_clone": True, "skip_cache": True})
            self.assertEqual(started["status"], "running")
            final_st = self._wait_provision_done(svc)

        self.assertEqual(final_st["status"], "done")
        self.assertEqual(prov_seen_handles, ["backupowner"])
        reloaded = FleetConfig.load(explicit_path=cfg_path, allow_corrupt=False)
        self.assertEqual(reloaded.github_handle, "backupowner")
        corrupt_copies = sorted(ws_rec.glob("fleet.config.json.corrupt.*"))
        self.assertTrue(corrupt_copies, "corrupt primary bytes must be preserved in .corrupt.<ts>")
        self.assertEqual(corrupt_copies[0].read_bytes(), corrupt_bytes)

        # Case B: corrupt primary + unrecoverable (no valid .bak) -> refuses silent overwrite
        ws_bad = self.root / "ws_unrecoverable"
        ws_bad.mkdir(parents=True, exist_ok=True)
        bad_cfg_path = ws_bad / "fleet.config.json"
        unrec_bytes = b"{unrecoverable_corrupt_json"
        bad_cfg_path.write_bytes(unrec_bytes)
        bad_cfg_path.with_suffix(".json.bak").write_bytes(b"{also_corrupt_bak")

        svc_bad = FleetService(bad_cfg_path, run_recovery=False)
        self.addCleanup(svc_bad.shutdown)

        with mock.patch.object(service_mod, "provision_workspace", side_effect=AssertionError("must not provision")):
            with self.assertRaises(ValueError) as ctx:
                svc_bad.start_provision_job({"handle": "testuser", "skip_clone": True, "skip_cache": True})
        self.assertIn("corrupt", str(ctx.exception).lower())
        self.assertEqual(bad_cfg_path.read_bytes(), unrec_bytes)
        self.assertNotEqual(svc_bad.get_provision_job().get("status"), "running")

    def test_audit_swr_cache_preserves_disk_hygiene_metadata_and_discards_concurrent_save_settings(self) -> None:
        cfg = _make_fleet_config(self.ws, handle="testuser", worker_names=["a", "b"])
        now = time.time()
        # Set config mtime older than the stale disk hygiene snapshot so snapshot stays valid for config_version
        os.utime(cfg.config_path, (now - 1200.0, now - 1200.0))

        snap_ts = now - 600.0
        hyg_cfg_ver = hygiene_mod._config_version_hash(cfg)
        disk_snapshot = {
            "ts_epoch": snap_ts,
            "window_minutes": 20,
            "config_version": hyg_cfg_ver,
            "backend_provider": "local",
            "backend": "local",
            "workers": [],
            "fleet_flags": ["NO_AUTO_FLAGS"],
            "paused": False,
            "blocked_external": "",
            "halt": {"paused": False, "project_paused": False, "blocked_external": False},
            "cooldowns": {"cooling_worker_ids": [], "pools": {}},
            "host": {"aggressiveness": "balanced"},
            "hygiene": {
                "ts_epoch": snap_ts,
                "tick_ts": "2027-01-01T00:00:00Z",
                "config_version": hyg_cfg_ver,
                "backend_provider": "local",
                "soundness_alerts": [
                    {"kind": "sorry_ax", "problem": "erdos-901"},
                    {"kind": "axiom", "problem": "erdos-902"},
                ],
                "tick_errors": {"race_check": "http 503"},
                "warnings": ["slow tick"],
                "auth_waiting_pools": {
                    "default": {"harness": "claude-code", "reason": "login required"},
                },
                "suppressed_workers": {
                    "a": {"reason": "crash_loop", "suppressed": True},
                },
            },
        }
        snap_path = cfg.paths.hygiene_snapshot_file
        snap_path.parent.mkdir(parents=True, exist_ok=True)
        snap_path.write_text(json.dumps(disk_snapshot), encoding="utf-8")
        os.utime(snap_path, (snap_ts, snap_ts))

        svc = FleetService(cfg.config_path, run_recovery=False)
        self.addCleanup(svc.shutdown)

        fake_daemons = {
            "daemons": [{"name": "hygiene", "kind": "hygiene", "running": True, "pid": os.getpid()}],
            "core": [],
            "pools": [],
            "overseers": [],
            "pool_running_count": 0,
            "overseer_running_count": 0,
            "total_running_including_aux": 1,
        }
        swr_done = threading.Event()

        def _fresh_audit(*args: Any, **kwargs: Any) -> dict[str, Any]:
            try:
                return {
                    "workers": [],
                    "fleet_flags": ["NO_AUTO_FLAGS"],
                    "backend": "local",
                    "paused": False,
                    "blocked_external": "",
                    "halt": {"paused": False, "project_paused": False, "blocked_external": False},
                    "cooldowns": {"cooling_worker_ids": [], "pools": {}},
                    "host": {"aggressiveness": "balanced"},
                    "verified_solves_per_hour": {"fleet": {}, "by_worker": {}},
                }
            finally:
                swr_done.set()

        with (
            mock.patch.object(service_mod, "extended_daemon_status", return_value=fake_daemons),
            mock.patch.object(service_mod, "run_audit", side_effect=_fresh_audit),
            mock.patch.object(svc, "_maybe_spawn_profile_refresh", return_value={"in_flight": False}),
            mock.patch.object(svc, "_get_backend_health_for_cfg", return_value={"ok": True, "backend_name": "local"}),
            mock.patch.object(svc, "_get_harness_models_fast", return_value={}),
            mock.patch.object(svc, "_get_cargo_ready_cached", return_value={}),
        ):
            ov1 = svc.get_overview(window_minutes=20)
            self.assertTrue(swr_done.wait(timeout=5.0), "background SWR refresh should complete")
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                with svc._audit_swr_lock:
                    if not svc._audit_swr_inflight and svc._audit_swr_cache:
                        break
                time.sleep(0.01)
            with svc._audit_swr_lock:
                self.assertTrue(bool(svc._audit_swr_cache), "_audit_swr_cache should hold fresh SWR audit")

            # Second overview reads audit from _audit_swr_cache but preserves real disk hygiene metadata
            ov2 = svc.get_overview(window_minutes=20)

        for ov_label, ov in (("before_swr", ov1), ("after_swr", ov2)):
            hyg = ov["hygiene"]
            self.assertEqual(hyg["status"], "stale", ov_label)
            self.assertTrue(hyg["stale"], ov_label)
            self.assertIsNotNone(hyg["snapshot_age_sec"], ov_label)
            self.assertGreaterEqual(float(hyg["snapshot_age_sec"]), 500.0, ov_label)
            self.assertEqual(hyg["alert_count"], 2, ov_label)
            self.assertEqual(hyg["last_tick_errors"], {"race_check": "http 503"}, ov_label)
            self.assertEqual(hyg["error_count"], 1, ov_label)
            self.assertEqual(
                hyg["auth_waiting_pools"],
                {"default": {"harness": "claude-code", "reason": "login required"}},
                ov_label,
            )
            self.assertEqual(
                hyg["suppressed_workers"],
                {"a": {"reason": "crash_loop", "suppressed": True}},
                ov_label,
            )
        self.assertTrue(ov1["hygiene"]["used_snapshot"])
        self.assertFalse(ov2["hygiene"]["used_snapshot"])

        # Part B: Concurrent save_settings() invalidates and discards an in-flight SWR result
        svc._invalidate_audit_swr_cache()
        swr_entered = threading.Event()
        swr_release = threading.Event()

        def _blocking_audit(*args: Any, **kwargs: Any) -> dict[str, Any]:
            swr_entered.set()
            swr_release.wait(timeout=5.0)
            return {
                "workers": [],
                "fleet_flags": ["NO_AUTO_FLAGS"],
                "backend": "local",
                "paused": False,
                "blocked_external": "",
                "halt": {"paused": False, "project_paused": False, "blocked_external": False},
                "cooldowns": {"cooling_worker_ids": [], "pools": {}},
                "host": {"aggressiveness": "balanced"},
                "verified_solves_per_hour": {"fleet": {}, "by_worker": {}},
            }

        with (
            mock.patch.object(service_mod, "extended_daemon_status", return_value=fake_daemons),
            mock.patch.object(service_mod, "run_audit", side_effect=_blocking_audit),
            mock.patch.object(svc, "_maybe_spawn_profile_refresh", return_value={"in_flight": False}),
            mock.patch.object(svc, "_get_backend_health_for_cfg", return_value={"ok": True, "backend_name": "local"}),
            mock.patch.object(svc, "_get_harness_models_fast", return_value={}),
            mock.patch.object(svc, "_get_cargo_ready_cached", return_value={}),
        ):
            svc.get_overview(window_minutes=20)
            self.assertTrue(swr_entered.wait(timeout=5.0), "SWR thread should enter run_audit")

            save_res = svc.save_settings({"aggressiveness": "quiet"}, auto_regen_prompts=False)
            self.assertTrue(save_res.get("ok"), f"save_settings failed: {save_res}")

            swr_release.set()
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                with svc._audit_swr_lock:
                    if not svc._audit_swr_inflight:
                        break
                time.sleep(0.01)

        with svc._audit_swr_lock:
            self.assertEqual(
                svc._audit_swr_cache,
                {},
                "in-flight SWR result must be discarded after concurrent save_settings()",
            )

    def test_gui_server_workspace_mismatch_on_shutdown_provision_and_12_get_routes_while_overview_unscoped(self) -> None:
        cfg = _make_fleet_config(self.ws, handle="testuser", worker_names=["a"])
        other_ws = self.root / "other_ws"
        other_ws.mkdir(parents=True, exist_ok=True)

        srv = create_gui_server(cfg.config_path, host="127.0.0.1", port=0)
        svc = srv.service
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()

        def _cleanup_server() -> None:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5.0)
            svc.shutdown()

        self.addCleanup(_cleanup_server)

        client = _LoopbackHttpClient("127.0.0.1", int(srv.server_address[1]))
        mismatch_headers = {
            "X-LTS-Token": srv.auth_token,
            "X-LTS-Workspace": str(other_ws),
        }
        mismatch_post_headers = {
            **mismatch_headers,
            "Content-Type": "application/json",
        }

        # 1. POST /api/shutdown returns 409 workspace_mismatch and does NOT stop processes or server
        with mock.patch.object(
            gui_server_mod,
            "_stop_all_fleet_processes",
            side_effect=AssertionError("_stop_all_fleet_processes must not run on workspace mismatch"),
        ):
            st, _, raw = client.request("POST", "/api/shutdown", headers=mismatch_post_headers, body=b"{}")
        self.assertEqual(st, 409)
        body = json.loads(raw.decode("utf-8"))
        self.assertFalse(body["ok"])
        self.assertEqual(body["code"], "workspace_mismatch")
        self.assertFalse(srv.stop_event.is_set())

        # 2. POST /api/wizard/provision returns 409 workspace_mismatch even when workspace_dir is set in body
        prov_body = json.dumps(
            {
                "workspace_dir": str(other_ws),
                "handle": "testuser",
                "skip_clone": True,
                "skip_cache": True,
            }
        ).encode("utf-8")
        with mock.patch.object(
            service_mod,
            "provision_workspace",
            side_effect=AssertionError("provision_workspace must not run on workspace mismatch"),
        ):
            st_p, _, raw_p = client.request(
                "POST",
                "/api/wizard/provision",
                headers=mismatch_post_headers,
                body=prov_body,
            )
        self.assertEqual(st_p, 409)
        p_json = json.loads(raw_p.decode("utf-8"))
        self.assertFalse(p_json["ok"])
        self.assertEqual(p_json["code"], "workspace_mismatch")
        self.assertNotEqual(svc.get_provision_job().get("status"), "running")

        # 3. All 12 workspace-dependent GET routes return 409 workspace_mismatch
        scoped_get_routes = (
            "/api/prompts",
            "/api/settings",
            "/api/doctor",
            "/api/daemons/log?name=submitter",
            "/api/feeds/transcript?id=solver-a",
            "/api/overseer/inbox?worker=a",
            "/api/wizard/provision",
            "/api/harnesses",
            "/api/harnesses/models",
            "/api/backend/health",
            "/api/pools/status",
            "/api/dev/health",
        )
        self.assertEqual(len(scoped_get_routes), 12)
        for route in scoped_get_routes:
            st_g, _, raw_g = client.request("GET", route, headers=mismatch_headers)
            g_json = json.loads(raw_g.decode("utf-8"))
            self.assertEqual(st_g, 409, f"GET {route} returned {st_g}: {g_json}")
            self.assertFalse(g_json.get("ok"), f"GET {route} expected ok=False: {g_json}")
            self.assertEqual(g_json.get("code"), "workspace_mismatch", f"GET {route}: {g_json}")

        # 4. GET /api/overview remains unscoped (returns 200 even with mismatched X-LTS-Workspace)
        with (
            mock.patch.object(svc, "_maybe_spawn_profile_refresh", return_value={"in_flight": False}),
            mock.patch.object(svc, "_get_backend_health_for_cfg", return_value={"ok": True, "backend_name": "local"}),
            mock.patch.object(svc, "_get_harness_models_fast", return_value={}),
            mock.patch.object(svc, "_get_cargo_ready_cached", return_value={}),
        ):
            st_ov, _, raw_ov = client.request("GET", "/api/overview", headers=mismatch_headers)
        self.assertEqual(st_ov, 200)
        ov_json = json.loads(raw_ov.decode("utf-8"))
        self.assertEqual(Path(ov_json["active_workspace"]).resolve(), self.ws.resolve())


# =============================================================================
# 5. solver_graph.py
# =============================================================================


class TestSolverGraphClassificationAndRacedAttribution(_IsolatedFleetTestCase):
    def _make_graph_cfg(self, sub_name: str = "graph_ws") -> FleetConfig:
        ws = self.root / sub_name
        cfg = _make_fleet_config(ws, handle="localowner", worker_names=["a", "b"])
        for rel in (
            cfg.paths.oma_root / ".oma" / "batch",
            cfg.paths.oma_root / "proofs",
            cfg.paths.oma_root / "reductions",
            cfg.paths.submitter_oma("submitter") / ".oma" / "batch",
        ):
            rel.mkdir(parents=True, exist_ok=True)
        return cfg

    def test_build_worked_problem_index_queued_leaf_only_and_single_primary_bucket(self) -> None:
        # 1. P in handoff/done (t=100) + queue.tsv (t=200) with no site.tsv -> queued (solved_count==0, root_solved==False)
        cfg1 = self._make_graph_cfg("ws_queued")
        base_ep = 1_700_000_000.0
        done_fp = cfg1.paths.handoff_done / "1700000100_1_aaa_solver-a_erdos-801.json"
        done_fp.write_text(
            json.dumps(
                {
                    "problem": "erdos-801",
                    "solver": "solver-a",
                    "worker": "a",
                    "ts_epoch": base_ep + 100.0,
                }
            ),
            encoding="utf-8",
        )
        os.utime(done_fp, (base_ep + 100.0, base_ep + 100.0))

        q_fp = cfg1.paths.submitter_oma("submitter") / ".oma" / "batch" / "queue.tsv"
        q_fp.write_text(
            f"{int(base_ep + 200)}\tproofs/erdos-801.lean\t{'1' * 40}\terdos-801\n",
            encoding="utf-8",
        )

        idx1 = solver_graph.build_worked_problem_index(cfg1)
        p801 = next(p for p in idx1["problems"] if p["root_id"] == "erdos-801")
        self.assertFalse(p801["root_solved"])
        self.assertEqual(p801["local_queued"], 1)
        self.assertEqual(p801["local_proofs"], 0)
        self.assertEqual(p801["local_reductions"], 0)
        cat1 = next(c for c in idx1["categories"] if c["key"] == "erdos")
        self.assertEqual(cat1["solved_count"], 0)

        # 2. Leaf-only P.R1.H1 in site.tsv + P in rescue -> solved_count == 0
        cfg2 = self._make_graph_cfg("ws_leaf_rescue")
        site_fp = cfg2.paths.submitter_oma("submitter") / ".oma" / "batch" / "site.tsv"
        site_fp.write_text(
            f"{int(base_ep + 300)}\tproofs/erdos-802.R1.H1.lean\t{'2' * 40}\treceipt 777\n",
            encoding="utf-8",
        )
        rescue_dir = cfg2.paths.rescue_dir
        rescue_dir.mkdir(parents=True, exist_ok=True)
        rescue_lean = rescue_dir / "erdos-802.lean"
        rescue_lean.write_text("lemma h : True := trivial\ntheorem OMA.solution : True := by sorry\n", encoding="utf-8")
        (rescue_dir / "erdos-802.json").write_text(
            json.dumps(
                {
                    "problem_id": "erdos-802",
                    "status": "open",
                    "source_worker": "a",
                    "source_harness": "claude-code",
                    "created_epoch": base_ep + 350.0,
                    "lean_path": str(rescue_lean),
                    "analysis": {"proven_helper_count": 1, "sorry_count": 1},
                }
            ),
            encoding="utf-8",
        )

        idx2 = solver_graph.build_worked_problem_index(cfg2)
        p802 = next(p for p in idx2["problems"] if p["root_id"] == "erdos-802")
        self.assertFalse(p802["root_solved"])
        self.assertEqual(p802["local_proofs"], 1)
        self.assertEqual(p802["local_rescues"], 1)
        cat2 = next(c for c in idx2["categories"] if c["key"] == "erdos")
        self.assertEqual(cat2["solved_count"], 0)
        self.assertEqual(cat2["rescue_count"], 1)

        # 3. Each ID is placed in strictly ONE primary bucket (reduction_ids vs proof_ids)
        cfg3 = self._make_graph_cfg("ws_single_bucket")
        # erdos-803.R1 appears in site.tsv under both proofs/ and reductions/ -> only reduction_ids
        site3 = cfg3.paths.submitter_oma("submitter") / ".oma" / "batch" / "site.tsv"
        site3.write_text(
            f"{int(base_ep + 400)}\tproofs/erdos-803.R1.lean\t{'3' * 40}\treceipt 801\n"
            f"{int(base_ep + 401)}\treductions/erdos-803.R1.lean\t{'4' * 40}\treceipt 802\n",
            encoding="utf-8",
        )
        # erdos-804 appears in handoff/done as both a proof (t=100) and a reduction (t=200) -> one bucket only
        (cfg3.paths.handoff_done / "1700000100_1_p1_solver-a_erdos-804.json").write_text(
            json.dumps(
                {
                    "problem": "erdos-804",
                    "kind": "proof",
                    "solver": "solver-a",
                    "worker": "a",
                    "ts_epoch": base_ep + 100.0,
                }
            ),
            encoding="utf-8",
        )
        (cfg3.paths.handoff_done / "1700000200_2_r1_solver-b_erdos-804.json").write_text(
            json.dumps(
                {
                    "problem": "erdos-804",
                    "kind": "reduction",
                    "solver": "solver-b",
                    "worker": "b",
                    "ts_epoch": base_ep + 200.0,
                }
            ),
            encoding="utf-8",
        )

        idx3 = solver_graph.build_worked_problem_index(cfg3)
        p803 = next(p for p in idx3["problems"] if p["root_id"] == "erdos-803")
        self.assertEqual(p803["local_reductions"], 1)
        self.assertEqual(p803["local_proofs"], 0)
        self.assertEqual(p803["local_total"], 1)

        p804 = next(p for p in idx3["problems"] if p["root_id"] == "erdos-804")
        self.assertEqual(p804["local_reductions"] + p804["local_proofs"], 1)
        self.assertEqual(p804["local_reductions"], 1)
        self.assertEqual(p804["local_proofs"], 0)
        self.assertEqual(p804["local_total"], 1)
        self.assertFalse(p804["root_solved"])

    def test_build_problem_graph_raced_node_not_local_fleet_with_upstream_winner_attribution(self) -> None:
        cfg = self._make_graph_cfg("ws_raced")
        base_ep = 1_700_000_000.0
        raced_fp = cfg.paths.handoff_raced / "1700000500_1_rc_solver-a_erdos-806.R1.H1.json"
        raced_fp.write_text(
            json.dumps(
                {
                    "problem": "erdos-806.R1.H1",
                    "solver": "solver-a",
                    "worker": "a",
                    "ts_epoch": base_ep + 500.0,
                }
            ),
            encoding="utf-8",
        )

        upstream_root = {
            "id": "erdos-806",
            "title": "Erdos 806",
            "solved": False,
            "steps": [
                {
                    "id": "erdos-806.R1",
                    "kind": "reduction",
                    "solved": False,
                },
                {
                    "id": "erdos-806.R1.H1",
                    "kind": "step",
                    "solved": True,
                    "solution": {
                        "author": "upstreamwinner",
                        "agent": "rival-agent",
                        "model": "rival-model",
                        "pr_url": "https://github.com/lefttosolve2/open-math-agents/pull/999",
                        "created_at": "2027-01-01T12:00:00Z",
                    },
                },
            ],
        }

        def _fake_http_get_json(url: str, **kwargs: Any) -> tuple[int, Any]:
            if url.endswith("/api/problems/erdos-806"):
                return 200, upstream_root
            if url.endswith("/api/problems/erdos-806.R1.H1"):
                return 200, upstream_root["steps"][1]
            return 404, None

        with mock.patch.object(http_util, "http_get_json", side_effect=_fake_http_get_json):
            graph = solver_graph.build_problem_graph(cfg, "erdos-806", refresh=True)

        self.assertTrue(graph["ok"])
        raced_node = next(n for n in graph["nodes"] if n["id"] == "erdos-806.R1.H1")
        self.assertFalse(raced_node["is_local_fleet"])
        self.assertFalse(raced_node["is_own_account"])
        self.assertEqual(raced_node["status"], "proved_upstream")
        self.assertIsInstance(raced_node["local"], dict)
        self.assertEqual(raced_node["local"]["local_status"], "raced")
        self.assertEqual(raced_node["author"]["handle"], "upstreamwinner")
        self.assertEqual(raced_node["author"]["agent"], "rival-agent")
        self.assertEqual(raced_node["author"]["model"], "rival-model")

        # Contributor attribution credits the upstream winner, not local fleet
        winner_contribs = [c for c in graph["contributors"] if c["handle"] == "upstreamwinner"]
        self.assertEqual(len(winner_contribs), 1)
        self.assertFalse(winner_contribs[0]["is_local_fleet"])
        local_contribs = [c for c in graph["contributors"] if c["is_local_fleet"]]
        self.assertEqual(local_contribs, [])


if __name__ == "__main__":
    unittest.main()
