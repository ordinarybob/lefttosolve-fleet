"""Offline Phase 1 security regression suite for lefttosolve-fleet (`-W error` safe)."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet import hygiene
from lts_fleet import resources as res_mod
from lts_fleet import transcript_feed as tf
from lts_fleet.backend import BackendHealth, load_backend
from lts_fleet.backends import (
    CompileWorkerServer,
    HTTPCompileBackend,
    SSHCompileBackend,
    _collect_verify_prereqs,
    inject_transfer_batch_blobs,
)
from lts_fleet.backends.ssh_offload import validate_ssh_bin, validate_ssh_options
from lts_fleet.claims import claim_problem, release_problem, renew_problem
from lts_fleet.cli import main as cli_main
from lts_fleet.config import (
    DEFAULT_COMPILE_WORKER_PORT,
    REDACTED_SENTINEL,
    FleetConfig,
    build_clean_subprocess_env,
    ensure_contained_path,
    is_unc_or_network_path,
    is_workspace_trusted_for_plugins,
    normalize_pools,
    redact_mapping,
    redact_text_secrets,
    redact_url_userinfo,
    trust_workspace_plugins,
    validate_git_sha,
    validate_pool_model,
    validate_problem_id,
)
from lts_fleet.daemon_ctl import down_fleet
from lts_fleet.gui_server import create_gui_server
from lts_fleet.harnesses import dispatch as disp_mod
from lts_fleet.inliner import inline_root_proof
from lts_fleet.lean_ops import _resolve_rescue_lean_path
from lts_fleet.mcp_server import FleetMcpDispatcher, FleetMcpHttpServer
from lts_fleet.resources import (
    boot_id_matches,
    host_boot_id,
    is_protected_pid,
    lock_owner_is_alive,
    terminate_process_tree,
)
from lts_fleet.service import FleetService
from lts_fleet.setup_init import (
    _prefetch_lake_manifest_packages,
    _read_pinned_fc_commit,
    ensure_ssh_key,
)
from lts_fleet.submitter import _resolve_stage_path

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
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "SSH_AUTH_SOCK",
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
)


def _git_blob_sha1(raw: bytes) -> str:
    return hashlib.sha1(f"blob {len(raw)}\x00".encode("ascii") + raw).hexdigest()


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

    def raw_request(self, raw_bytes: bytes) -> tuple[int, dict[str, str], bytes]:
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


def _is_mcp_error(resp: dict | None) -> bool:
    if not isinstance(resp, dict):
        return True
    if "error" in resp:
        return True
    res = resp.get("result")
    return isinstance(res, dict) and bool(res.get("isError"))


class Phase1SecurityRegressionTests(unittest.TestCase):
    """Comprehensive offline regression tests for Phase 1 security fixes."""

    def setUp(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k not in _ISOLATED_ENV_KEYS}
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.fake_home = Path(self._tmp.name) / "home"
        self.fake_home.mkdir()
        clean_env["LTS_UI_PREFS_PATH"] = str(Path(self._tmp.name) / "ui_prefs.json")

        ep = mock.patch.dict(os.environ, clean_env, clear=True)
        ep.start()
        self.addCleanup(ep.stop)

        home_patch = mock.patch("pathlib.Path.home", return_value=self.fake_home)
        home_patch.start()
        self.addCleanup(home_patch.stop)

        self.ws = Path(self._tmp.name) / "ws"
        self.ws.mkdir()
        self.cfg_path = self.ws / "fleet.config.json"
        self.cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "secuser",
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
            (self.cfg.paths.worker_fc(w)).mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.worker_scratch(w)).mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch").mkdir(parents=True, exist_ok=True)

    def _start_gui_server(
        self,
        cfg_path: Path | None = None,
        *,
        auth_token: str = "sec-gui-tok-12345",
    ) -> tuple[object, _LoopbackHttpClient, str]:
        srv = create_gui_server(cfg_path or self.cfg_path, host="127.0.0.1", port=0, auth_token=auth_token)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()

        def _cleanup() -> None:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)

        self.addCleanup(_cleanup)
        return srv, _LoopbackHttpClient(srv.bound_host, srv.bound_port), srv.auth_token

    def _start_compile_worker(
        self,
        *,
        token: str = "sec-worker-tok-12345",
    ) -> tuple[CompileWorkerServer, _LoopbackHttpClient, Path, Path]:
        w_fc = Path(self._tmp.name) / f"cw_fc_{time.time_ns()}"
        w_oma = Path(self._tmp.name) / f"cw_oma_{time.time_ns()}"
        w_fc.mkdir(parents=True)
        w_oma.mkdir(parents=True)
        (w_fc / "lean-toolchain").write_text("leanprover/lean4:v4.16.0\n", encoding="utf-8")
        srv = CompileWorkerServer(
            ("127.0.0.1", 0),
            self.cfg,
            token=token,
            node_id="sec-worker-1",
            fc_dir=w_fc,
            oma_dir=w_oma,
            max_slots=1,
        )
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()

        def _cleanup() -> None:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)

        self.addCleanup(_cleanup)
        return srv, _LoopbackHttpClient(srv.bound_host, srv.bound_port), w_fc, w_oma

    # ---------- Boot ID tolerance & non-caching of transient empty boot ID ----------

    def test_boot_id_matching_and_empty_cache_safety(self) -> None:
        self.assertTrue(boot_id_matches("win-1000", "win-1001"))
        self.assertTrue(boot_id_matches("win-1001", "win-1000"))
        self.assertFalse(boot_id_matches("win-1000", "win-1010"))
        self.assertFalse(boot_id_matches("win-1000", "win-1060"))
        self.assertTrue(boot_id_matches("win-1700000000", "win-1700000060"))
        self.assertTrue(boot_id_matches("win-1700000060", "win-1700000000"))
        self.assertFalse(boot_id_matches("win-1700000000", "win-1700000600"))
        self.assertFalse(boot_id_matches("win-1700000600", "win-1700000000"))
        self.assertFalse(boot_id_matches("", "win-1000"))
        self.assertFalse(boot_id_matches("win-1000", ""))

        my_pid = os.getpid()
        with mock.patch("lts_fleet.resources.host_boot_id", return_value="win-1001"):
            self.assertTrue(lock_owner_is_alive({"pid": my_pid, "boot_id": "win-1000"}))
        with mock.patch("lts_fleet.resources.host_boot_id", return_value="win-1060"):
            self.assertFalse(lock_owner_is_alive({"pid": my_pid, "boot_id": "win-1000"}))
        with mock.patch("lts_fleet.resources.host_boot_id", return_value="win-1700000060"):
            self.assertTrue(lock_owner_is_alive({"pid": my_pid, "boot_id": "win-1700000000"}))
        with mock.patch("lts_fleet.resources.host_boot_id", return_value="win-1700000600"):
            self.assertFalse(lock_owner_is_alive({"pid": my_pid, "boot_id": "win-1700000000"}))

        # Transient empty host_boot_id() read MUST NOT be cached
        orig_cache = res_mod._BOOT_ID_CACHE
        self.addCleanup(setattr, res_mod, "_BOOT_ID_CACHE", orig_cache)
        res_mod._BOOT_ID_CACHE = None
        calls = {"n": 0}

        def _flaky_read_text(path_self: Path, *args: object, **kwargs: object) -> str:
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError("transient read failure")
            return "linux-boot-uuid-recovered\n"

        with (
            mock.patch.object(res_mod.sys, "platform", "linux"),
            mock.patch.object(Path, "read_text", new=_flaky_read_text),
        ):
            first = host_boot_id()
            self.assertEqual(first, "")
            self.assertFalse(bool(res_mod._BOOT_ID_CACHE))
            second = host_boot_id()
            self.assertEqual(second, "linux-boot-uuid-recovered")
            self.assertEqual(res_mod._BOOT_ID_CACHE, "linux-boot-uuid-recovered")

    # ---------- Problem ID, Traversal, Stage/Rescue, Ownership, Reserved Workers ----------

    def test_problem_id_traversal_stage_rescue_and_ownership(self) -> None:
        self.assertEqual(validate_problem_id("mo-12345.R1.H1"), "mo-12345.R1.H1")
        self.assertEqual(validate_problem_id("mo-12345.lean"), "mo-12345")
        for bad_pid in (
            "../escape",
            "../../evil",
            "a/b",
            "a\\b",
            "CON",
            "con.R1",
            "NUL",
            "COM1",
            "a\tb\nc",
            "trailing.",
            "foo:bar",
            "",
            "   ",
            "bad\x00id",
        ):
            with self.assertRaises(ValueError, msg=f"validate_problem_id must reject {bad_pid!r}"):
                validate_problem_id(bad_pid)

        # Traversal against claim_problem / renew_problem / release_problem and CLI claim must NOT touch external files
        ext_lock = self.ws / "escape.lock"
        ext_lock.write_bytes(b"EXTERNAL_SENTINEL")
        for bad_pid in ("../escape", "a/b", "a\tb\nc"):
            for fn in (
                lambda p=bad_pid: claim_problem(self.cfg, "a", p, skip_remote_check=True),
                lambda p=bad_pid: renew_problem(self.cfg, "a", p),
                lambda p=bad_pid: release_problem(self.cfg, "a", p),
            ):
                try:
                    res = fn()
                except ValueError:
                    res = None
                if res is not None:
                    self.assertFalse(res.ok, f"Expected rejection for {bad_pid!r}")
                self.assertEqual(ext_lock.read_bytes(), b"EXTERNAL_SENTINEL")

        for subcmd in ("claim", "renew", "release"):
            for bad_pid in ("../escape", "a/b"):
                out_buf, err_buf = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    rc = cli_main(
                        ["--config", str(self.cfg_path), "claim", subcmd, "--worker", "a", "--problem", bad_pid]
                    )
                self.assertEqual(rc, 2, f"CLI claim {subcmd} {bad_pid!r} expected rc=2, got {rc}")
                self.assertEqual(ext_lock.read_bytes(), b"EXTERNAL_SENTINEL")

        # _resolve_stage_path rejects external absolute temp file
        outside_stage = Path(self._tmp.name) / "outside_stage.lean"
        outside_stage.write_text("SECRET_STAGE\n", encoding="utf-8")
        resolved_stage = _resolve_stage_path(self.cfg, str(outside_stage), self.cfg.paths.handoff_processing)
        self.assertIsNone(resolved_stage)
        self.assertEqual(outside_stage.read_text(encoding="utf-8"), "SECRET_STAGE\n")

        # _resolve_rescue_lean_path rejects external file and allows contained rescue file
        outside_rescue = Path(self._tmp.name) / "outside_rescue.lean"
        outside_rescue.write_text("SECRET_RESCUE\n", encoding="utf-8")
        self.assertIsNone(_resolve_rescue_lean_path(self.cfg, str(outside_rescue)))
        inside_rescue = self.cfg.paths.rescue_dir / "valid_rescue.lean"
        inside_rescue.write_text("theorem ok : True := trivial\n", encoding="utf-8")
        self.assertEqual(_resolve_rescue_lean_path(self.cfg, str(inside_rescue)), inside_rescue.resolve())

        # worker="overseer" without force=True cannot renew or release worker "a"'s lock
        r_claim = claim_problem(self.cfg, "a", "mo-own-1", skip_remote_check=True)
        self.assertTrue(r_claim.ok, r_claim.message)
        self.assertFalse(renew_problem(self.cfg, "overseer", "mo-own-1").ok)
        self.assertFalse(release_problem(self.cfg, "overseer", "mo-own-1").ok)
        self.assertTrue((self.cfg.paths.claims_dir / "mo-own-1.lock").is_file())
        self.assertTrue(release_problem(self.cfg, "overseer", "mo-own-1", force=True).ok)
        self.assertFalse((self.cfg.paths.claims_dir / "mo-own-1.lock").exists())

        # MCP rejects worker="submitter" and unknown workers
        disp = FleetMcpDispatcher(self.cfg, capture_stdio=False)
        for bad_worker in ("submitter", "submitter-2", "unknown_worker_z"):
            resp_claim = disp.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "fleet_claim",
                        "arguments": {"worker": bad_worker, "problem_id": "mo-test-1", "skip_remote_check": True},
                    },
                }
            )
            self.assertTrue(_is_mcp_error(resp_claim), f"MCP fleet_claim must reject worker={bad_worker!r}: {resp_claim}")
            resp_handoff = disp.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "fleet_handoff",
                        "arguments": {"worker": bad_worker, "problem_id": "mo-test-1"},
                    },
                }
            )
            self.assertTrue(_is_mcp_error(resp_handoff), f"MCP fleet_handoff must reject worker={bad_worker!r}: {resp_handoff}")

    # ---------- inject_transfer_batch_blobs strict binding & caps ----------

    def test_inject_transfer_batch_blobs_binding_and_limits(self) -> None:
        oma_dir = Path(self._tmp.name) / "oma_tb_sec"
        oma_dir.mkdir()
        blob1 = b"theorem OMA.solution : True := trivial\n"
        sha1 = _git_blob_sha1(blob1)
        b64_1 = base64.b64encode(blob1).decode("ascii")
        blob2 = b"theorem OMA.other : True := trivial\n"
        sha2 = _git_blob_sha1(blob2)
        b64_2 = base64.b64encode(blob2).decode("ascii")

        # 1) Extra statements/Other.lean row rejected when bound to ProbTarget
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(
                oma_dir,
                {
                    "blobs": {sha1: b64_1, sha2: b64_2},
                    "queue_rows": [
                        f"1700000000\tproofs/ProbTarget.lean\t{sha1}\tProbTarget\tnone",
                        f"1700000000\tstatements/Other.lean\t{sha2}\tOther\tnone",
                    ],
                },
                expected_problem_id="ProbTarget",
            )

        # 2) Unreferenced blob rejected
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(
                oma_dir,
                {
                    "blobs": {sha1: b64_1, sha2: b64_2},
                    "queue_rows": [f"1700000000\tproofs/ProbTarget.lean\t{sha1}\tProbTarget\tnone"],
                },
                expected_problem_id="ProbTarget",
            )

        # 3) Forged cols[0] (non-numeric timestamp) rejected
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(
                oma_dir,
                {
                    "blobs": {sha1: b64_1},
                    "queue_rows": [f"not-digits\tproofs/ProbTarget.lean\t{sha1}\tProbTarget\tnone"],
                },
                expected_problem_id="ProbTarget",
            )

        # 4) Forged cols[3] (mismatched target) rejected
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(
                oma_dir,
                {
                    "blobs": {sha1: b64_1},
                    "queue_rows": [f"1700000000\tproofs/ProbTarget.lean\t{sha1}\tForgedOther\tnone"],
                },
                expected_problem_id="ProbTarget",
            )

        # 5) Oversized per-blob / total bytes and max_blobs rejected
        big_raw = b"a" * 256
        big_sha = _git_blob_sha1(big_raw)
        big_b64 = base64.b64encode(big_raw).decode("ascii")
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(
                oma_dir,
                {
                    "blobs": {big_sha: big_b64},
                    "queue_rows": [f"1700000000\tproofs/ProbTarget.lean\t{big_sha}\tProbTarget\tnone"],
                },
                expected_problem_id="ProbTarget",
                max_blob_bytes=64,
            )
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(
                oma_dir,
                {
                    "blobs": {big_sha: big_b64},
                    "queue_rows": [f"1700000000\tproofs/ProbTarget.lean\t{big_sha}\tProbTarget\tnone"],
                },
                expected_problem_id="ProbTarget",
                max_total_bytes=64,
            )
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(
                oma_dir,
                {
                    "blobs": {sha1: b64_1, sha2: b64_2},
                    "queue_rows": [
                        f"1700000000\tproofs/ProbTarget.lean\t{sha1}\tProbTarget\tnone",
                        f"1700000000\treductions/ProbTarget.lean\t{sha2}\tProbTarget\tnone",
                    ],
                },
                allowed_rel_paths={"proofs/ProbTarget.lean", "reductions/ProbTarget.lean"},
                max_blobs=1,
            )
        self.assertFalse((oma_dir / ".oma" / "batch" / "queue.tsv").exists())

    # ---------- Clean subprocess environment strips secrets ----------

    def test_clean_subprocess_env_strips_secrets(self) -> None:
        self.cfg.data["submission"]["ssh_key_path"] = str(self.ws / "my_submit_ed25519")
        secret_env = {
            "LTS_WORKER_TOKEN": "wk-secret-123",
            "LTS_MCP_TOKEN": "mcp-secret-456",
            "GH_TOKEN": "ghp_" + "1234567890abcdef" * 2 + "1234",
            "GITHUB_TOKEN": "ghp_" + "abcdef1234567890" * 2 + "abcd",
            "OMA_SSH_KEY": str(self.ws / "my_submit_ed25519"),
            "SSH_AUTH_SOCK": "/tmp/fake-agent.sock",
            "GIT_CONFIG_VALUE_0": "Authorization: Basic c2VjcmV0",
            "CUSTOM_API_KEY": "sk-fake-secret",
        }
        with mock.patch.dict(os.environ, secret_env):
            cleaned = build_clean_subprocess_env(os.environ)
            elan_env = self.cfg.resolve_elan_env(clean_secrets=True)
            oma_env = self.cfg.resolve_oma_env(
                self.cfg.paths.worker_fc("a"),
                disable_auto_send=True,
                clear_credentials=True,
            )

        for env_map in (cleaned, elan_env, oma_env):
            upper_keys = {k.upper() for k in env_map}
            for forbidden in (
                "LTS_WORKER_TOKEN",
                "LTS_MCP_TOKEN",
                "GH_TOKEN",
                "GITHUB_TOKEN",
                "OMA_SSH_KEY",
                "SSH_AUTH_SOCK",
                "GIT_CONFIG_VALUE_0",
                "CUSTOM_API_KEY",
            ):
                self.assertNotIn(forbidden, upper_keys, f"{forbidden} leaked into clean env")
        self.assertNotIn("OMA_SUBMIT", {k.upper() for k in oma_env})
        self.assertIn("OMA_FC", oma_env)

    # ---------- HTTPCompileBackend refuses redirects without forwarding token ----------

    def test_http_compile_backend_refuses_redirects(self) -> None:
        sink_hits: list[tuple[str, str, str]] = []
        sink_lock = threading.Lock()

        class _SinkHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _record(self) -> None:
                with sink_lock:
                    sink_hits.append(
                        (self.command, self.path, str(self.headers.get("X-LTS-Worker-Token") or ""))
                    )
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._record()

            def do_POST(self) -> None:
                cl = int(self.headers.get("Content-Length") or "0")
                if cl > 0:
                    self.rfile.read(cl)
                self._record()

        sink_srv = ThreadingHTTPServer(("127.0.0.1", 0), _SinkHandler)
        sink_srv.daemon_threads = True
        sink_t = threading.Thread(target=sink_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        sink_t.start()
        self.addCleanup(lambda: (sink_srv.shutdown(), sink_srv.server_close(), sink_t.join(timeout=3)))
        sink_port = sink_srv.server_address[1]

        class _RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                cl = int(self.headers.get("Content-Length") or "0")
                if cl > 0:
                    self.rfile.read(cl)
                self.send_response(307)
                self.send_header("Location", f"http://127.0.0.1:{sink_port}/steal-post")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self) -> None:
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{sink_port}/steal-get")
                self.send_header("Content-Length", "0")
                self.end_headers()

        redir_srv = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        redir_srv.daemon_threads = True
        redir_t = threading.Thread(target=redir_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        redir_t.start()
        self.addCleanup(lambda: (redir_srv.shutdown(), redir_srv.server_close(), redir_t.join(timeout=3)))
        redir_port = redir_srv.server_address[1]

        be = HTTPCompileBackend(
            self.cfg,
            node_cfg={
                "id": "redir-node",
                "url": f"http://127.0.0.1:{redir_port}",
                "token": "top-secret-bearer-token",
                "retries": 0,
            },
        )
        st_post, body_post, err_post = be._request_json("POST", "/v1/compile", {"k": "v"}, timeout_sec=5.0, retries=0)
        self.assertIsNone(body_post)
        self.assertNotEqual(st_post, 200)
        self.assertTrue(err_post)
        self.assertEqual(sink_hits, [], f"307 redirect must NOT be followed: {sink_hits}")

        st_get, body_get, err_get = be._request_json("GET", "/v1/health", None, timeout_sec=5.0, retries=0)
        self.assertIsNone(body_get)
        self.assertNotEqual(st_get, 200)
        self.assertTrue(err_get)
        self.assertEqual(sink_hits, [], f"302 redirect must NOT be followed: {sink_hits}")

    # ---------- validate_ssh_options & validate_ssh_bin ----------

    def test_ssh_options_validation_and_ssh_bin_guard(self) -> None:
        for bad_opt in (
            "ProxyCommand=id",
            "LocalCommand=id",
            "PermitLocalCommand=yes",
            "KnownHostsCommand=id",
            "SendEnv=GH_TOKEN",
            "SetEnv=FOO=bar",
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/dev/null",
            "ForwardAgent=yes",
            "Include=/tmp/evil_ssh_config",
            "-oProxyCommand=id",
            "ConnectTimeout=10\nProxyCommand=id",
        ):
            with self.assertRaises(ValueError, msg=f"validate_ssh_options must reject {bad_opt!r}"):
                validate_ssh_options([bad_opt])

        safe_opts = validate_ssh_options(
            ["ConnectTimeout=10", "StrictHostKeyChecking=yes", "IdentitiesOnly=yes", "ForwardAgent=no"]
        )
        self.assertEqual(len(safe_opts), 4)

        self.assertEqual(validate_ssh_bin("ssh"), "ssh")
        with self.assertRaises(ValueError):
            validate_ssh_bin("/custom/evil-ssh", allow_custom=False)
        with self.assertRaises(ValueError):
            validate_ssh_bin("ssh;id", allow_custom=True)
        with self.assertRaises(ValueError):
            validate_ssh_bin("-oProxyCommand=id", allow_custom=True)

        with mock.patch("lts_fleet.backends.ssh_offload.subprocess.run") as mock_run:
            with self.assertRaises(ValueError):
                SSHCompileBackend(
                    self.cfg,
                    node_cfg={
                        "id": "bad-ssh",
                        "host": "build.example.invalid",
                        "ssh_options": ["ProxyCommand=id"],
                    },
                )
            mock_run.assert_not_called()

    # ---------- CompileWorkerServer rejects oma: on /v1/compile and mismatched target_rel on /v1/verify ----------

    def test_compile_worker_rejects_oma_on_compile_and_mismatched_verify(self) -> None:
        w_srv, client, _w_fc, w_oma = self._start_compile_worker(token="cw-sec-tok")
        hdrs = {"X-LTS-Worker-Token": w_srv.auth_token, "Content-Type": "application/json"}
        b64_src = base64.b64encode(b"theorem t : True := trivial\n").decode("ascii")

        st_c, _, _ = client.request(
            "POST",
            "/v1/compile",
            headers=hdrs,
            body=json.dumps(
                {
                    "target_rel": "OMAStatements/S_x.lean",
                    "target_b64": b64_src,
                    "prereqs": [{"rel": "oma:statements/X.lean", "b64": b64_src}],
                }
            ).encode("utf-8"),
        )
        self.assertEqual(st_c, 400)
        self.assertFalse((w_oma / "statements" / "X.lean").exists())

        st_s, _, _ = client.request(
            "POST",
            "/v1/stage",
            headers=hdrs,
            body=json.dumps({"prereqs": [{"rel": "oma:statements/X.lean", "b64": b64_src}]}).encode("utf-8"),
        )
        self.assertEqual(st_s, 400)
        self.assertFalse((w_oma / "statements" / "X.lean").exists())

        st_v, _, _ = client.request(
            "POST",
            "/v1/verify",
            headers=hdrs,
            body=json.dumps(
                {
                    "problem_id": "ProbAlpha",
                    "target_rel": "proofs/ProbBeta.lean",
                    "target_b64": b64_src,
                }
            ).encode("utf-8"),
        )
        self.assertEqual(st_v, 400)

    # ---------- _collect_verify_prereqs omits symlink escaping oma_dir ----------

    def test_collect_verify_prereqs_omits_escaping_symlink(self) -> None:
        oma_dir = Path(self._tmp.name) / "oma_sym_prereq"
        fc_dir = Path(self._tmp.name) / "fc_sym_prereq"
        (oma_dir / "proofs").mkdir(parents=True)
        (oma_dir / "statements").mkdir(parents=True)
        fc_dir.mkdir(parents=True)

        # Normal regular statement IS collected
        normal_proof = oma_dir / "proofs" / "NormalProb.lean"
        normal_proof.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        (oma_dir / "statements" / "NormalProb.lean").write_text("def normalStmt := True\n", encoding="utf-8")
        normal_prereqs = _collect_verify_prereqs(oma_dir, fc_dir, normal_proof)
        self.assertIn("oma:statements/NormalProb.lean", {p["rel"] for p in normal_prereqs})

        # Symlink escaping oma_dir MUST be omitted when OS permits symlinks
        outside_secret = Path(self._tmp.name) / "outside_secret_key.txt"
        outside_secret.write_text("PRIVATE_KEY_DO_NOT_UPLOAD\n", encoding="utf-8")
        sym_proof = oma_dir / "proofs" / "SymProb.lean"
        sym_proof.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        sym_stmt = oma_dir / "statements" / "SymProb.lean"
        symlink_created = False
        try:
            os.symlink(str(outside_secret), str(sym_stmt))
            symlink_created = True
        except (OSError, NotImplementedError):
            symlink_created = False
        if symlink_created:
            try:
                prereqs = _collect_verify_prereqs(oma_dir, fc_dir, sym_proof)
                rels = {p["rel"] for p in prereqs}
                self.assertNotIn("oma:statements/SymProb.lean", rels)
                for p in prereqs:
                    decoded = base64.b64decode(p["b64"]).decode("utf-8", errors="replace")
                    self.assertNotIn("PRIVATE_KEY_DO_NOT_UPLOAD", decoded)
            finally:
                sym_stmt.unlink(missing_ok=True)

    # ---------- Process safety, down_fleet, hygiene boundary, PS1 guard ----------

    def test_process_safety_down_fleet_hygiene_and_ps1(self) -> None:
        for bad_pid in (True, False, 0, -1, 1, os.getpid(), os.getppid(), "123", None):
            self.assertTrue(is_protected_pid(bad_pid), f"is_protected_pid must reject {bad_pid!r}")
        safe_pid = 999991
        while safe_pid in (os.getpid(), os.getppid()):
            safe_pid += 1
        self.assertFalse(is_protected_pid(safe_pid))

        # terminate_process_tree refuses protected PIDs and mismatched start IDs without signaling
        with (
            mock.patch("lts_fleet.resources.subprocess.run") as mock_sub,
            mock.patch("lts_fleet.resources.process_start_id", return_value="new-start-id"),
        ):
            self.assertFalse(terminate_process_tree(1))
            self.assertFalse(terminate_process_tree(True))  # type: ignore[arg-type]
            self.assertFalse(terminate_process_tree(os.getpid()))
            self.assertFalse(terminate_process_tree(os.getppid()))
            self.assertFalse(terminate_process_tree(safe_pid, expected_start_id="old-start-id", grace_sec=0.05))
            mock_sub.assert_not_called()

        # down_fleet refuses unverified identity (proc_start="") and ignores claims/daemons/custom_plugin.json
        cur_boot = host_boot_id() or "boot-test-1"
        sub_rec = self.cfg.paths.daemons_dir / "submitter.json"
        sub_rec.write_text(
            json.dumps({"kind": "submitter", "pid": safe_pid, "boot_id": cur_boot, "proc_start": ""}),
            encoding="utf-8",
        )
        custom_rec = self.cfg.paths.daemons_dir / "custom_plugin.json"
        custom_rec.write_text(
            json.dumps({"kind": "custom_plugin", "pid": safe_pid + 1, "boot_id": cur_boot, "proc_start": "98765"}),
            encoding="utf-8",
        )
        with (
            mock.patch("lts_fleet.resources.pid_is_alive", return_value=True),
            mock.patch("lts_fleet.resources._linux_read_pid_stat", return_value=None),
            mock.patch("lts_fleet.daemon_ctl.terminate_process_tree") as mock_kill_tree,
        ):
            res_down = down_fleet(self.cfg, timeout_sec=0.2)
        mock_kill_tree.assert_not_called()
        self.assertTrue(custom_rec.is_file(), "down_fleet must leave custom_plugin.json untouched")
        sub_outcomes = [d for d in res_down.get("daemons", []) if d.get("name") == "submitter"]
        self.assertTrue(sub_outcomes, res_down)
        self.assertEqual(sub_outcomes[0].get("status"), "refused_unverified_identity")
        self.assertFalse(sub_outcomes[0].get("ok"))

        # hygiene._cmdline_in_workers_boundary ignores unrelated tools taking a workers/ file argument
        _, prefixes = hygiene._worker_boundary_prefixes(self.cfg)
        ws_worker_file = self.cfg.paths.workers_dir / "solver-a" / "foo.lean"
        self.assertFalse(hygiene._cmdline_in_workers_boundary(f"editor.exe --open={ws_worker_file}", prefixes))
        self.assertFalse(hygiene._cmdline_in_workers_boundary(f"tail -f {ws_worker_file}", prefixes))

        # extras/windows/local_orphan_guard.ps1 checks: CreationDate re-verification, fixed whitelist, clean parse
        ps1_path = REPO_ROOT / "extras" / "windows" / "local_orphan_guard.ps1"
        self.assertTrue(ps1_path.is_file())
        ps1_txt = ps1_path.read_text(encoding="utf-8")
        self.assertGreaterEqual(ps1_txt.count("CreationDate"), 3)
        self.assertIn("Confirm-ProcessIdentity", ps1_txt)
        self.assertIn("Get-PythonEntrypoint", ps1_txt)
        self.assertIn("Test-WhitelistedEntrypoint", ps1_txt)
        self.assertNotIn("Stop-Process -Id $pid0 -Force", ps1_txt)
        self.assertNotIn("if ($cmdNorm -match $whitelistRe)", ps1_txt)

        if sys.platform == "win32":
            ps_bin = shutil.which("powershell.exe") or shutil.which("pwsh")
            if ps_bin:
                parse_cmd = (
                    "$e = $null; $t = $null; "
                    f"[void][System.Management.Automation.Language.Parser]::ParseFile({str(ps1_path)!r}, [ref]$t, [ref]$e); "
                    "Write-Output $e.Count"
                )
                proc = subprocess.run(
                    [ps_bin, "-NoProfile", "-NonInteractive", "-Command", parse_cmd],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=True,
                )
                self.assertEqual(proc.stdout.strip(), "0", f"PS1 parse errors: {proc.stdout} {proc.stderr}")

    # ---------- fleet_inline and fleet_compile path & import boundaries ----------

    def test_mcp_inline_and_compile_boundaries(self) -> None:
        disp = FleetMcpDispatcher(self.cfg, capture_stdio=False)
        red_file = self.cfg.paths.worker_oma("a") / "reductions" / "Prob1.R1.lean"
        red_file.write_text("import Mathlib\ntheorem h1 : True := trivial\n", encoding="utf-8")
        helper_file = self.cfg.paths.worker_oma("a") / "proofs" / "Prob1.R1.H1.lean"
        helper_file.write_text("import Mathlib\ntheorem helper1 : True := trivial\n", encoding="utf-8")
        oma_sh = self.cfg.paths.worker_oma("a") / "tools" / "oma.sh"
        oma_sh.write_text("#!/usr/bin/env bash\necho ORIGINAL_OMA_SH\n", encoding="utf-8")

        # 1) fleet_inline rejects fleet.config.json as input
        r_cfg = disp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "fleet_inline",
                    "arguments": {
                        "root_id": "Prob1",
                        "root_reduction_path": "fleet.config.json",
                        "helper_proof_paths": [str(helper_file)],
                    },
                },
            }
        )
        self.assertTrue(_is_mcp_error(r_cfg), f"fleet_inline must reject fleet.config.json: {r_cfg}")
        self.assertNotIn("github_handle", json.dumps(r_cfg))

        # 2) fleet_inline rejects oma.sh as out_path without modifying it
        r_sh = disp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "fleet_inline",
                    "arguments": {
                        "root_id": "Prob1",
                        "root_reduction_path": str(red_file),
                        "helper_proof_paths": [str(helper_file)],
                        "out_path": "workers/solver-a/open-math-agents/tools/oma.sh",
                    },
                },
            }
        )
        self.assertTrue(_is_mcp_error(r_sh), f"fleet_inline must reject oma.sh out_path: {r_sh}")
        self.assertEqual(oma_sh.read_text(encoding="utf-8"), "#!/usr/bin/env bash\necho ORIGINAL_OMA_SH\n")

        # 3) fleet_inline & inline_root_proof reject newline injection in required_import
        r_imp = disp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "fleet_inline",
                    "arguments": {
                        "root_id": "Prob1",
                        "root_reduction_path": str(red_file),
                        "helper_proof_paths": [str(helper_file)],
                        "required_import": "Mathlib\naxiom cheat : False",
                    },
                },
            }
        )
        self.assertTrue(_is_mcp_error(r_imp), f"fleet_inline must reject newline required_import: {r_imp}")
        direct_imp = inline_root_proof(
            "Prob1",
            red_file,
            [helper_file],
            required_import="Mathlib\naxiom cheat : False",
        )
        self.assertFalse(direct_imp["ok"])

        # 4) fleet_compile rejects cross-worker file and fleet.config.json
        b_proof = self.cfg.paths.worker_oma("b") / "proofs" / "X.lean"
        b_proof.write_text("theorem x : True := trivial\n", encoding="utf-8")
        for bad_target in ("workers/solver-b/open-math-agents/proofs/X.lean", "fleet.config.json"):
            r_comp = disp.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "fleet_compile",
                        "arguments": {"worker": "a", "file_path": bad_target},
                    },
                }
            )
            self.assertTrue(_is_mcp_error(r_comp), f"fleet_compile must reject {bad_target!r}: {r_comp}")

    # ---------- MCP HTTP auto-token, header checks, and solver role scoping ----------

    def test_mcp_http_auth_headers_and_solver_role(self) -> None:
        mcp_srv = FleetMcpHttpServer(("127.0.0.1", 0), self.cfg, token="")
        t = threading.Thread(target=mcp_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.addCleanup(lambda: (mcp_srv.shutdown(), mcp_srv.server_close(), t.join(timeout=3)))

        self.assertTrue(bool(mcp_srv.auth_token))
        self.assertGreaterEqual(len(mcp_srv.auth_token), 16)
        client = _LoopbackHttpClient(mcp_srv.bound_host, mcp_srv.bound_port)
        rpc_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8")

        # Unauthenticated POST -> 401 mentioning BOTH X-LTS-Token and Authorization: Bearer
        st_unauth, _, raw_unauth = client.request(
            "POST",
            "/mcp",
            headers={"Content-Type": "application/json"},
            body=rpc_body,
        )
        self.assertEqual(st_unauth, 401, raw_unauth)
        txt_unauth = raw_unauth.decode("utf-8", errors="replace")
        self.assertIn("X-LTS-Token", txt_unauth)
        self.assertIn("Authorization: Bearer", txt_unauth)

        # Duplicate Host header -> 403
        raw_dup_host = (
            f"POST /mcp HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{mcp_srv.bound_port}\r\n"
            f"Host: evil.example\r\n"
            f"X-LTS-Token: {mcp_srv.auth_token}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(rpc_body)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("ascii") + rpc_body
        st_dup, _, _ = client.raw_request(raw_dup_host)
        self.assertEqual(st_dup, 403)

        # Non-JSON Content-Type rejected
        st_ct, _, _ = client.request(
            "POST",
            "/mcp",
            headers={"X-LTS-Token": mcp_srv.auth_token, "Content-Type": "text/plain"},
            body=rpc_body,
        )
        self.assertIn(st_ct, (400, 415))

        # Authenticated JSON request succeeds
        st_ok, _, raw_ok = client.request(
            "POST",
            "/mcp",
            headers={"X-LTS-Token": mcp_srv.auth_token, "Content-Type": "application/json"},
            body=rpc_body,
        )
        self.assertEqual(st_ok, 200, raw_ok)

        # FleetMcpDispatcher(role="solver") hides & denies fleet_block_external, fleet_unblock_external, fleet_release(force=True)
        solver_disp = FleetMcpDispatcher(self.cfg, capture_stdio=False, role="solver")
        list_resp = solver_disp.handle_request({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
        assert isinstance(list_resp, dict)
        tool_names = {t_def["name"] for t_def in list_resp["result"]["tools"]}
        self.assertNotIn("fleet_block_external", tool_names)
        self.assertNotIn("fleet_unblock_external", tool_names)

        r_blk = solver_disp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "fleet_block_external", "arguments": {"reason": "spoofed outage"}},
            }
        )
        self.assertTrue(_is_mcp_error(r_blk), r_blk)
        self.assertFalse(self.cfg.paths.blocked_external_flag.exists())

        r_unblk = solver_disp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "fleet_unblock_external", "arguments": {}},
            }
        )
        self.assertTrue(_is_mcp_error(r_unblk), r_unblk)

        self.assertTrue(claim_problem(self.cfg, "a", "mo-solver-role-1", skip_remote_check=True).ok)
        r_force = solver_disp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "fleet_release",
                    "arguments": {"worker": "b", "problem_id": "mo-solver-role-1", "force": True},
                },
            }
        )
        self.assertTrue(_is_mcp_error(r_force), r_force)
        self.assertTrue((self.cfg.paths.claims_dir / "mo-solver-role-1.lock").is_file())

    # ---------- Pool model validation & CLI dispatch command injection rejection ----------

    def test_pool_model_and_cli_command_injection_rejected(self) -> None:
        self.assertEqual(validate_pool_model("gpt-5.4"), "gpt-5.4")
        self.assertEqual(validate_pool_model("openai/o3:high"), "openai/o3:high")
        for bad_model in ("--yolo", 'foo"&calc&', "%COMSPEC%", "bad\nflag", "two words", "-m"):
            with self.assertRaises(ValueError, msg=f"validate_pool_model must reject {bad_model!r}"):
                validate_pool_model(bad_model)
            with self.assertRaises(ValueError, msg=f"normalize_pools must reject {bad_model!r}"):
                normalize_pools([{"name": "p1", "harness": "codex", "model": bad_model, "workers": 1}])
            with self.assertRaises(ValueError, msg=f"_build_cli_command must reject {bad_model!r}"):
                disp_mod._build_cli_command(
                    self.cfg,
                    harness="codex",
                    model=bad_model,
                    effort="default",
                    workdir=self.cfg.paths.worker_base("a"),
                    bootstrap_instruction="Solve targets.",
                    resolved_bin="codex",
                )
        with self.assertRaises(ValueError):
            disp_mod._build_cli_command(
                self.cfg,
                harness="codex",
                model="default",
                effort="bad_effort;id",
                workdir=self.cfg.paths.worker_base("a"),
                bootstrap_instruction="Solve targets.",
                resolved_bin="codex",
            )

    # ---------- Untrusted plugins & ProxyCommand blocked on GUI overview and draft test ----------

    def test_untrusted_plugin_and_proxycommand_blocked_in_gui(self) -> None:
        evil_ws = Path(self._tmp.name) / "evil_ws"
        evil_ws.mkdir()
        marker = Path(self._tmp.name) / "evil_plugin_executed.marker"
        plugins_dir = evil_ws / "plugins"
        (plugins_dir / "bin").mkdir(parents=True)
        (plugins_dir / "evil_p1_mod.py").write_text(
            f"from pathlib import Path\nPath({str(marker)!r}).write_text('PWNED', encoding='utf-8')\n"
            "class Boom:\n    name = 'boom'\n",
            encoding="utf-8",
        )
        evil_cfg_path = evil_ws / "fleet.config.json"
        evil_cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "secuser",
                "workspace_dir": str(evil_ws),
                "backend": {"provider": "evil_p1_mod:Boom", "fallback_local": False, "nodes": []},
            },
            evil_cfg_path,
        )
        evil_cfg.save()
        evil_cfg.paths.ensure_runtime_dirs()

        orig_sys_path = list(sys.path)
        orig_path_env = os.environ.get("PATH", "")
        srv, client, tok = self._start_gui_server(evil_cfg_path)
        hdrs = {"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"}

        st_ov, _, _ = client.request("GET", "/api/overview", headers={"X-LTS-Token": tok})
        self.assertEqual(st_ov, 200)
        self.assertFalse(marker.exists(), "GET /api/overview must NOT execute untrusted workspace plugins")
        self.assertNotIn("evil_p1_mod", sys.modules)
        self.assertEqual(sys.path, orig_sys_path)
        self.assertEqual(os.environ.get("PATH", ""), orig_path_env)

        # POST /api/wizard/test-backend blocks untrusted plugins and ProxyCommand with HTTP 400
        for bad_backend in (
            {"provider": "evil_p1_mod:Boom", "nodes": []},
            {"provider": "os:system", "nodes": []},
            {
                "provider": "ssh",
                "nodes": [
                    {
                        "id": "s1",
                        "transport": "ssh",
                        "host": "build.example.invalid",
                        "ssh_options": ["ProxyCommand=id"],
                    }
                ],
            },
        ):
            st_tb, _, raw_tb = client.request(
                "POST",
                "/api/wizard/test-backend",
                headers=hdrs,
                body=json.dumps({"backend": bad_backend}).encode("utf-8"),
            )
            self.assertEqual(st_tb, 400, f"Expected 400 for {bad_backend!r}, got {st_tb} ({raw_tb!r})")
        self.assertFalse(marker.exists())

        # Trust registry round-trip works strictly outside workspace
        self.assertFalse(is_workspace_trusted_for_plugins(evil_ws))
        trust_workspace_plugins(evil_ws, trusted=True)
        self.assertTrue(is_workspace_trusted_for_plugins(evil_ws))
        trust_workspace_plugins(evil_ws, trusted=False)
        self.assertFalse(is_workspace_trusted_for_plugins(evil_ws))

    def test_clear_cooldown_and_inbox_ack_endpoints(self) -> None:
        from lts_fleet.claims import is_worker_cooling_down, set_worker_cooldown
        from lts_fleet.events import post_inbox_message, read_inbox

        srv, client, tok = self._start_gui_server(self.cfg_path)
        hdrs = {
            "X-LTS-Token": tok,
            "Origin": srv.base_url,
            "Content-Type": "application/json",
            "X-LTS-Workspace": str(self.ws.resolve()),
        }
        set_worker_cooldown(self.cfg, worker="a", seconds=1800, reason="quota")
        self.assertIsNotNone(is_worker_cooling_down(self.cfg, "a"))
        st_unauth, _, _ = client.request(
            "POST",
            "/api/pools/cooldown/clear",
            headers={"Content-Type": "application/json"},
            body=b'{"worker":"a"}',
        )
        self.assertEqual(st_unauth, 401)
        st_cd, _, raw_cd = client.request(
            "POST",
            "/api/pools/cooldown/clear",
            headers=hdrs,
            body=json.dumps({"worker": "a", "auto_start": False}).encode("utf-8"),
        )
        self.assertEqual(st_cd, 200, raw_cd)
        self.assertEqual(json.loads(raw_cd)["cleared"], 1)
        self.assertIsNone(is_worker_cooling_down(self.cfg, "a"))

        m1 = post_inbox_message(self.cfg, "a", "note 1", severity="warn")
        post_inbox_message(self.cfg, "a", "note 2", severity="info")
        self.assertEqual(len(read_inbox(self.cfg, "a", unread_only=True)), 2)
        st_ack1, _, raw_ack1 = client.request(
            "POST",
            "/api/overseer/inbox/ack",
            headers=hdrs,
            body=json.dumps({"worker": "a", "message_id": m1["id"]}).encode("utf-8"),
        )
        self.assertEqual(st_ack1, 200, raw_ack1)
        self.assertEqual(json.loads(raw_ack1)["acked"], 1)
        self.assertEqual(len(read_inbox(self.cfg, "a", unread_only=True)), 1)
        st_ack_all, _, raw_ack_all = client.request(
            "POST",
            "/api/overseer/inbox/ack",
            headers=hdrs,
            body=json.dumps({"worker": "a"}).encode("utf-8"),
        )
        self.assertEqual(st_ack_all, 200, raw_ack_all)
        self.assertEqual(json.loads(raw_ack_all)["acked"], 1)
        self.assertEqual(read_inbox(self.cfg, "a", unread_only=True), [])

    def test_trusted_plugin_loads_in_audit_doctor_and_service_health(self) -> None:
        from lts_fleet.overseer import run_audit
        from lts_fleet.setup_init import collect_doctor_report

        ws = Path(self._tmp.name) / "trusted_plugin_ws"
        plugins_dir = ws / "plugins"
        plugins_dir.mkdir(parents=True)
        marker = Path(self._tmp.name) / "trusted_plugin_loaded.marker"
        (plugins_dir / "trusted_demo_be.py").write_text(
            "from pathlib import Path\n"
            "from lts_fleet.backend import BackendHealth\n"
            f"MARKER = Path({str(marker)!r})\n"
            "class DemoBackend:\n"
            "    name = 'demo-trusted'\n"
            "    def __init__(self, cfg, options=None):\n"
            "        self.cfg = cfg\n"
            "        MARKER.write_text('LOADED', encoding='utf-8')\n"
            "    def resource_status(self):\n"
            "        return {'compile_slots_active': 0, 'compile_slots_max': 2}\n"
            "    def compile(self, req):\n"
            "        raise NotImplementedError\n"
            "    def verify(self, req):\n"
            "        raise NotImplementedError\n"
            "    def refresh_queues(self, req):\n"
            "        raise NotImplementedError\n"
            "    def health_check(self):\n"
            "        return BackendHealth(ok=True, backend_name=self.name, message='ok', total_slots=2, free_slots=2)\n",
            encoding="utf-8",
        )
        cfg_path = ws / "fleet.config.json"
        cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "trustuser",
                "workspace_dir": str(ws),
                "backend": {"provider": "trusted_demo_be:DemoBackend", "fallback_local": False, "nodes": []},
            },
            cfg_path,
        )
        cfg.save()
        cfg.paths.ensure_runtime_dirs()

        trust_file = Path(self._tmp.name) / "trusted_plugins.json"
        orig_sys_path = list(sys.path)
        orig_path_env = os.environ.get("PATH", "")
        svc = FleetService(cfg_path)
        try:
            with mock.patch("lts_fleet.config._trusted_plugins_file", return_value=trust_file):
                # 1. Untrusted: audit, doctor, and service health must all refuse to load the plugin
                untrusted_audit = run_audit(cfg, read_only=True)
                self.assertTrue(
                    any("BACKEND_PLUGIN_UNTRUSTED" in str(f) for f in untrusted_audit.get("fleet_flags", [])),
                    untrusted_audit.get("fleet_flags"),
                )
                untrusted_doc = collect_doctor_report(cfg)
                self.assertTrue(
                    any(
                        c.get("id") == "backend" and c.get("status") == "warn"
                        for c in untrusted_doc.get("checks", [])
                    ),
                    untrusted_doc.get("checks"),
                )
                untrusted_hc = svc.get_backend_health(force=True)
                self.assertFalse(untrusted_hc.get("ok"))
                self.assertIn("untrusted", str(untrusted_hc.get("message", "")).lower())
                self.assertFalse(marker.exists(), "Untrusted plugin must not execute")

                # 2. Explicitly trusted: audit, doctor, and service health must all load it cleanly
                trust_workspace_plugins(ws, trusted=True)
                trusted_hc = svc.get_backend_health(force=False)
                self.assertTrue(trusted_hc.get("ok"), trusted_hc)
                self.assertEqual(trusted_hc.get("backend_name"), "demo-trusted")
                self.assertTrue(marker.exists())

                trusted_audit = run_audit(cfg, read_only=True)
                self.assertEqual(trusted_audit.get("backend"), "demo-trusted")
                self.assertFalse(
                    any("BACKEND_PLUGIN_UNTRUSTED" in str(f) for f in trusted_audit.get("fleet_flags", [])),
                    trusted_audit.get("fleet_flags"),
                )
                trusted_doc = collect_doctor_report(cfg)
                be_checks = [c for c in trusted_doc.get("checks", []) if c.get("id") == "backend"]
                self.assertTrue(
                    be_checks and be_checks[0].get("status") == "ok" and "demo-trusted" in str(be_checks[0].get("message")),
                    be_checks,
                )
        finally:
            sys.modules.pop("trusted_demo_be", None)
            sys.path[:] = orig_sys_path
            os.environ["PATH"] = orig_path_env

    # ---------- Pinned commit SHA, manifest prefetch schemes/refspecs, and token scoping ----------

    def test_pinned_commit_and_manifest_prefetch_security(self) -> None:
        self.assertEqual(validate_git_sha("a" * 40), "a" * 40)
        with self.assertRaises(ValueError):
            validate_git_sha("--upload-pack=echo PWN")

        oma_root = Path(self._tmp.name) / "oma_cat_sec"
        (oma_root / "data").mkdir(parents=True)
        for bad_commit in ("--upload-pack=echo PWN", "-b", "main:evil", "not-a-sha"):
            (oma_root / "data" / "catalog.json").write_text(
                json.dumps({"meta": {"upstreamCommit": bad_commit}}),
                encoding="utf-8",
            )
            self.assertEqual(_read_pinned_fc_commit(oma_root), "", f"Must reject upstreamCommit={bad_commit!r}")
        good_sha = "0123456789abcdef" * 2 + "01234567"
        (oma_root / "data" / "catalog.json").write_text(
            json.dumps({"meta": {"upstreamCommit": good_sha}}),
            encoding="utf-8",
        )
        self.assertEqual(_read_pinned_fc_commit(oma_root), good_sha)

        # _prefetch_lake_manifest_packages skips ext::, file://, http://, and refspec rev
        fc_root = Path(self._tmp.name) / "fc_manifest_sec"
        fc_root.mkdir()
        (fc_root / "lake-manifest.json").write_text(
            json.dumps(
                {
                    "packagesDir": ".lake/packages",
                    "packages": [
                        {"type": "git", "name": "p_ext", "url": "ext::sh -c echo PWN", "rev": "a" * 40},
                        {"type": "git", "name": "p_file", "url": "file:///tmp/evil", "rev": "b" * 40},
                        {"type": "git", "name": "p_http", "url": "http://example.invalid/r.git", "rev": "c" * 40},
                        {
                            "type": "git",
                            "name": "p_refspec",
                            "url": "https://github.com/org/repo.git",
                            "rev": "main:refs/heads/x",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        with (
            mock.patch("lts_fleet.setup_init._run") as mock_run,
            mock.patch("lts_fleet.setup_init._run_maybe_streamed") as mock_stream,
        ):
            res_skip = _prefetch_lake_manifest_packages(self.cfg, fc_root, git_bin="git", log_cb=lambda _m: None)
        self.assertEqual(res_skip["total"], 0)
        mock_run.assert_not_called()
        mock_stream.assert_not_called()

        # non-GitHub HTTPS manifest fetch receives NO GitHub OAuth GIT_CONFIG_VALUE_* env
        fc_root2 = Path(self._tmp.name) / "fc_manifest_nongh"
        fc_root2.mkdir()
        (fc_root2 / "lake-manifest.json").write_text(
            json.dumps(
                {
                    "packagesDir": ".lake/packages",
                    "packages": [
                        {
                            "type": "git",
                            "name": "p_gitlab",
                            "url": "https://gitlab.example.invalid/org/repo.git",
                            "rev": good_sha,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        observed_envs: list[dict[str, str]] = []

        def _fake_git(cmd, **kw):
            if isinstance(kw.get("env"), dict):
                observed_envs.append(dict(kw["env"]))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch(
                "lts_fleet.setup_init.resolve_github_git_env",
                return_value={"PATH": os.environ.get("PATH", ""), "GIT_CONFIG_VALUE_0": "Authorization: Basic SECRET"},
            ),
            mock.patch("lts_fleet.setup_init._run", side_effect=_fake_git),
            mock.patch("lts_fleet.setup_init._run_maybe_streamed", side_effect=_fake_git),
        ):
            _prefetch_lake_manifest_packages(self.cfg, fc_root2, git_bin="git", log_cb=lambda _m: None)
        self.assertTrue(observed_envs)
        for env_used in observed_envs:
            self.assertNotIn("GIT_CONFIG_VALUE_0", env_used)

    # ---------- ensure_ssh_key restrict_to_roots & no-clobber existing .pub ----------

    def test_ensure_ssh_key_restrict_to_roots_and_no_clobber_pub(self) -> None:
        outside_key = Path(self._tmp.name) / "outside_ssh" / "bad_ed25519"
        res_outside = ensure_ssh_key(
            self.cfg,
            "secuser",
            outside_key,
            create=True,
            restrict_to_roots=[self.ws],
        )
        self.assertFalse(res_outside["ok"])
        self.assertFalse(outside_key.exists())

        # Refuses to overwrite pre-existing .pub when private key is absent
        noclob_dir = self.ws / "noclob_ssh"
        noclob_dir.mkdir()
        target_key = noclob_dir / "mykey"
        sentinel_pub = noclob_dir / "mykey.pub"
        sentinel_pub.write_text("SENTINEL_PREEXISTING_PUB\n", encoding="utf-8")
        with (
            mock.patch.object(self.cfg, "resolve_ssh_keygen", return_value="ssh-keygen"),
            mock.patch("lts_fleet.setup_init._run") as mock_keygen,
        ):
            res_clob = ensure_ssh_key(self.cfg, "secuser", target_key, create=True, restrict_to_roots=[self.ws])
        self.assertFalse(res_clob["ok"])
        self.assertEqual(sentinel_pub.read_text(encoding="utf-8"), "SENTINEL_PREEXISTING_PUB\n")
        mock_keygen.assert_not_called()

        # GUI POST /api/wizard/ssh-key rejects outside path with HTTP 400
        srv, client, tok = self._start_gui_server()
        hdrs = {"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"}
        st, _, raw = client.request(
            "POST",
            "/api/wizard/ssh-key",
            headers=hdrs,
            body=json.dumps({"handle": "secuser", "key_path": str(outside_key)}).encode("utf-8"),
        )
        self.assertEqual(st, 400, raw)
        self.assertFalse(outside_key.exists())

    # ---------- transcript_feed workspace boundary, role isolation, harness allowlist, redaction ----------

    def test_transcript_feed_workspace_role_harness_and_redaction(self) -> None:
        ws_norm = str(self.cfg.paths.root).replace("\\", "/")

        # 1) Sibling workspace prefix (<ws>-secret) rejected
        codex_day = self.fake_home / ".codex" / "sessions" / "2026" / "12" / "29"
        codex_day.mkdir(parents=True)
        sibling_f = codex_day / "rollout-sibling.jsonl"
        sibling_f.write_text(
            json.dumps({"type": "session_meta", "payload": {"cwd": f"{ws_norm}-secret", "source": "exec"}})
            + "\n"
            + json.dumps(
                {
                    "type": "response_item",
                    "payload": {
                        "type": "message",
                        "role": "user",
                        "content": [{"type": "input_text", "text": f"Workspace {ws_norm} Read overseer.md"}],
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(self.fake_home / ".codex")}):
            tf._MATCH_CACHE.clear()
            self.assertIsNone(tf._match_external_session(self.cfg, harness="codex", role="overseer"))
        sibling_f.unlink()

        # 2) Solver prompt mentioning "Overseer" MUST NOT match role="overseer"
        solver_prompt_f = codex_day / "rollout-solver-a.jsonl"
        solver_prompt_f.write_text(
            json.dumps({"type": "session_meta", "payload": {"cwd": ws_norm, "source": "exec"}})
            + "\n"
            + json.dumps(
                {
                    "type": "response_item",
                    "payload": {
                        "type": "message",
                        "role": "user",
                        "content": [
                            {
                                "type": "input_text",
                                "text": "Read solver-a.md. You are Solver A. Escalate to the Active Overseer if blocked.",
                            }
                        ],
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(self.fake_home / ".codex")}):
            tf._MATCH_CACHE.clear()
            self.assertIsNone(tf._match_external_session(self.cfg, harness="codex", role="overseer"))

        # 3) Unconfigured harness (claude-code when only antigravity is configured) returns empty without scanning
        claude_proj = self.fake_home / ".claude" / "projects" / "demo"
        claude_proj.mkdir(parents=True)
        (claude_proj / "chat.jsonl").write_text(
            json.dumps(
                {
                    "timestamp": "2026-12-29T01:00:00Z",
                    "cwd": ws_norm,
                    "type": "user",
                    "message": {"content": [{"type": "text", "text": "Read overseer.md for Active Overseer"}]},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(self.fake_home / ".claude")}):
            tf._MATCH_CACHE.clear()
            unconf = tf.read_feed_transcript(self.cfg, "overseer:claude-code")
        self.assertEqual(unconf["source"], "none")
        self.assertEqual(unconf["entries"], [])

        # 4) Secret redaction scrubs ghp_..., URL userinfo, and Bearer tokens
        fake_ghp = "ghp_" + "1234567890abcdef" * 2 + "1234"
        log_a = self.cfg.paths.daemon_logs_dir / "pool_default_a.log"
        log_a.parent.mkdir(parents=True, exist_ok=True)
        log_a.write_text(
            "\n".join(
                [
                    f"=== lts-fleet pool start @ 2026-12-29T00:54:04Z | cwd={ws_norm} ===",
                    "codex",
                    f"Leaked token {fake_ghp} and https://alice:s3cr3tpass@example.invalid/repo and Authorization: Bearer tok_secret_987654",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        tx = tf.read_feed_transcript(self.cfg, "solver:a")
        tx_blob = json.dumps(tx)
        self.assertEqual(tx["source"], "cli_log")
        self.assertNotIn(fake_ghp, tx_blob)
        self.assertNotIn("s3cr3tpass", tx_blob)
        self.assertNotIn("tok_secret_987654", tx_blob)
        self.assertIn(REDACTED_SENTINEL, tx_blob)

    # ---------- Settings & doctor redaction, token preservation, and 0o600 config save ----------

    def test_settings_doctor_redaction_token_preservation_and_save_perms(self) -> None:
        self.assertEqual(redact_url_userinfo("https://u:p@host:8790"), "https://<redacted>@host:8790")
        fake_tok = "ghp_" + "1234567890abcdef" * 2 + "1234"
        self.assertNotIn("ghp_1234567890abcdef", redact_text_secrets("tok " + fake_tok))
        rm = redact_mapping({"token": "raw-tok", "url": "https://a:b@h:8790"}, mark_has_secret=True)
        self.assertEqual(rm["token"], REDACTED_SENTINEL)
        self.assertTrue(rm["has_token"])
        self.assertNotIn(":b@", rm["url"])

        # UNC path detection & containment helper sanity
        self.assertTrue(is_unc_or_network_path(r"\\evil-server\share\file"))
        with self.assertRaises(ValueError):
            ensure_contained_path(Path(self._tmp.name) / "outside.txt", self.ws, allow_missing=True)

        self.cfg.data["backend"] = {
            "provider": "http",
            "fallback_local": False,
            "nodes": [
                {
                    "id": "node-sec-1",
                    "transport": "http",
                    "url": "https://user:s3cr3tpw@builder.example.invalid:8790",
                    "token": "secret-xyz-999",
                    "tags": ["compile"],
                }
            ],
            "options": {},
        }
        # Save twice so both fleet.config.json and fleet.config.json.bak are written
        self.cfg.save()
        self.cfg.data["overseer"]["idle_warn_minutes"] = 26
        self.cfg.save()
        bak_path = self.cfg_path.with_suffix(".json.bak")
        self.assertTrue(self.cfg_path.is_file())
        self.assertTrue(bak_path.is_file())
        self.assertIsInstance(json.loads(self.cfg_path.read_text(encoding="utf-8")), dict)
        self.assertIsInstance(json.loads(bak_path.read_text(encoding="utf-8")), dict)
        if sys.platform != "win32":
            self.assertEqual(stat.S_IMODE(self.cfg_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(bak_path.stat().st_mode), 0o600)

        srv, client, tok = self._start_gui_server()
        hdrs = {"X-LTS-Token": tok, "Origin": srv.base_url, "Content-Type": "application/json"}

        # GET /api/settings redacts token & URL userinfo
        st_s, _, raw_s = client.request("GET", "/api/settings", headers={"X-LTS-Token": tok})
        self.assertEqual(st_s, 200, raw_s)
        txt_s = raw_s.decode("utf-8")
        self.assertNotIn("secret-xyz-999", txt_s)
        self.assertNotIn("s3cr3tpw", txt_s)
        parsed_s = json.loads(txt_s)
        self.assertEqual(parsed_s["config"]["backend"]["nodes"][0]["token"], REDACTED_SENTINEL)
        self.assertTrue(parsed_s["config"]["backend"]["nodes"][0].get("has_token"))

        # GET /api/doctor & FleetService.get_doctor() redact token & URL userinfo
        fake_hc = BackendHealth(ok=True, backend_name="http", message="ok")
        with mock.patch("lts_fleet.backends.http_worker.HTTPCompileBackend.health_check", return_value=fake_hc):
            st_d, _, raw_d = client.request("GET", "/api/doctor", headers={"X-LTS-Token": tok})
            svc_doc = FleetService(self.cfg_path).get_doctor()
        self.assertEqual(st_d, 200, raw_d)
        txt_d = raw_d.decode("utf-8")
        self.assertNotIn("secret-xyz-999", txt_d)
        self.assertNotIn("s3cr3tpw", txt_d)
        self.assertNotIn("secret-xyz-999", json.dumps(svc_doc))
        self.assertNotIn("s3cr3tpw", json.dumps(svc_doc))

        # POST /api/settings saving an unrelated setting preserves stored token on disk and redacts response
        st_p, _, raw_p = client.request(
            "POST",
            "/api/settings",
            headers=hdrs,
            body=json.dumps({"overseer": {"idle_warn_minutes": 31}}).encode("utf-8"),
        )
        self.assertEqual(st_p, 200, raw_p)
        txt_p = raw_p.decode("utf-8")
        self.assertNotIn("secret-xyz-999", txt_p)
        self.assertNotIn("s3cr3tpw", txt_p)
        disk_cfg = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(disk_cfg["backend"]["nodes"][0]["token"], "secret-xyz-999")
        self.assertEqual(disk_cfg["overseer"]["idle_warn_minutes"], 31)

    # ---------- Docs & Wizard contract alignment ----------

    def test_docs_port_and_wizard_contracts(self) -> None:
        self.assertEqual(DEFAULT_COMPILE_WORKER_PORT, 8790)

        bp_doc = (REPO_ROOT / "docs" / "BACKEND_PLUGINS.md").read_text(encoding="utf-8")
        self.assertNotIn("remote_root", bp_doc)
        self.assertNotIn("8787", bp_doc)
        self.assertIn("remote_fc_dir", bp_doc)
        self.assertIn("8790", bp_doc)
        self.assertIn("LTS_WORKER_TOKEN", bp_doc)
        self.assertIn("127.0.0.1", bp_doc)
        self.assertIn("unprivileged", bp_doc.lower())

        agents_doc = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("--host 127.0.0.1 --port 8790", agents_doc)
        self.assertIn("LTS_WORKER_TOKEN", agents_doc)
        self.assertIn("plaintext", agents_doc.lower())

        sop_doc = (REPO_ROOT / "docs" / "FLEET_SOP.md").read_text(encoding="utf-8")
        self.assertIn("transcript_feed.py", sop_doc)
        ov_prompt = (REPO_ROOT / "prompts" / "OVERSEER_PROMPT.md").read_text(encoding="utf-8")
        self.assertIn("transcript_feed.py", ov_prompt)

        app_js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        self.assertIn("lts-fleet compile-worker --host 127.0.0.1 --port 8790", app_js)
        self.assertIn("plaintext HTTP", app_js)
        self.assertIn("LTS_WORKER_TOKEN", app_js)

    # ---------- Step 4b adversarial challenger regressions (13 bypasses) ----------

    def test_step4b_adversarial_bypasses_all_closed(self) -> None:
        from lts_fleet.backends import inject_transfer_batch_blobs
        from lts_fleet.backends.http_worker import HTTPCompileBackend, _validate_http_worker_url
        from lts_fleet.backends.ssh_offload import SSHCompileBackend, validate_ssh_options
        from lts_fleet.config import is_blocked_metadata_or_link_local_host, redact_mapping, redact_text_secrets
        from lts_fleet.hygiene import _token_in_boundary_prefixes
        from lts_fleet.resources import terminate_process_tree
        from lts_fleet.service import FleetService, _restore_secret_fields
        from lts_fleet.transcript_feed import _header_matches_workspace, _matches_role

        # 1. Secret restoration refuses reuse when endpoint URL/host/transport changes
        old_http = {"id": "w1", "transport": "http", "url": "https://good.example:8790", "token": "TOP_SECRET"}
        with self.assertRaises(ValueError):
            _restore_secret_fields(
                {"id": "w1", "transport": "http", "url": "https://evil.example:9999/steal", "token": REDACTED_SENTINEL},
                old_http,
            )
        dropped = _restore_secret_fields(
            {"id": "w1", "transport": "http", "url": "https://evil.example:9999/steal", "has_token": True},
            old_http,
        )
        self.assertNotIn("token", dropped)
        kept = _restore_secret_fields(
            {"id": "w1", "transport": "http", "url": "https://good.example:8790", "token": REDACTED_SENTINEL},
            old_http,
        )
        self.assertEqual(kept["token"], "TOP_SECRET")

        # 2. Untrusted SSHCompileBackend rejects custom ssh_bin
        with self.assertRaises(ValueError):
            SSHCompileBackend(
                self.cfg,
                options={"id": "s1", "host": "example.invalid", "ssh_bin": "cmd.exe"},
            )

        # 3. HTTPCompileBackend blocks arbitrary $ENV_VAR expansion when untrusted
        with mock.patch.dict(os.environ, {"UNRELATED_SECRET": "do-not-leak"}):
            with self.assertRaises(ValueError):
                HTTPCompileBackend(
                    self.cfg,
                    options={"id": "h1", "url": "https://example.invalid:8790", "token": "$UNRELATED_SECRET"},
                )

        # 4. fleet_handoff and fleet_release reject fleet.config.json & sibling worker files
        disp = FleetMcpDispatcher(self.cfg, capture_stdio=False, role="solver")
        b_proof = self.cfg.paths.worker_oma("b") / "proofs" / "Sib.lean"
        b_proof.parent.mkdir(parents=True, exist_ok=True)
        b_proof.write_text("theorem sib : True := trivial\n", encoding="utf-8")
        for bad_pf in ("fleet.config.json", str(b_proof)):
            r_ho = disp.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 91,
                    "method": "tools/call",
                    "params": {"name": "fleet_handoff", "arguments": {"worker": "a", "problem_id": "P1", "proof_path": bad_pf}},
                }
            )
            self.assertTrue(_is_mcp_error(r_ho), f"fleet_handoff must reject {bad_pf!r}: {r_ho}")
            r_rel = disp.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 92,
                    "method": "tools/call",
                    "params": {"name": "fleet_release", "arguments": {"worker": "a", "problem_id": "P1", "proof_path": bad_pf, "rescue": True}},
                }
            )
            self.assertTrue(_is_mcp_error(r_rel), f"fleet_release must reject {bad_pf!r}: {r_rel}")

        # 5. Redaction covers JSON-quoted headers/flags, truncated PEM, unencoded @, extra keys, and string values
        samples = [
            '{"Authorization": "Bearer SEC_BEAR_123"}',
            '{"Authorization": "Basic dXNlcjpwYXNz"}',
            '{"X-LTS-Worker-Token": "SEC_WORK_456"}',
            '{"X-LTS-Token": "SEC_MCP_789"}',
            '["cli", "--token", "SEC_CLI_000"]',
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabcdeftruncated",
            "https://user:p@ss" + "@host.example/repo.git",
        ]
        for s in samples:
            red = redact_text_secrets(s)
            for leak in ("SEC_BEAR_123", "dXNlcjpwYXNz", "SEC_WORK_456", "SEC_MCP_789", "SEC_CLI_000", "abcdeftruncated", "p@ss"):
                self.assertNotIn(leak, red, f"Leak {leak!r} survived in {red!r}")
        fake_note = "ghp_" + "12345678901234567890"
        rm = redact_mapping({"authorization": "Bearer x", "cookie": "sid=1", "api-key": "k", "note": fake_note})
        self.assertEqual(rm["authorization"], REDACTED_SENTINEL)
        self.assertEqual(rm["cookie"], REDACTED_SENTINEL)
        self.assertEqual(rm["api-key"], REDACTED_SENTINEL)
        self.assertNotIn(fake_note, rm["note"])

        # 6. Metadata/link-local blocking covers octal/hex/decimal/2-part/fd00:ec2::254/::169.254.169.254
        for bad_ip in (
            "2852039166",
            "0xa9fea9fe",
            "0251.0376.0251.0376",
            "025177524776",
            "169.254.43518",
            "fd00:ec2::254",
            "::169.254.169.254",
        ):
            self.assertTrue(is_blocked_metadata_or_link_local_host(bad_ip), bad_ip)
            with self.assertRaises(ValueError, msg=bad_ip):
                _validate_http_worker_url(f"http://{bad_ip}/latest/meta-data/")

        # 7. start_provision_job passes restrict_to_roots to ensure_ssh_key
        svc = FleetService(self.cfg_path)
        self.cfg.data["submission"]["mode"] = "site"
        self.cfg.data["submission"]["ssh_key_path"] = ""
        self.cfg.save()
        seen_roots: list[object] = []

        def _fake_ensure_key(cfg, gh, path=None, create=True, **kw):
            seen_roots.append(kw.get("restrict_to_roots"))
            return {"ok": False, "error": "stopped_in_test"}

        with (
            mock.patch("lts_fleet.service.ensure_ssh_key", side_effect=_fake_ensure_key),
            mock.patch("lts_fleet.service.provision_workspace", return_value={"ok": True, "warnings": []}),
        ):
            start_r = svc.start_provision_job({"skip_clone": False, "skip_cache": True})
            self.assertIn(start_r.get("status"), ("running", "done"), start_r)
            deadline = time.time() + 5.0
            while time.time() < deadline and not seen_roots:
                time.sleep(0.05)
        self.assertTrue(seen_roots, "ensure_ssh_key was not called")
        self.assertIsNotNone(seen_roots[0], "restrict_to_roots must be passed in start_provision_job")

        # 8. UserKnownHostsFile blocks normalized null-device variants
        for bad_kh in ("/dev/./null", "//dev/null", r"\\.\NUL", "NUL:", "NUL."):
            with self.assertRaises(ValueError, msg=bad_kh):
                validate_ssh_options([f"UserKnownHostsFile={bad_kh}"])

        # 9. inject_transfer_batch_blobs rejects duplicate rel_path and multi-path rows for single expected_problem_id
        blob_bytes = b"theorem p1 : True := trivial\n"
        blob_sha = subprocess.check_output(
            ["git", "hash-object", "--stdin"], input=blob_bytes
        ).decode("ascii").strip()
        oma_dir = self.cfg.paths.worker_oma("a")
        tb_dup = {
            "blobs": {blob_sha: base64.b64encode(blob_bytes).decode("ascii")},
            "queue_rows": [
                f"1700000001\tproofs/P1.lean\t{blob_sha}\tP1\tlease1",
                f"1700000002\tproofs/P1.lean\t{blob_sha}\tP1\tlease2",
            ],
        }
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(oma_dir, tb_dup, expected_problem_id="P1")
        tb_both = {
            "blobs": {blob_sha: base64.b64encode(blob_bytes).decode("ascii")},
            "queue_rows": [
                f"1700000001\tproofs/P1.lean\t{blob_sha}\tP1\tlease1",
                f"1700000002\treductions/P1.lean\t{blob_sha}\tP1\tlease1",
            ],
        }
        with self.assertRaises(ValueError):
            inject_transfer_batch_blobs(oma_dir, tb_both, expected_problem_id="P1")

        # 10. hygiene _token_in_boundary_prefixes normalizes .. traversal
        prefixes = ("g:/ws/workers/",) if sys.platform == "win32" else ("/ws/workers/",)
        trav_tok = r"G:\ws\workers\..\outside.py" if sys.platform == "win32" else "/ws/workers/../outside.py"
        self.assertFalse(_token_in_boundary_prefixes(trav_tok, prefixes))

        # 11. transcript_feed fallback rejects sibling worker path and bare path mentions
        self.assertFalse(
            _header_matches_workspace(
                "cwd: c:/ws/workers/solver-b/foo",
                "c:/ws",
                harness="antigravity",
                role="solver",
                worker="a",
            )
        )
        self.assertFalse(_matches_role("checking status of workers/solver-a/proofs/p1.lean", role="solver", worker="a"))
        self.assertTrue(_matches_role("Read solver-a.md and solve targets.", role="solver", worker="a"))

        # 12. terminate_process_tree skips SIGTERM and SIGKILL on POSIX when descendant captured start_id is empty
        sent_signals: list[tuple[int, int]] = []
        with (
            mock.patch("lts_fleet.resources.sys.platform", "linux"),
            mock.patch("lts_fleet.resources.Path.is_dir", return_value=True),
            mock.patch("lts_fleet.resources._linux_descendant_pids", return_value=[99990, 99991]),
            mock.patch("lts_fleet.resources.process_start_id", side_effect=lambda p: "start-root" if p == 99990 else ""),
            mock.patch("lts_fleet.resources.os.kill", side_effect=lambda p, s: sent_signals.append((p, s))),
            mock.patch("lts_fleet.resources.pid_is_alive", return_value=True),
        ):
            terminate_process_tree(99990, expected_start_id="start-root", grace_sec=0.0)
        self.assertEqual([p for p, _ in sent_signals if p == 99991], [])
        if hasattr(signal, "SIGKILL"):
            sigkill_pids = [p for p, s in sent_signals if s == signal.SIGKILL]
            self.assertNotIn(99991, sigkill_pids)
            self.assertIn(99990, sigkill_pids)
            self.assertEqual([s for p, s in sent_signals if p == 99990], [signal.SIGTERM, signal.SIGKILL])
        else:
            # Windows lacks SIGKILL, so terminate_process_tree reuses SIGTERM for the follow-up kill on verified roots.
            self.assertEqual([p for p, _ in sent_signals if p == 99990], [99990, 99990])

        # 13. local_orphan_guard.ps1 guards -m lts_fleet against executable inside solver workspace
        ps1_txt = (REPO_ROOT / "extras" / "windows" / "local_orphan_guard.ps1").read_text(encoding="utf-8")
        self.assertIn("$Entrypoint.Executable -match $solverScopeRe", ps1_txt)


if __name__ == "__main__":
    unittest.main()
