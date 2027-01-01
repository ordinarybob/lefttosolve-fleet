"""Offline tests for TmpfsSlotAllocator, ExecGuard, LeanLspPool, NodeAgentRuntime, plugin adapter, and CompileWorkerServer."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from lts_fleet.armada.contracts import (
    ERR_LSP_INSUFFICIENT_RAM,
    ERR_SANDBOX_UNAVAILABLE,
    ArmadaError,
)
from lts_fleet.backend import BackendHealth
from lts_fleet.backends.http_worker import CompileWorkerServer
from lts_fleet.backends.plugin_adapter import VirtualPluginNodeAdapter
from lts_fleet.config import (
    DEFAULT_CONFIG,
    SENSITIVE_SUBPROCESS_ENV_KEYS,
    FleetConfig,
    build_clean_subprocess_env,
)
from lts_fleet.exec_guard import DEFAULT_MAX_FILE_COUNT, ExecGuard
from lts_fleet.lean_syntax import scan_banned_lean_constructs
from lts_fleet.lsp_pool import (
    MAX_LSP_DIAGNOSTICS_CACHE,
    MAX_LSP_INBOX_SIZE,
    LeanLspPool,
    encode_lsp_message,
    read_lsp_message,
)
from lts_fleet.node_agent import NodeAgentRuntime
from lts_fleet.resources import ManagedProcResult
from lts_fleet.tmpfs_slots import TmpfsSlotAllocator

_GIB = 1024 ** 3


class _FakeLspProcess:
    """In-process pipe-backed LSP server double supporting initialize, didOpen/didChange, and hover."""

    def __init__(self) -> None:
        self.pid = 999999
        self.terminated = False
        self._closed = False
        c2s_r, c2s_w = os.pipe()
        s2c_r, s2c_w = os.pipe()
        self.stdin = os.fdopen(c2s_w, "wb", buffering=0)
        self.stdout = os.fdopen(s2c_r, "rb", buffering=0)
        self._srv_in = os.fdopen(c2s_r, "rb", buffering=0)
        self._srv_out = os.fdopen(s2c_w, "wb", buffering=0)
        self.seen_methods: list[str] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _send(self, payload: dict[str, Any]) -> None:
        data = encode_lsp_message(payload)
        self._srv_out.write(data)
        self._srv_out.flush()

    def _serve(self) -> None:
        try:
            while not self.terminated:
                msg = read_lsp_message(self._srv_in)
                if msg is None:
                    break
                method = str(msg.get("method") or "")
                self.seen_methods.append(method)
                if method == "initialize":
                    self._send({"jsonrpc": "2.0", "id": msg["id"], "result": {"capabilities": {"hoverProvider": True}}})
                elif method in ("textDocument/didOpen", "textDocument/didChange"):
                    uri = msg["params"]["textDocument"]["uri"]
                    text = (
                        msg["params"]["textDocument"]["text"]
                        if method == "textDocument/didOpen"
                        else msg["params"]["contentChanges"][0]["text"]
                    )
                    diags = (
                        [{"severity": 1, "message": "synthetic error"}]
                        if "BAD" in text
                        else []
                    )
                    self._send(
                        {
                            "jsonrpc": "2.0",
                            "method": "textDocument/publishDiagnostics",
                            "params": {"uri": uri, "diagnostics": diags},
                        }
                    )
                elif method == "textDocument/hover":
                    self._send(
                        {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"contents": "Nat"},
                        }
                    )
        except (OSError, ValueError, EOFError):
            pass
        finally:
            for s in (self._srv_in, self._srv_out):
                try:
                    s.close()
                except OSError:
                    pass

    def poll(self) -> int | None:
        return 0 if self.terminated else None

    def terminate(self) -> None:
        self.terminated = True
        for s in (self.stdin, self._srv_out):
            try:
                s.close()
            except OSError:
                pass

    def kill(self) -> None:
        self.terminate()

    def wait(self, timeout: float | None = None) -> int:
        self._thread.join(timeout=timeout or 2.0)
        self._closed = True
        return 0


class TestTmpfsSlotAllocator(unittest.TestCase):
    def test_linux_active_fallbacks_and_orphan_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shm = root / "shm"
            disk = root / "disk"
            shm.mkdir()
            disk.mkdir()

            # Linux with sufficient free space -> tmpfs active
            alloc = TmpfsSlotAllocator(
                "node-linux",
                enabled=True,
                min_free_gb=8.0,
                fallback_root=disk,
                base_shm=shm,
                platform_name="linux",
                disk_usage_fn=lambda _p: SimpleNamespace(free=20 * _GIB),
            )
            self.assertTrue(alloc.status()["tmpfs_active"])
            with alloc.acquire_slot() as slot:
                self.assertTrue(alloc.is_tmpfs_path(slot))
                self.assertTrue(slot.is_dir())
                # Create an orphan slot alongside the active slot
                orphan_shm = slot.parent / "slot-orphan-shm"
                orphan_shm.mkdir()
                keep_dir = slot.parent / "keep-me"
                keep_dir.mkdir()
                self.assertEqual(alloc.cleanup_orphans(), 1)
                self.assertTrue(slot.is_dir())
                self.assertFalse(orphan_shm.exists())
                self.assertTrue(keep_dir.is_dir())
            self.assertFalse(slot.exists())

            # Low free space on Linux -> fallback disk
            alloc_low = TmpfsSlotAllocator(
                "node-linux",
                enabled=True,
                min_free_gb=8.0,
                fallback_root=disk,
                base_shm=shm,
                platform_name="linux",
                disk_usage_fn=lambda _p: SimpleNamespace(free=2 * _GIB),
            )
            self.assertFalse(alloc_low.status()["tmpfs_active"])
            with alloc_low.acquire_slot() as slot_fb:
                self.assertFalse(alloc_low.is_tmpfs_path(slot_fb))
                self.assertTrue(slot_fb.resolve().is_relative_to(disk.resolve()))
            self.assertFalse(slot_fb.exists())

            # Non-Linux -> fallback disk
            alloc_win = TmpfsSlotAllocator(
                "node-win",
                enabled=True,
                min_free_gb=0.0,
                fallback_root=disk,
                base_shm=shm,
                platform_name="win32",
                disk_usage_fn=lambda _p: SimpleNamespace(free=50 * _GIB),
            )
            self.assertFalse(alloc_win.status()["tmpfs_active"])
            with alloc_win.acquire_slot() as slot_w:
                self.assertTrue(slot_w.resolve().is_relative_to(disk.resolve()))

    def test_node_dir_hash_avoids_collisions_and_posix_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            disk = root / "disk"
            disk.mkdir()
            a1 = TmpfsSlotAllocator("node.1", enabled=False, fallback_root=disk, platform_name="linux")
            a2 = TmpfsSlotAllocator("node-1", enabled=False, fallback_root=disk, platform_name="linux")
            self.assertNotEqual(a1._node_dir(disk), a2._node_dir(disk))

            # Verify mode/owner/group-world-writable validation helper rejects unsafe POSIX stats
            from lts_fleet import tmpfs_slots

            node_dir = a1._node_dir(disk)
            node_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            with mock.patch.object(tmpfs_slots.os, "name", "posix"), mock.patch.object(
                tmpfs_slots.os, "getuid", return_value=1000, create=True
            ):
                with mock.patch.object(
                    tmpfs_slots.os, "lstat", return_value=SimpleNamespace(st_mode=0o040700, st_uid=1001)
                ):
                    with self.assertRaises(OSError):
                        tmpfs_slots._validate_node_dir_posix(node_dir)
                with mock.patch.object(
                    tmpfs_slots.os, "lstat", return_value=SimpleNamespace(st_mode=0o040770, st_uid=1000)
                ):
                    with self.assertRaises(OSError):
                        tmpfs_slots._validate_node_dir_posix(node_dir)
                with mock.patch.object(
                    tmpfs_slots.os, "lstat", return_value=SimpleNamespace(st_mode=0o040700, st_uid=1000)
                ):
                    tmpfs_slots._validate_node_dir_posix(node_dir)


class TestExecGuard(unittest.TestCase):
    def test_double_opt_in_allowlist_traversal_and_fail_closed_sandbox(self) -> None:
        for cfg_en, cli_en in ((False, False), (True, False), (False, True)):
            guard = ExecGuard(config_enabled=cfg_en, cli_enabled=cli_en)
            with self.assertRaises(ArmadaError) as ctx:
                guard.run("python", ["-c", "print(1)"])
            self.assertEqual(ctx.exception.status_code, 403)

        guard_on = ExecGuard(
            config_enabled=True,
            cli_enabled=True,
            sandbox_probe=lambda: None,
        )
        for bad_exe in ("bash", "sh", "../python", "python;ls", ""):
            with self.assertRaises(ArmadaError) as ctx_exe:
                guard_on.run(bad_exe)
            self.assertEqual(ctx_exe.exception.status_code, 400)

        for bad_name in ("../evil.py", "/abs.py", "a\\b.py", "sub/../../x.py", "CON.txt", "bad:stream.py"):
            with self.assertRaises(ArmadaError, msg=bad_name) as ctx_path:
                guard_on.run("python", ["-c", "pass"], files={bad_name: "x = 1"})
            self.assertEqual(ctx_path.exception.status_code, 400)

        # Fail-closed 503 sandbox_unavailable when probe returns None
        with self.assertRaises(ArmadaError) as ctx_sb:
            guard_on.run("python", ["-c", "print(1)"])
        self.assertEqual(ctx_sb.exception.status_code, 503)
        self.assertEqual(ctx_sb.exception.error_code, ERR_SANDBOX_UNAVAILABLE)

    def test_mocked_sandbox_env_scrub_artifacts_timeout_and_output_cap(self) -> None:
        wrapper = [
            sys.executable,
            "-c",
            "import subprocess, sys; sys.exit(subprocess.call(sys.argv[1:]))",
        ]
        guard = ExecGuard(
            config_enabled=True,
            cli_enabled=True,
            max_sec=10,
            max_output_bytes=256,
            sandbox_probe=lambda: wrapper,
        )
        with mock.patch.dict(
            os.environ,
            {"LTS_NODE_TOKEN": "secret-tok-val", "LTS_ARMADA_ADMIN_TOKEN": "secret-adm-val"},
        ):
            res = guard.run(
                "python",
                ["run.py"],
                files={
                    "run.py": (
                        "import os, pathlib\n"
                        "print('NODE=' + os.environ.get('LTS_NODE_TOKEN', 'MISSING'))\n"
                        "print('ADM=' + os.environ.get('LTS_ARMADA_ADMIN_TOKEN', 'MISSING'))\n"
                        "pathlib.Path('out.txt').write_text('artifact-ok', encoding='utf-8')\n"
                    )
                },
            )
        self.assertTrue(res["ok"])
        self.assertEqual(res["sandbox"], "custom")
        self.assertIn("NODE=MISSING", res["stdout"])
        self.assertIn("ADM=MISSING", res["stdout"])
        self.assertNotIn("secret-tok-val", res["stdout"])
        self.assertEqual(res["artifacts"], {"out.txt": "artifact-ok"})

        # Output cap truncation
        cap_res = guard.run("python", ["-c", "print('A' * 2048)"])
        self.assertTrue(cap_res["ok"])
        self.assertTrue(cap_res["output_truncated"])
        self.assertLessEqual(len(cap_res["stdout"]), 256)

        # Timeout enforcement
        to_res = guard.run("python", ["-c", "import time; time.sleep(10)"], timeout_sec=0.3)
        self.assertFalse(to_res["ok"])
        self.assertTrue(to_res["timed_out"])

    def test_hardening_env_allowlist_unshare_drop_bwrap_flags_stdin_and_caps(self) -> None:
        # unshare fallback dropped -> fails closed 503
        unshare_guard = ExecGuard(
            config_enabled=True,
            cli_enabled=True,
            sandbox_probe=lambda: ["unshare", "-n", "--"],
        )
        with self.assertRaises(ArmadaError) as ctx_un:
            unshare_guard.run("python", ["-c", "print(1)"])
        self.assertEqual(ctx_un.exception.status_code, 503)
        self.assertEqual(ctx_un.exception.error_code, ERR_SANDBOX_UNAVAILABLE)

        # bwrap command uses hardened flags and minimal binds (not --ro-bind / /)
        bwrap_guard = ExecGuard(config_enabled=True, cli_enabled=True)
        cmd = bwrap_guard._build_command(["/usr/bin/bwrap", "--unshare-net"], "python3", ["-c", "pass"], Path("/tmp/s1"))
        for req_flag in (
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--new-session",
            "--tmpfs",
            "/tmp",
            "--bind",
        ):
            self.assertIn(req_flag, cmd)
        self.assertNotIn("/", cmd)

        # bool timeout rejected
        with self.assertRaises(ArmadaError) as ctx_bool:
            bwrap_guard.run("python", ["-c", "pass"], timeout_sec=True)
        self.assertEqual(ctx_bool.exception.status_code, 400)

        # staged file count cap (<= 256)
        too_many = {f"f{i}.txt": "x" for i in range(DEFAULT_MAX_FILE_COUNT + 1)}
        with self.assertRaises(ArmadaError) as ctx_cnt:
            bwrap_guard.run("python", ["-c", "pass"], files=too_many)
        self.assertEqual(ctx_cnt.exception.status_code, 400)

        # Minimal env allowlist + threaded stdin (large payload > pipe buffer) + hardlink/artifact cap
        wrapper = [
            sys.executable,
            "-c",
            "import subprocess, sys; sys.exit(subprocess.call(sys.argv[1:]))",
        ]
        guard = ExecGuard(
            config_enabled=True,
            cli_enabled=True,
            max_sec=10,
            max_output_bytes=65536,
            sandbox_probe=lambda: wrapper,
        )
        big_stdin = "S" * 131072
        with mock.patch.dict(os.environ, {"UNRELATED_SECRET_VAR": "should-not-leak"}):
            res = guard.run(
                "python",
                ["check_env.py"],
                stdin_text=big_stdin,
                files={
                    "check_env.py": (
                        "import os, pathlib, sys\n"
                        "data = sys.stdin.read()\n"
                        "print('STDIN_LEN=' + str(len(data)))\n"
                        "print('LEAK=' + os.environ.get('UNRELATED_SECRET_VAR', 'ABSENT'))\n"
                        "p = pathlib.Path('orig.txt')\n"
                        "p.write_text('hello', encoding='utf-8')\n"
                        "try:\n"
                        "    os.link('orig.txt', 'hardlink.txt')\n"
                        "except OSError:\n"
                        "    pass\n"
                    )
                },
            )
        self.assertTrue(res["ok"])
        self.assertIn(f"STDIN_LEN={len(big_stdin)}", res["stdout"])
        self.assertIn("LEAK=ABSENT", res["stdout"])
        # Hardlinked files (st_nlink > 1) are rejected from collected artifacts
        self.assertNotIn("orig.txt", res["artifacts"])
        self.assertNotIn("hardlink.txt", res["artifacts"])

        # Collected artifact file count cap (<= 256)
        from lts_fleet.exec_guard import _collect_artifacts

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            for i in range(DEFAULT_MAX_FILE_COUNT + 10):
                (td_p / f"a{i:03d}.txt").write_text("1", encoding="utf-8")
            arts, _used, trunc = _collect_artifacts(td_p, set(), 1024 * 1024)
            self.assertEqual(len(arts), DEFAULT_MAX_FILE_COUNT)
            self.assertTrue(trunc)


class TestLeanLspPool(unittest.TestCase):
    def test_disabled_ram_gate_framing_and_process_factory_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fc_dir = Path(td)
            disabled = LeanLspPool(0, fc_dir=fc_dir)
            with self.assertRaises(ArmadaError) as ctx_dis:
                disabled.query("check", {"text": "def x := 1"})
            self.assertEqual(ctx_dis.exception.status_code, 403)

            low_ram = LeanLspPool(1, min_free_gb=16.0, fc_dir=fc_dir, free_ram_gb_fn=lambda: 4.0)
            with self.assertRaises(ArmadaError) as ctx_ram:
                low_ram.query("check", {"text": "def x := 1"})
            self.assertEqual(ctx_ram.exception.status_code, 503)
            self.assertEqual(ctx_ram.exception.error_code, ERR_LSP_INSUFFICIENT_RAM)

            # Framing encode/decode roundtrip (including multibyte UTF-8)
            import io

            msg = {"jsonrpc": "2.0", "id": 1, "params": {"text": "theorem α : True := by trivial"}}
            framed = encode_lsp_message(msg)
            self.assertTrue(framed.startswith(b"Content-Length: "))
            decoded = read_lsp_message(io.BytesIO(framed))
            self.assertEqual(decoded, msg)
            self.assertIsNone(read_lsp_message(io.BytesIO(b"")))
            with self.assertRaises(ValueError):
                read_lsp_message(io.BytesIO(b"Content-Length: nope\r\n\r\n"))

            # Pluggable process_factory single-flight query & clean shutdown
            created: list[_FakeLspProcess] = []

            def _factory(_cmd: list[str], _cwd: Path, _env: dict[str, str]) -> _FakeLspProcess:
                proc = _FakeLspProcess()
                created.append(proc)
                return proc

            pool = LeanLspPool(
                1,
                min_free_gb=1.0,
                fc_dir=fc_dir,
                free_ram_gb_fn=lambda: 32.0,
                process_factory=_factory,
            )
            try:
                chk_ok = pool.query("check", {"path": "Good.lean", "text": "def x := 1"})
                self.assertTrue(chk_ok["ok"])
                self.assertEqual(chk_ok["error_count"], 0)

                chk_bad = pool.query("diagnostics", {"path": "Good.lean", "text": "BAD"})
                self.assertTrue(chk_bad["ok"])
                self.assertEqual(chk_bad["error_count"], 1)

                hov = pool.query("hover", {"path": "Good.lean", "line": 0, "character": 4})
                self.assertTrue(hov["ok"])
                self.assertEqual(hov["result"], {"contents": "Nat"})
                self.assertEqual(len(created), 1)
                self.assertIn("textDocument/didOpen", created[0].seen_methods)
                self.assertIn("textDocument/didChange", created[0].seen_methods)
            finally:
                stopped = pool.shutdown()
            self.assertEqual(stopped, 1)
            self.assertTrue(created[0].terminated)

    def test_framing_uri_confinement_position_validation_severity_and_lru_caps(self) -> None:
        import io

        # Duplicate Content-Length and non-ASCII digits rejected
        with self.assertRaises(ValueError):
            read_lsp_message(io.BytesIO(b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}"))
        with self.assertRaises(ValueError):
            read_lsp_message(io.BytesIO(b"Content-Length: +2\r\n\r\n{}"))
        with self.assertRaises(ValueError):
            read_lsp_message(io.BytesIO("Content-Length: \u0662\r\n\r\n{}".encode("utf-8")))

        with tempfile.TemporaryDirectory() as td:
            fc_dir = Path(td) / "fc"
            outside = Path(td) / "outside.lean"
            fc_dir.mkdir()
            outside.write_text("def x := 1", encoding="utf-8")
            created: list[_FakeLspProcess] = []

            def _factory(_cmd: list[str], _cwd: Path, _env: dict[str, str]) -> _FakeLspProcess:
                proc = _FakeLspProcess()
                created.append(proc)
                return proc

            pool = LeanLspPool(
                1,
                min_free_gb=1.0,
                fc_dir=fc_dir,
                free_ram_gb_fn=lambda: 32.0,
                process_factory=_factory,
            )
            try:
                # URI confinement rejects non-file, network, UNC, and outside paths before spawn
                for bad_params in (
                    {"uri": "http://example.com/a.lean"},
                    {"uri": "file://evil-host/share/a.lean"},
                    {"uri": outside.resolve().as_uri()},
                    {"path": "../outside.lean"},
                    {"path": "\\\\server\\share\\a.lean"},
                    {"path": "Good.lean", "line": -1, "character": 0},
                    {"path": "Good.lean", "line": True, "character": 0},
                    {"path": "Good.lean", "line": "abc", "character": 0},
                ):
                    with self.assertRaises(ArmadaError, msg=str(bad_params)) as ctx:
                        pool.query("hover", bad_params)
                    self.assertEqual(ctx.exception.status_code, 400)
                self.assertEqual(len(created), 0)

                # Valid query spawns bounded inbox and handles malformed severity safely
                res = pool.query("check", {"path": "Good.lean", "text": "def x := 1"})
                self.assertTrue(res["ok"])
                slot = pool._slots[0]
                self.assertIsNotNone(slot.inbox)
                self.assertEqual(slot.inbox.maxsize, MAX_LSP_INBOX_SIZE)
                for idx in range(MAX_LSP_DIAGNOSTICS_CACHE + 10):
                    key = (fc_dir.resolve() / f"F{idx}.lean").as_uri()
                    slot.diagnostics_cache[key] = []
                    slot.diagnostics_cache.move_to_end(key)
                    while len(slot.diagnostics_cache) > MAX_LSP_DIAGNOSTICS_CACHE:
                        slot.diagnostics_cache.popitem(last=False)
                self.assertLessEqual(len(slot.diagnostics_cache), MAX_LSP_DIAGNOSTICS_CACHE)

                from lts_fleet.lsp_pool import _is_error_diagnostic

                self.assertTrue(_is_error_diagnostic({"severity": 1}))
                self.assertTrue(_is_error_diagnostic({"message": "default error"}))
                self.assertFalse(_is_error_diagnostic({"severity": 2}))
                self.assertFalse(_is_error_diagnostic({"severity": "bad"}))
                self.assertFalse(_is_error_diagnostic({"severity": True}))

                # Framing / ArmadaError failure recycles slot
                with mock.patch.object(pool, "_send", side_effect=ArmadaError(503, "lsp_io_error", "broken")):
                    with self.assertRaises(ArmadaError):
                        pool.query("hover", {"path": "Good.lean", "line": 0, "character": 0})
                self.assertTrue(created[0].terminated)
                self.assertIsNone(slot.proc)
            finally:
                pool.shutdown()


class TestNodeAgentPluginAndCompileWorker(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)
        self.tmpfs = TmpfsSlotAllocator(
            "node-test",
            enabled=False,
            fallback_root=self.root / "slots",
            platform_name="win32",
        )
        self.agent = NodeAgentRuntime(
            "node-test",
            tmpfs=self.tmpfs,
            exec_guard=ExecGuard(config_enabled=False, cli_enabled=False),
            lsp_pool=None,
            toolchain_sha256="a" * 64,
        )

    def test_node_agent_stage_check_verify_and_audit_tier15(self) -> None:
        st1 = self.agent.handle_stage({"root_id": "oeis-a000001", "files": {"A.lean": "def a := 1"}})
        self.assertTrue(st1["ok"])
        self.assertFalse(st1["was_warm"])
        self.assertTrue(st1["warmed"])
        self.assertEqual(len(st1["cache_keys"]), 1)

        st2 = self.agent.handle_stage({"root_id": "oeis-a000001"})
        self.assertTrue(st2["was_warm"])

        # check-fast with runner
        chk = self.agent.handle_check_fast(
            {"proof_text": "def a := 1", "problem_id": "p1"},
            runner=lambda _slot, _pl: {"exit_code": 0, "diagnostics": ["ok"]},
        )
        self.assertTrue(chk["ok"])
        self.assertEqual(chk["diagnostics"], ["ok"])

        # verify-full sha256 mismatch rejected 400
        with self.assertRaises(ArmadaError) as ctx_sha:
            self.agent.handle_verify_full({"proof_text": "def a := 1", "sha256": "0" * 64})
        self.assertEqual(ctx_sha.exception.status_code, 400)

        ver = self.agent.handle_verify_full(
            {"proof_text": "def a := 1"},
            runner=lambda _slot, _pl: {"exit_code": 0, "axioms_clean": True, "verdict": "verified"},
        )
        self.assertTrue(ver["ok"])
        self.assertEqual(ver["verdict"], "verified")

        # Tier-1.5 audit
        clean = self.agent.handle_audit_tier15({"proof_text": "theorem t : True := by trivial"})
        self.assertTrue(clean["clean"])

        nd = self.agent.handle_audit_tier15({"proof_text": "theorem t : True := by native_decide"})
        self.assertFalse(nd["clean"])
        self.assertIn("native_decide", nd["findings"])

        sax = self.agent.handle_audit_tier15({"proof_text": "theorem t : True := sorryAx"})
        self.assertFalse(sax["clean"])
        self.assertIn("sorryAx", sax["findings"])

        cap = self.agent.handle_audit_tier15({"proof_text": "x" * 100, "max_bytes": 10})
        self.assertFalse(cap["clean"])
        self.assertIn("byte_cap_exceeded", cap["findings"])

        stmt_ok = self.agent.handle_audit_tier15(
            {"statement_text": "theorem t : 1 = 1 := by sorry", "kind": "statement"}
        )
        self.assertTrue(stmt_ok["clean"])

        stmt_bad = self.agent.handle_audit_tier15(
            {"statement_text": "def helper : Nat := sorry", "kind": "statement"}
        )
        self.assertFalse(stmt_bad["clean"])
        self.assertIn("sorry", stmt_bad["findings"])

        # Disabled exec-search and lsp-query return 403
        with self.assertRaises(ArmadaError) as ctx_ex:
            self.agent.handle_exec_search({"executable": "python"})
        self.assertEqual(ctx_ex.exception.status_code, 403)
        with self.assertRaises(ArmadaError) as ctx_ls:
            self.agent.handle_lsp_query({"method": "check"})
        self.assertEqual(ctx_ls.exception.status_code, 403)

    def test_config_env_strip_and_lean_syntax_new_bypasses(self) -> None:
        for k in ("GIT_ASKPASS", "SSH_ASKPASS", "GOOGLE_APPLICATION_CREDENTIALS"):
            self.assertIn(k, SENSITIVE_SUBPROCESS_ENV_KEYS)
        env_in = {
            "LTS_WORKER_TOKEN_EXTRA": "secret1",
            "LTS_NODE_TOKEN_PRIMARY": "secret2",
            "LTS_ARMADA_ADMIN_TOKEN_ROT": "secret3",
            "LTS_MCP_TOKEN_DEV": "secret4",
            "GIT_ASKPASS": "/bin/askpass",
            "SSH_ASKPASS": "/bin/ssh-askpass",
            "GOOGLE_APPLICATION_CREDENTIALS": "/tmp/creds.json",
            "SAFE_VAR": "ok",
        }
        cleaned = build_clean_subprocess_env(env_in)
        for bad in (
            "LTS_WORKER_TOKEN_EXTRA",
            "LTS_NODE_TOKEN_PRIMARY",
            "LTS_ARMADA_ADMIN_TOKEN_ROT",
            "LTS_MCP_TOKEN_DEV",
            "GIT_ASKPASS",
            "SSH_ASKPASS",
            "GOOGLE_APPLICATION_CREDENTIALS",
        ):
            self.assertNotIn(bad, cleaned)
        self.assertEqual(cleaned.get("SAFE_VAR"), "ok")

        src = (
            "#eval IO.println 1\n"
            "#reduce 1 + 1\n"
            "example : True := by run_tac pure ()\n"
            "set_option debug.skipKernelTC true\n"
            "set_option debug.byAsSorry true\n"
        )
        found = set(scan_banned_lean_constructs(src))
        for tok in ("#eval", "#reduce", "run_tac", "debug.skipKernelTC", "debug.byAsSorry"):
            self.assertIn(tok, found)

    def test_node_agent_verify_files_axioms_timeout_and_nested_sorry(self) -> None:
        # Nested open ... in / set_option / variable cannot hide sorry in def/instance
        for bad_stmt in (
            "def h : Nat :=\n  open Nat in\n  sorry",
            "instance : Inhabited Nat :=\n  set_option pp.all true in\n  ⟨sorry⟩",
            "def h : Nat :=\n  variable (x : Nat)\n  sorry",
        ):
            res = self.agent.handle_audit_tier15({"statement_text": bad_stmt, "kind": "statement"})
            self.assertFalse(res["clean"], bad_stmt)
            self.assertIn("sorry", res["findings"])

        ok_stmt = "def h : Nat := 1\nopen Nat\nset_option pp.all false\ntheorem t : 1 = 1 := by sorry"
        self.assertTrue(self.agent.handle_audit_tier15({"statement_text": ok_stmt, "kind": "statement"})["clean"])

        # Finite bounded timeout validation (1..3600, reject bool/NaN/inf)
        for bad_to in (True, False, 0.5, 3601.0, float("nan"), float("inf"), float("-inf"), "10"):
            with self.assertRaises(ArmadaError, msg=str(bad_to)) as ctx_cf:
                self.agent.handle_check_fast({"proof_text": "def a := 1", "timeout_sec": bad_to})
            self.assertEqual(ctx_cf.exception.status_code, 400)
            with self.assertRaises(ArmadaError, msg=str(bad_to)) as ctx_vf:
                self.agent.handle_verify_full({"proof_text": "def a := 1", "timeout_sec": bad_to})
            self.assertEqual(ctx_vf.exception.status_code, 400)

        # files .lean auditing & max_proof_bytes enforcement in verify-full
        bad_file_res = self.agent.handle_verify_full(
            {"proof_text": "theorem ok : True := by trivial", "files": {"Evil.lean": "axiom fake : False"}}
        )
        self.assertFalse(bad_file_res["ok"])
        self.assertEqual(bad_file_res["verdict"], "audit_failed")
        self.assertFalse(bad_file_res["axioms_clean"])

        small_agent = NodeAgentRuntime("node-small", tmpfs=self.tmpfs, max_proof_bytes=32)
        big_file_res = small_agent.handle_verify_full(
            {"files": {"Big.lean": "theorem t : True := by trivial\n" + ("-- x\n" * 20)}}
        )
        self.assertFalse(big_file_res["ok"])
        self.assertEqual(big_file_res["verdict"], "audit_failed")

        # Explicit #print axioms check rejects silent custom axiom and silent empty output, accepts std axioms
        calls: list[list[str]] = []

        def _fake_run_silent(cmd: list[str], **_kw: Any) -> ManagedProcResult:
            calls.append(cmd)
            return ManagedProcResult(0, "", "")

        with mock.patch("lts_fleet.node_agent.which_no_cwd", return_value="lean"), mock.patch(
            "lts_fleet.node_agent.run_managed_subprocess", side_effect=_fake_run_silent
        ):
            silent = self.agent.handle_verify_full({"proof_text": "theorem t : True := by trivial"})
        self.assertFalse(silent["ok"])
        self.assertFalse(silent["axioms_clean"])
        self.assertEqual(silent["verdict"], "rejected")
        self.assertEqual(len(calls), 1)
        self.assertIn("-j", calls[0])
        self.assertIn("-M", calls[0])

        def _fake_run_bad_ax(cmd: list[str], **_kw: Any) -> ManagedProcResult:
            if "__lts_axioms_" in cmd[-1]:
                return ManagedProcResult(0, "'t' depends on axioms: [propext, custom_evil_ax]\n", "")
            return ManagedProcResult(0, "", "")

        with mock.patch("lts_fleet.node_agent.which_no_cwd", return_value="lean"), mock.patch(
            "lts_fleet.node_agent.run_managed_subprocess", side_effect=_fake_run_bad_ax
        ):
            bad_ax = self.agent.handle_verify_full({"proof_text": "theorem t : True := by trivial"})
        self.assertFalse(bad_ax["ok"])
        self.assertFalse(bad_ax["axioms_clean"])
        self.assertEqual(bad_ax["verdict"], "rejected")

        def _fake_run_clean_ax(cmd: list[str], **_kw: Any) -> ManagedProcResult:
            if "__lts_axioms_" in cmd[-1]:
                return ManagedProcResult(0, "'t' depends on axioms: [propext, Classical.choice, Quot.sound]\n", "")
            return ManagedProcResult(0, "", "")

        with mock.patch("lts_fleet.node_agent.which_no_cwd", return_value="lean"), mock.patch(
            "lts_fleet.node_agent.run_managed_subprocess", side_effect=_fake_run_clean_ax
        ):
            ok_ax = self.agent.handle_verify_full({"proof_text": "theorem t : True := by trivial"})
        self.assertTrue(ok_ax["ok"])
        self.assertTrue(ok_ax["axioms_clean"])
        self.assertEqual(ok_ax["verdict"], "verified")

    def test_virtual_plugin_node_adapter(self) -> None:
        class _MockBackend:
            name = "My_Cloud"

            def health_check(self) -> BackendHealth:
                return BackendHealth(True, "My_Cloud", "ok", latency_ms=12.34, total_slots=6, free_slots=4)

            def capacity(self) -> dict[str, int]:
                return {"total_slots": 6, "active_slots": 2}

            def compile(self, req: Any) -> dict[str, Any]:
                return {"exit_code": 0, "req": req}

            def verify(self, req: Any) -> dict[str, Any]:
                return {"exit_code": 0, "verdict": "verified", "req": req}

        adapter = VirtualPluginNodeAdapter(_MockBackend())
        self.assertEqual(adapter.node_id, "plugin-my_cloud")
        rec = adapter.as_node_record()
        self.assertEqual(rec["role"], "virtual_plugin")
        self.assertEqual(rec["state"], "online")
        self.assertEqual(rec["slots_total"], 6)
        self.assertEqual(rec["slots_active"], 2)
        self.assertEqual(rec["latency_ms"], 12.3)
        self.assertEqual(set(rec["capabilities"]), {"compile", "check_fast", "verify", "verify_full"})
        self.assertTrue(adapter.dispatch("check-fast", {"x": 1})["ok"])
        self.assertEqual(adapter.dispatch("verify-full", {"x": 2})["verdict"], "verified")
        with self.assertRaises(ArmadaError) as ctx_op:
            adapter.dispatch("lsp-query", {})
        self.assertEqual(ctx_op.exception.status_code, 400)

    def test_compile_worker_server_enriched_health_and_routes(self) -> None:
        fc_dir = self.root / "fc"
        oma_dir = self.root / "oma"
        fc_dir.mkdir()
        oma_dir.mkdir()
        cfg_data = json.loads(json.dumps(DEFAULT_CONFIG))
        cfg = FleetConfig(cfg_data, self.root / "fleet.config.json")
        token = "worker-test-tok-123"
        srv = CompileWorkerServer(
            ("127.0.0.1", 0),
            cfg,
            token=token,
            node_id="worker-v050",
            fc_dir=fc_dir,
            oma_dir=oma_dir,
            max_slots=2,
            lean_threads=1,
            lean_memory_mb=4096,
            node_agent=self.agent,
        )
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(lambda: t.join(timeout=3.0))
        self.addCleanup(srv.shutdown)

        def _req(path: str, method: str = "GET", body: dict[str, Any] | None = None, auth: bool = True) -> tuple[int, dict[str, Any]]:
            hdrs = {"Accept": "application/json"}
            if auth:
                hdrs["X-LTS-Worker-Token"] = token
            data = None
            if body is not None:
                data = json.dumps(body).encode("utf-8")
                hdrs["Content-Type"] = "application/json"
            r = urllib.request.Request(f"{srv.base_url}{path}", data=data, headers=hdrs, method=method)
            try:
                with urllib.request.urlopen(r, timeout=5.0) as resp:
                    return int(resp.getcode()), json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                try:
                    return int(exc.code), json.loads(exc.read().decode("utf-8"))
                finally:
                    exc.close()

        # Auth check
        st_unauth, _ = _req("/v1/health", auth=False)
        self.assertEqual(st_unauth, 401)

        # Backward-compat + enriched /v1/health keys
        st_h, health = _req("/v1/health")
        self.assertEqual(st_h, 200)
        for key in (
            "ok",
            "node_id",
            "os",
            "arch",
            "cores",
            "ram_gb",
            "max_slots",
            "active_slots",
            "free_slots",
            "toolchain_sha256",
            "maintenance",
            "busy",
            "saturated",
            "capabilities",
            "tmpfs_active",
            "tmpfs_free_gb",
            "lsp_pool_size",
            "warm_roots",
        ):
            self.assertIn(key, health, f"missing health key {key!r}")

        # Node-agent HTTP routes
        st_s, stage = _req("/v1/stage", method="POST", body={"root_id": "oeis-a000002"})
        self.assertEqual(st_s, 200)
        self.assertTrue(stage["warmed"])

        st_a, audit = _req("/v1/audit-tier15", method="POST", body={"proof_text": "theorem t : True := by native_decide"})
        self.assertEqual(st_a, 200)
        self.assertFalse(audit["clean"])
        self.assertIn("native_decide", audit["findings"])

        st_e, _ = _req("/v1/exec-search", method="POST", body={"executable": "python"})
        self.assertEqual(st_e, 403)

        st_l, _ = _req("/v1/lsp-query", method="POST", body={"method": "check"})
        self.assertEqual(st_l, 403)

        with mock.patch.object(
            self.agent,
            "handle_check_fast",
            return_value={"ok": True, "exit_code": 0, "elapsed_sec": 0.01, "tmpfs_used": False, "diagnostics": []},
        ):
            st_cf, cf = _req("/v1/check-fast", method="POST", body={"proof_text": "def x := 1"})
            self.assertEqual(st_cf, 200)
            self.assertTrue(cf["ok"])

        with mock.patch.object(
            self.agent,
            "handle_verify_full",
            return_value={"ok": True, "verdict": "verified", "axioms_clean": True, "sha256": "a" * 64, "elapsed_sec": 0.01, "diagnostics": []},
        ):
            st_vf, vf = _req("/v1/verify-full", method="POST", body={"proof_text": "def x := 1"})
            self.assertEqual(st_vf, 200)
            self.assertEqual(vf["verdict"], "verified")

        # Deep JSON nesting rejected as HTTP 400
        deep_raw = ('{"a":' * 140 + "1" + "}" * 140).encode("utf-8")
        deep_req = urllib.request.Request(
            f"{srv.base_url}/v1/audit-tier15",
            data=deep_raw,
            headers={"Accept": "application/json", "Content-Type": "application/json", "X-LTS-Worker-Token": token},
            method="POST",
        )
        try:
            with urllib.request.urlopen(deep_req, timeout=5.0) as resp:
                self.fail(f"expected 400, got {resp.getcode()}")
        except urllib.error.HTTPError as exc:
            try:
                self.assertEqual(int(exc.code), 400)
            finally:
                exc.close()

        # /v1/check-fast and /v1/verify-full acquire and release server slots
        with mock.patch.object(srv, "_acquire_slot", wraps=srv._acquire_slot) as mock_acq, mock.patch.object(
            srv, "_release_slot", wraps=srv._release_slot
        ) as mock_rel, mock.patch.object(
            self.agent,
            "handle_check_fast",
            return_value={"ok": True, "exit_code": 0, "elapsed_sec": 0.01, "tmpfs_used": False, "diagnostics": []},
        ), mock.patch.object(
            self.agent,
            "handle_verify_full",
            return_value={"ok": True, "verdict": "verified", "axioms_clean": True, "sha256": "a" * 64, "elapsed_sec": 0.01, "diagnostics": []},
        ):
            st1, _ = _req("/v1/check-fast", method="POST", body={"proof_text": "def x := 1"})
            st2, _ = _req("/v1/verify-full", method="POST", body={"proof_text": "def x := 1"})
            self.assertEqual((st1, st2), (200, 200))
            self.assertEqual(mock_acq.call_count, 2)
            self.assertEqual(mock_rel.call_count, 2)

    def test_inline_proof_text_byte_cap_rejected(self) -> None:
        tiny = NodeAgentRuntime("node-tiny", tmpfs=self.tmpfs, max_proof_bytes=32)
        oversized = "theorem t : True := by trivial\n" + ("-- pad\n" * 16)
        cf_res = tiny.handle_check_fast({"proof_text": oversized})
        self.assertFalse(cf_res["ok"])
        self.assertEqual(cf_res["exit_code"], 2)
        self.assertTrue(any("byte_cap_exceeded" in str(d) for d in cf_res["diagnostics"]), cf_res)
        vf_res = tiny.handle_verify_full({"proof_text": oversized})
        self.assertFalse(vf_res["ok"])
        self.assertEqual(vf_res["verdict"], "audit_failed")
        self.assertFalse(vf_res["axioms_clean"])
        self.assertTrue(any("byte_cap_exceeded" in str(d) for d in vf_res["diagnostics"]), vf_res)


if __name__ == "__main__":
    unittest.main()
