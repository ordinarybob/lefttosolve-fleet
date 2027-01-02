"""Offline behavioral test suite for Phase 6A GUI, setup, service, feed, tray, and backend contracts."""
from __future__ import annotations

import contextlib
import ctypes
import http.client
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
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet import (
    config as cfg_mod,
    daemon_ctl,
    events as events_mod,
    gui_server,
    http_util,
    overseer,
    profile_sync,
    resources,
    service as service_mod,
    setup_init,
    transcript_feed,
    tray,
)
from lts_fleet.backends import http_worker, ssh_offload
from lts_fleet.config import (
    FleetConfig,
    clean_stale_batch_locks,
    clean_stale_git_locks,
    is_link_or_junction,
    is_safe_ssh_key_path,
    is_wsl_bash_path,
    resolve_git_dir_confined,
    sanitize_error_for_client,
)
from lts_fleet.daemon_ctl import _summarize_daemon_errors, extended_daemon_status
from lts_fleet.events import log_event, post_inbox_message, publish_bus_event
from lts_fleet.gui_server import (
    _API_ROUTE_METHODS,
    _WORKSPACE_CHECK_EXEMPT_POSTS,
    _create_redirect_file,
    _instance_dir,
    _instance_record_path,
    _prune_stale_redirect_dirs,
    _read_instance_record,
    _remove_instance_record,
    _try_reuse_existing_instance,
    _write_instance_record,
    create_gui_server,
    launch_ui_window,
    run_gui_server,
)
from lts_fleet.http_util import (
    _curl_bin,
    _read_api_backoff_until,
    _record_api_backoff,
    resolve_github_git_env,
)
from lts_fleet.mcp_server import FleetMcpDispatcher
from lts_fleet.resources import host_boot_id, lock_owner_is_alive, pid_is_alive, process_start_id
from lts_fleet.service import ConflictError, FleetService, validate_settings_payload

_ENV_KEYS_TO_ISOLATE = (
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


class _NoRedirectClient:
    """Thin stdlib http.client helper preserving exact status codes, headers, and Host/Origin."""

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


def _make_config(ws: Path, *, handle: str = "testuser", workers: int = 2, submitters: int = 1) -> FleetConfig:
    wnames = [chr(ord("a") + i) for i in range(workers)]
    data = {
        "schema_version": 2,
        "github_handle": handle,
        "workspace_dir": str(ws),
        "aggressiveness": "balanced",
        "pools": [
            {
                "name": "default",
                "harness": "claude-code",
                "mode": "mcp_attached",
                "workers": workers,
                "worker_names": wnames,
                "tier": "any",
            }
        ],
        "submission": {
            "mode": "site",
            "submitters": submitters,
        },
        "backend": {
            "provider": "local",
            "fallback_local": True,
            "nodes": [],
        },
        "hygiene": {"enabled": True, "interval_sec": 60},
    }
    cfg_path = ws / "fleet.config.json"
    cfg_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return FleetConfig(data, cfg_path)


def _create_fake_symlink(link: Path, target: Path, *, target_is_directory: bool = False) -> bool:
    """Create a real symlink when the OS allows it; return False if unprivileged on Windows."""
    try:
        link.symlink_to(target, target_is_directory=target_is_directory)
        return True
    except (OSError, NotImplementedError):
        return False


def _iso_hours_ago(hours: float, *, now_epoch: float | None = None) -> str:
    base = time.time() if now_epoch is None else now_epoch
    return datetime.fromtimestamp(base - hours * 3600.0, tz=timezone.utc).isoformat().replace("+00:00", "Z")


class _Phase6ABase(unittest.TestCase):
    def setUp(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k not in _ENV_KEYS_TO_ISOLATE}
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.ws = Path(self._tmp.name) / "ws"
        self.ws.mkdir(parents=True, exist_ok=True)
        clean_env["LTS_UI_PREFS_PATH"] = str(Path(self._tmp.name) / "ui_prefs.json")
        env_patch = mock.patch.dict(os.environ, clean_env, clear=True)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self.cfg = _make_config(self.ws)
        self.cfg_path = self.cfg.config_path


# ---------- 1. config / resources / daemon_ctl ----------


class TestConfigResourcesDaemonCtlPhase6A(_Phase6ABase):
    def test_windows_reparse_tag_check_ignores_cloud_files_detects_links(self) -> None:
        fake_path = self.ws / "onedrive_file.txt"
        fake_path.write_text("cloud placeholder", encoding="utf-8")

        def _fake_lstat(tag: int) -> types.SimpleNamespace:
            return types.SimpleNamespace(
                st_reparse_tag=tag,
                st_file_attributes=0x400,
                st_mode=stat.S_IFREG,
            )

        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(os.path, "isjunction", None, create=True),
        ):
            with mock.patch("os.lstat", return_value=_fake_lstat(0x9000001A)):
                self.assertFalse(is_link_or_junction(fake_path))
                self.assertFalse(setup_init.is_link_or_junction(fake_path))
            for link_tag in (0xA0000003, 0xA000000C):
                with mock.patch("os.lstat", return_value=_fake_lstat(link_tag)):
                    self.assertTrue(is_link_or_junction(fake_path))
                    self.assertTrue(setup_init.is_link_or_junction(fake_path))

    def test_wsl_bash_rejected_and_mingw_scoop_fallbacks(self) -> None:
        for wsl_path in (
            r"C:\Windows\System32\bash.exe",
            r"C:\Windows\SysWOW64\bash.exe",
            r"C:\Windows\Sysnative\bash.exe",
            "\\".join(("C:", "Users", "sample", "AppData", "Local", "Microsoft", "WindowsApps", "bash.exe")),
        ):
            self.assertTrue(is_wsl_bash_path(wsl_path), wsl_path)
        self.assertFalse(is_wsl_bash_path(r"C:\Program Files\Git\bin\bash.exe"))

        portable = Path(self._tmp.name) / "PortableGit"
        git_exe = portable / "mingw64" / "bin" / "git.exe"
        bash_exe = portable / "bin" / "bash.exe"
        git_exe.parent.mkdir(parents=True, exist_ok=True)
        bash_exe.parent.mkdir(parents=True, exist_ok=True)
        git_exe.write_bytes(b"")
        bash_exe.write_bytes(b"")

        wsl_bash = Path(self._tmp.name) / "System32" / "bash.exe"
        wsl_bash.parent.mkdir(parents=True, exist_ok=True)
        wsl_bash.write_bytes(b"")

        data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        data["tools"] = {"bash_bin": str(wsl_bash), "git_bin": str(git_exe)}
        c = FleetConfig(data, self.cfg_path)
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(cfg_mod.shutil, "which", return_value=str(wsl_bash)),
        ):
            # Untrusted workspace ignores custom tools.git_bin override
            resolved_untrusted = c.resolve_bash()
            if resolved_untrusted is not None:
                self.assertNotEqual(Path(resolved_untrusted).resolve(), bash_exe.resolve())
            with mock.patch.object(FleetConfig, "_well_known_tool_paths", return_value=[]):
                self.assertIsNone(c.tool_bin("git_bin", ()))
            # Trusted workspace honors custom tools.git_bin and resolves sibling Git Bash
            with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.ws.resolve())}):
                resolved = c.resolve_bash()
        self.assertIsNotNone(resolved)
        self.assertEqual(Path(resolved).resolve(), bash_exe.resolve())

    def test_tool_bin_homebrew_windows_and_linux_exe_rejection(self) -> None:
        fake_hb_gh = Path(self._tmp.name) / "homebrew" / "bin" / "gh"
        fake_hb_gh.parent.mkdir(parents=True, exist_ok=True)
        fake_hb_gh.write_text("#!/bin/sh\n", encoding="utf-8")

        with (
            mock.patch.object(sys, "platform", "darwin"),
            mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}, clear=False),
            mock.patch.object(cfg_mod.shutil, "which", return_value=None),
            mock.patch.object(cfg_mod.os, "access", return_value=True),
            mock.patch.object(FleetConfig, "_well_known_tool_paths", return_value=[fake_hb_gh]),
        ):
            found = self.cfg.tool_bin("gh_bin", ("gh",))
            env = self.cfg.resolve_elan_env()
        self.assertEqual(found, str(fake_hb_gh.resolve()))
        self.assertIn(str(fake_hb_gh.resolve().parent), env["PATH"].split(os.pathsep))

        fake_win_gh = Path(self._tmp.name) / "ProgramFiles" / "GitHub CLI" / "gh.exe"
        fake_win_gh.parent.mkdir(parents=True, exist_ok=True)
        fake_win_gh.write_bytes(b"")
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(cfg_mod.shutil, "which", return_value=None),
            mock.patch.object(FleetConfig, "_well_known_tool_paths", return_value=[fake_win_gh]),
        ):
            self.assertEqual(self.cfg.tool_bin("gh_bin", ("gh",)), str(fake_win_gh.resolve()))

        # Linux must reject .exe candidates (WSL2 interop safety)
        with (
            mock.patch.object(sys, "platform", "linux"),
            mock.patch.object(
                cfg_mod.shutil,
                "which",
                side_effect=lambda name, **_: "/mnt/c/Windows/System32/gh.exe" if name == "gh.exe" else None,
            ),
            mock.patch.object(FleetConfig, "_well_known_tool_paths", return_value=[]),
        ):
            self.assertIsNone(self.cfg.tool_bin("gh_bin", ("gh", "gh.exe")))

        with (
            mock.patch.object(sys, "platform", "linux"),
            mock.patch.object(
                http_util.shutil,
                "which",
                side_effect=lambda name, **_: (
                    "/mnt/c/Windows/System32/curl.exe" if name == "curl.exe" else "/usr/bin/curl"
                ),
            ),
        ):
            self.assertEqual(_curl_bin(None), "/usr/bin/curl")

    def test_resolve_elan_env_stale_unexpanded_and_trailing_bin(self) -> None:
        fake_home = Path(self._tmp.name) / "home"
        lake_name = "lake.exe" if sys.platform == "win32" else "lake"
        home_lake = fake_home / ".elan" / "bin" / lake_name
        home_lake.parent.mkdir(parents=True, exist_ok=True)
        home_lake.write_text("#!/bin/sh\n", encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(home_lake, 0o755)

        custom_elan = Path(self._tmp.name) / "custom_elan"
        custom_lake = custom_elan / "bin" / lake_name
        custom_lake.parent.mkdir(parents=True, exist_ok=True)
        custom_lake.write_text("#!/bin/sh\n", encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(custom_lake, 0o755)

        with (
            mock.patch.object(Path, "home", return_value=fake_home),
            mock.patch.dict(os.environ, {"ELAN_HOME": str(self.ws / "missing_elan")}, clear=False),
        ):
            env = self.cfg.resolve_elan_env()
        self.assertEqual(Path(env["ELAN_HOME"]).resolve(), (fake_home / ".elan").resolve())
        self.assertIn(str(home_lake.parent.resolve()), env["PATH"].split(os.pathsep))

        # Trailing /bin on tools.elan_home must normalize to parent rather than .../bin/bin
        data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        data["tools"] = {"elan_home": str(custom_elan / "bin")}
        c_bin = FleetConfig(data, self.cfg_path)
        with (
            mock.patch.object(Path, "home", return_value=fake_home),
            mock.patch.dict(os.environ, {"ELAN_HOME": str(self.ws / "missing_elan")}, clear=False),
        ):
            # Untrusted workspace must ignore custom tools.elan_home override
            env_untrusted = c_bin.resolve_elan_env()
            self.assertEqual(Path(env_untrusted["ELAN_HOME"]).resolve(), (fake_home / ".elan").resolve())
            self.assertNotEqual(Path(env_untrusted["ELAN_HOME"]).resolve(), custom_elan.resolve())

            with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.ws.resolve())}, clear=False):
                env_bin = c_bin.resolve_elan_env()
        self.assertEqual(Path(env_bin["ELAN_HOME"]).resolve(), custom_elan.resolve())
        self.assertNotIn("bin" + os.sep + "bin", env_bin["PATH"])

        # Unexpanded env var syntax ($CUSTOM_ELAN) must expand before use on trusted workspace
        data["tools"] = {"elan_home": "$CUSTOM_ELAN"}
        c_var = FleetConfig(data, self.cfg_path)
        with (
            mock.patch.object(Path, "home", return_value=fake_home),
            mock.patch.dict(
                os.environ,
                {"ELAN_HOME": str(self.ws / "missing_elan"), "CUSTOM_ELAN": str(custom_elan)},
                clear=False,
            ),
        ):
            env_var_untrusted = c_var.resolve_elan_env()
            self.assertEqual(Path(env_var_untrusted["ELAN_HOME"]).resolve(), (fake_home / ".elan").resolve())
            with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.ws.resolve())}, clear=False):
                env_var = c_var.resolve_elan_env()
        self.assertEqual(Path(env_var["ELAN_HOME"]).resolve(), custom_elan.resolve())

    def test_is_safe_ssh_key_path_rejects_unc_control_and_symlinks(self) -> None:
        self.assertFalse(is_safe_ssh_key_path("")[0])
        self.assertFalse(is_safe_ssh_key_path("bad\x00key")[0])
        self.assertFalse(is_safe_ssh_key_path("bad\nkey")[0])
        self.assertFalse(is_safe_ssh_key_path(r"\\server\share\id_ed25519")[0])
        self.assertFalse(is_safe_ssh_key_path("//server/share/id_ed25519")[0])

        ssh_dir = Path(self._tmp.name) / "ssh_clean"
        ssh_dir.mkdir(parents=True, exist_ok=True)
        real_key = ssh_dir / "id_ed25519"
        real_key.write_text("KEYDATA", encoding="utf-8")
        self.assertTrue(is_safe_ssh_key_path(real_key)[0])

        leaf_link = ssh_dir / "id_link"
        dangling_link = ssh_dir / "id_dangling"
        parent_link = Path(self._tmp.name) / "ssh_link_dir"
        created_leaf = _create_fake_symlink(leaf_link, real_key)
        created_dangling = _create_fake_symlink(dangling_link, ssh_dir / "nonexistent")
        created_parent = _create_fake_symlink(parent_link, ssh_dir, target_is_directory=True)
        if created_leaf:
            self.assertFalse(is_safe_ssh_key_path(leaf_link)[0])
        if created_dangling:
            self.assertFalse(is_safe_ssh_key_path(dangling_link)[0])
        if created_parent:
            self.assertFalse(is_safe_ssh_key_path(parent_link / "id_ed25519")[0])
        if not (created_leaf or created_dangling or created_parent):
            with mock.patch.object(cfg_mod, "is_link_or_junction", side_effect=lambda p: Path(p) == leaf_link):
                self.assertFalse(is_safe_ssh_key_path(leaf_link)[0])

    def test_resolve_git_dir_confined_and_lock_cleanup(self) -> None:
        root_oma = self.ws / "open-math-agents"
        common_git = root_oma / ".git"
        wt_admin = common_git / "worktrees" / "sub1"
        wt_admin.mkdir(parents=True, exist_ok=True)
        (wt_admin / "commondir").write_text("../..\n", encoding="utf-8")

        sub_oma = self.ws / "workers" / "submitter-1" / "open-math-agents"
        sub_oma.mkdir(parents=True, exist_ok=True)
        (sub_oma / ".git").write_text(f"gitdir: {wt_admin}\n", encoding="utf-8")

        # Resolved linked worktree stays strictly inside boundary_root
        gdir = resolve_git_dir_confined(sub_oma, boundary_root=self.ws)
        self.assertEqual(gdir, wt_admin.resolve())

        old_ts = time.time() - 600.0
        idx_lock = wt_admin / "index.lock"
        packed_lock = common_git / "packed-refs.lock"
        head_lock = wt_admin / "HEAD.lock"
        shallow_lock = common_git / "shallow.lock"
        fresh_lock = wt_admin / "config.lock"
        for lf in (idx_lock, packed_lock, head_lock, shallow_lock, fresh_lock):
            lf.write_text("", encoding="utf-8")
        for lf in (idx_lock, packed_lock, head_lock, shallow_lock):
            os.utime(lf, (old_ts, old_ts))

        # Live-owner lock must be spared even if old
        live_lock = wt_admin / "live.lock"
        live_lock.write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "boot_id": host_boot_id(),
                    "proc_start": process_start_id(os.getpid()),
                }
            ),
            encoding="utf-8",
        )
        os.utime(live_lock, (old_ts, old_ts))

        cleaned = clean_stale_git_locks(sub_oma, boundary_root=self.ws, stale_sec=120.0)
        self.assertIn("index.lock", cleaned)
        self.assertNotIn("packed-refs.lock", cleaned)
        self.assertIn("HEAD.lock", cleaned)
        self.assertNotIn("shallow.lock", cleaned)
        self.assertFalse(idx_lock.exists())
        self.assertTrue(packed_lock.exists())
        self.assertTrue(fresh_lock.exists())
        self.assertTrue(live_lock.exists())

        # Escaping gitdir: pointer outside boundary_root must be rejected untouched
        ext_git = Path(self._tmp.name) / "external_repo" / ".git"
        ext_git.mkdir(parents=True, exist_ok=True)
        ext_lock = ext_git / "index.lock"
        ext_lock.write_text("", encoding="utf-8")
        os.utime(ext_lock, (old_ts, old_ts))

        esc_repo = self.ws / "workers" / "escaped" / "open-math-agents"
        esc_repo.mkdir(parents=True, exist_ok=True)
        (esc_repo / ".git").write_text(f"gitdir: {ext_git}\n", encoding="utf-8")
        self.assertIsNone(resolve_git_dir_confined(esc_repo, boundary_root=self.ws))
        self.assertEqual(clean_stale_git_locks(esc_repo, boundary_root=self.ws, stale_sec=60.0), [])
        self.assertTrue(ext_lock.exists())

        # Batch locks: aged, wrong-boot, and live-owner handling
        batch_dir = sub_oma / ".oma" / "batch"
        old_b = batch_dir / "lock"
        old_b.mkdir(parents=True, exist_ok=True)
        (old_b / "pid").write_text(
            json.dumps({"pid": os.getpid(), "boot_id": "stale-boot-id-xyz", "proc_start": "1"}),
            encoding="utf-8",
        )
        send_b = batch_dir / "send.lock"
        send_b.mkdir(parents=True, exist_ok=True)
        (send_b / "pid").write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "boot_id": host_boot_id(),
                    "proc_start": process_start_id(os.getpid()),
                }
            ),
            encoding="utf-8",
        )
        removed_b = clean_stale_batch_locks(sub_oma, stale_sec=60.0)
        self.assertIn(".oma/batch/lock", removed_b)
        self.assertFalse(old_b.exists())
        self.assertTrue(send_b.exists())

    def test_sanitize_error_for_client_redacts_secrets_and_truncates(self) -> None:
        raw = (
            "GET https://alice:s3cr3tPass@example.com/api\n"
            "Authorization: Bearer tok_super_secret\t"
            "Authorization: Basic YWJjOjEyMw== "
            "X-LTS-Worker-Token: wtok_999 "
            "--token cli_secret_val "
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
        )
        out = sanitize_error_for_client(raw, max_len=240)
        for leak in ("s3cr3tPass", "tok_super_secret", "YWJjOjEyMw==", "wtok_999", "cli_secret_val", "BEGIN OPENSSH"):
            self.assertNotIn(leak, out)
        self.assertNotIn("\n", out)
        self.assertLessEqual(len(out), 240)
        short = sanitize_error_for_client("x" * 100, max_len=20)
        self.assertEqual(len(short), 20)
        self.assertTrue(short.endswith("..."))

    def test_pid_is_alive_win32_access_denied_without_real_signal_zero(self) -> None:
        fake_k32 = mock.Mock()
        fake_k32.OpenProcess.return_value = 0
        fake_k32.GetExitCodeProcess.return_value = 0
        fake_k32.CloseHandle.return_value = 1

        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(ctypes, "WinDLL", return_value=fake_k32, create=True),
            mock.patch.object(ctypes, "get_last_error", return_value=5, create=True),
            mock.patch.object(ctypes, "set_last_error", return_value=None, create=True),
        ):
            self.assertTrue(pid_is_alive(424242, treat_permission_error_alive=True))
            self.assertFalse(pid_is_alive(424242, treat_permission_error_alive=False))
            self.assertFalse(
                lock_owner_is_alive(
                    {"pid": 424242, "boot_id": host_boot_id(), "proc_start": "12345"},
                    require_verified_identity=True,
                )
            )

    def test_extended_daemon_status_and_error_summary(self) -> None:
        ddir = self.cfg.paths.daemons_dir
        ddir.mkdir(parents=True, exist_ok=True)
        (ddir / "pool_bad.json").write_text("{not-json", encoding="utf-8")
        (ddir / "overseer_codex.json").write_text(
            json.dumps({"pid": 999999, "kind": "overseer", "harness": "codex", "boot_id": "old-boot"}),
            encoding="utf-8",
        )
        ext = extended_daemon_status(self.cfg)
        self.assertIn("core", ext)
        self.assertIn("pools", ext)
        self.assertIn("overseers", ext)
        self.assertEqual(len(ext["pools"]), 1)
        self.assertEqual(len(ext["overseers"]), 1)
        self.assertEqual(ext["pool_running_count"], 0)
        self.assertEqual(ext["overseer_running_count"], 0)
        self.assertIn("pool_bad", ext["error_summary"])

        summary = _summarize_daemon_errors(
            [
                {"name": "d1", "ok": False, "error": "Authorization: Bearer secret1 boom"},
                {"name": "d2", "ok": False, "error": "e2"},
                {"name": "d3", "ok": False, "error": "e3"},
                {"name": "d4", "ok": False, "error": "e4"},
            ]
        )
        self.assertNotIn("secret1", summary)
        self.assertIn("(+1 more)", summary)

        # up_fleet() failure must populate top-level "error" from failing daemon entry
        with mock.patch.object(daemon_ctl, "_spawn_detached_with_meta", side_effect=OSError("spawn denied")):
            up_res = daemon_ctl.up_fleet(self.cfg, only="refresher", startup_wait_sec=0.1)
        self.assertFalse(up_res["ok"])
        self.assertIn("spawn denied", str(up_res.get("error") or ""))


# ---------- 2. setup_init ----------


class TestSetupInitPhase6A(_Phase6ABase):
    def test_run_maybe_streamed_log_cb_none_captures_output_and_redacts_auth(self) -> None:
        # Active stdout output with log_cb=None must advance the stall timer past stall_timeout_sec
        script_ok = (
            "import sys, time\n"
            "for i in range(5):\n"
            "    print(f'tick-{i}', flush=True)\n"
            "    time.sleep(0.25)\n"
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = setup_init._run_maybe_streamed(
                [sys.executable, "-c", script_ok],
                log_cb=None,
                stall_timeout_sec=0.8,
                timeout_sec=10.0,
            )
        self.assertEqual(rc, 0)
        self.assertIn("tick-4", buf.getvalue())

        # Failing command with log_cb=None must still populate CalledProcessError.output
        script_429 = "import sys; print('HTTP 429 Too Many Requests', flush=True); sys.exit(1)"
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(subprocess.CalledProcessError) as ctx:
                setup_init._run_maybe_streamed(
                    [sys.executable, "-c", script_429],
                    log_cb=None,
                    check=True,
                    timeout_sec=10.0,
                )
        self.assertIn("HTTP 429", ctx.exception.output or "")

        # Streamed log_cb must redact Authorization headers
        logs: list[str] = []
        script_tok = "print('Authorization: Basic secret_basic_tok_123', flush=True)"
        setup_init._run_maybe_streamed(
            [sys.executable, "-c", script_tok],
            log_cb=logs.append,
            timeout_sec=10.0,
        )
        joined = "\n".join(logs)
        self.assertNotIn("secret_basic_tok_123", joined)

    def test_recover_interrupted_workspace_spares_non_git_dirs_and_fails_closed(self) -> None:
        fc_note = self.cfg.paths.fc_root / "notes.txt"
        fc_note.parent.mkdir(parents=True, exist_ok=True)
        fc_note.write_text("keep my notes", encoding="utf-8")

        oma_script = self.cfg.paths.oma_root / "custom.py"
        oma_script.parent.mkdir(parents=True, exist_ok=True)
        oma_script.write_text("print('keep me')\n", encoding="utf-8")

        rep = setup_init.recover_interrupted_workspace(self.cfg, include_broken_repos=True)
        self.assertTrue(fc_note.is_file())
        self.assertTrue(oma_script.is_file())
        review_txt = json.dumps(rep.get("manual_review") or [])
        self.assertTrue("formal-conjectures" in review_txt or "notes.txt" in review_txt)
        self.assertTrue("open-math-agents" in review_txt or "custom.py" in review_txt)

        # Submitter checkout recovery must fail closed when daemon_status() raises
        sub_oma = self.cfg.paths.submitter_oma("submitter-1")
        sub_oma.mkdir(parents=True, exist_ok=True)
        (sub_oma / "orphan.txt").write_text("user data", encoding="utf-8")
        with mock.patch.object(setup_init, "daemon_status", side_effect=RuntimeError("status boom")):
            rep2 = setup_init.recover_interrupted_workspace(self.cfg, include_broken_repos=True)
        self.assertTrue((sub_oma / "orphan.txt").is_file())
        self.assertTrue(rep2.get("manual_review"))

    def test_sync_missing_worktrees_git_bin_none_and_missing_mathlib(self) -> None:
        (self.cfg.paths.oma_root / ".git").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "tools").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "tools" / "oma.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.cfg.paths.fc_root / ".git").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.fc_root / ".lake" / "packages" / "mathlib").mkdir(parents=True, exist_ok=True)

        data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        data["tools"] = {"git_bin": str(self.ws / "no_such_git_bin")}
        c_nogit = FleetConfig(data, self.cfg_path)
        with mock.patch.object(FleetConfig, "tool_bin", return_value=None):
            res_nogit = setup_init.sync_missing_worktrees(c_nogit)
        self.assertFalse(res_nogit["ok"])
        self.assertIn("git", res_nogit["error"].lower())

        # Local backend missing mathlib must request full provision (Step 4) instead of succeeding
        shutil.rmtree(self.cfg.paths.fc_root / ".lake" / "packages" / "mathlib")
        res_nomath = setup_init.sync_missing_worktrees(self.cfg)
        self.assertFalse(res_nomath["ok"])
        self.assertTrue(res_nomath.get("needs_full_provision"))

    def test_doctor_gh_auth_status_hostname_and_stderr_plus_detect_handle(self) -> None:
        captured: list[list[str]] = []

        def _fake_probe(cmd: list[str], **_kwargs: object) -> tuple[subprocess.CompletedProcess[str] | None, str]:
            captured.append(list(cmd))
            if "auth" in cmd and "status" in cmd:
                return (
                    subprocess.CompletedProcess(cmd, 1, stdout="", stderr="error connecting to api.github.com"),
                    "",
                )
            return (subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""), "")

        with (
            mock.patch.object(FleetConfig, "tool_bin", side_effect=lambda k, _fb=(): "/usr/bin/gh" if k == "gh_bin" else None),
            mock.patch.object(FleetConfig, "resolve_bash", return_value=None),
            mock.patch.object(FleetConfig, "resolve_lake", return_value=None),
            mock.patch.object(setup_init, "_doctor_probe_run", side_effect=_fake_probe),
        ):
            report_off = setup_init.collect_doctor_report(self.cfg, toolchain_only=False, auto_heal=False, allow_network=False)
            self.assertEqual([c for c in captured if "auth" in c and "status" in c], [])
            report = setup_init.collect_doctor_report(self.cfg, toolchain_only=False, auto_heal=False, allow_network=True)
        self.assertIsInstance(report_off, dict)

        gh_cmds = [c for c in captured if "auth" in c and "status" in c]
        self.assertTrue(gh_cmds, "Expected gh auth status probe")
        self.assertIn("--hostname", gh_cmds[0])
        self.assertIn("github.com", gh_cmds[0])
        gh_checks = [ch for ch in report["checks"] if ch.get("id") == "gh"]
        self.assertEqual(len(gh_checks), 1)
        self.assertIn("error connecting to api.github.com", gh_checks[0]["message"])

        # detect_gh_handle must also pass --hostname github.com
        run_cmds: list[list[str]] = []

        def _fake_check_output(cmd: list[str], **_kwargs: object) -> str:
            run_cmds.append(list(cmd))
            return "octocat\n"

        with (
            mock.patch.object(FleetConfig, "tool_bin", return_value="/usr/bin/gh"),
            mock.patch("lts_fleet.setup_init.subprocess.check_output", side_effect=_fake_check_output),
        ):
            self.assertEqual(setup_init.detect_gh_handle(self.cfg), "octocat")
        self.assertTrue(run_cmds)
        self.assertIn("--hostname", run_cmds[0])
        self.assertIn("github.com", run_cmds[0])

    def test_doctor_rejects_windows_timeout_exe_in_bash_probe(self) -> None:
        bash_cmds: list[list[str]] = []

        def _fake_probe(cmd: list[str], **_kwargs: object) -> tuple[subprocess.CompletedProcess[str] | None, str]:
            if cmd and cmd[0] == "/fake/bash":
                bash_cmds.append(list(cmd))
                # Simulate python3 OK but non-GNU System32\timeout.exe failing `timeout 5 true` / `--version`
                return (subprocess.CompletedProcess(cmd, 0, stdout="PY_OK\n", stderr=""), "")
            return (subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""), "")

        with (
            mock.patch.object(FleetConfig, "tool_bin", return_value=None),
            mock.patch.object(FleetConfig, "resolve_bash", return_value="/fake/bash"),
            mock.patch.object(FleetConfig, "resolve_lake", return_value=None),
            mock.patch.object(setup_init, "_resolve_doctor_oma_env", return_value={"PATH": "/usr/bin"}),
            mock.patch.object(setup_init, "_doctor_probe_run", side_effect=_fake_probe),
        ):
            report = setup_init.collect_doctor_report(self.cfg, toolchain_only=True)

        self.assertEqual(len(bash_cmds), 1, "Expected single combined bash probe")
        checks_by_id = {ch["id"]: ch for ch in report["checks"]}
        self.assertIn("bash_runtime_timeout", checks_by_id)
        self.assertEqual(checks_by_id["bash_runtime_timeout"]["status"], "err")

    def test_ensure_oma_remotes_exact_fork_url_match(self) -> None:
        calls: list[list[str]] = []

        def _fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(cmd))
            if "get-url" in cmd and "upstream" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=setup_init.OMA_UPSTREAM_URL + "\n", stderr="")
            if "get-url" in cmd and "origin" in cmd:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout="https://evil.example/github.com/alice/open-math-agents.git\n",
                    stderr="",
                )
            if "rev-parse" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="a" * 40 + "\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(setup_init, "_run", side_effect=_fake_run):
            setup_init._ensure_oma_remotes_and_upstream(
                "git",
                self.cfg.paths.oma_root,
                "alice",
                None,
                cfg=self.cfg,
                skip_fetch_if_seeded=True,
                log_cb=lambda _m: None,
            )
        set_origin = [c for c in calls if "set-url" in c and "origin" in c]
        self.assertTrue(set_origin, "Non-github URL containing substring must not match user fork")
        self.assertEqual(set_origin[0][-1], "https://github.com/alice/open-math-agents.git")

        # lefttosolve2 org handle must never overwrite origin
        calls.clear()
        with mock.patch.object(setup_init, "_run", side_effect=_fake_run):
            setup_init._ensure_oma_remotes_and_upstream(
                "git",
                self.cfg.paths.oma_root,
                "lefttosolve2",
                None,
                cfg=self.cfg,
                skip_fetch_if_seeded=True,
                log_cb=lambda _m: None,
            )
        self.assertFalse([c for c in calls if "set-url" in c and "origin" in c])

    def test_run_init_pr_mode_skips_ssh_prompt_and_preserves_multi_pool(self) -> None:
        prompts_seen: list[str] = []

        def _fake_input(prompt: str = "") -> str:
            prompts_seen.append(prompt)
            if "ssh" in prompt.lower():
                raise AssertionError(f"Unexpected SSH prompt in pr mode: {prompt!r}")
            return ""

        with (
            mock.patch("builtins.input", side_effect=_fake_input),
            mock.patch.object(setup_init, "provision_workspace", return_value={"ok": True, "warnings": []}),
        ):
            rc = setup_init.run_init(
                self.cfg,
                handle="testuser",
                mode="pr",
                workers=2,
                submitters=1,
                non_interactive=False,
                skip_clone=True,
                skip_cache=True,
            )
        self.assertEqual(rc, 0)
        self.assertFalse(any("ssh" in p.lower() for p in prompts_seen))

        # Multi-pool preservation when re-running init without reset_pools=True
        multi_ws = Path(self._tmp.name) / "multi_ws"
        multi_ws.mkdir(parents=True, exist_ok=True)
        multi_data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        multi_data["workspace_dir"] = str(multi_ws)
        multi_data["pools"] = [
            {"name": "default", "harness": "claude-code", "mode": "mcp_attached", "workers": 2, "worker_names": ["a", "b"], "tier": "any"},
            {"name": "extra", "harness": "codex", "mode": "cli_dispatch", "workers": 1, "worker_names": ["c"], "tier": "roots_and_leaves"},
        ]
        mcfg = FleetConfig(multi_data, multi_ws / "fleet.config.json")
        mcfg.config_path.write_text(json.dumps(multi_data, indent=2), encoding="utf-8")

        with mock.patch.object(setup_init, "provision_workspace", return_value={"ok": True, "warnings": []}):
            rc2 = setup_init.run_init(
                mcfg,
                handle="testuser",
                workers=3,
                non_interactive=True,
                skip_clone=True,
                skip_cache=True,
            )
        self.assertEqual(rc2, 0)
        reloaded = FleetConfig.load(explicit_path=mcfg.config_path)
        self.assertGreaterEqual(len(reloaded.pools), 2, "Secondary pool must not be silently dropped")

    def test_bwrap_and_clone_fc_use_no_checkout_and_lake_cache_omits_github_token(self) -> None:
        # 1) Self-contained bwrap submitter clone must pass --no-checkout (not --sparse)
        oma_root = self.cfg.paths.oma_root
        (oma_root / ".git").mkdir(parents=True, exist_ok=True)
        (oma_root / "tools").mkdir(parents=True, exist_ok=True)
        (oma_root / "tools" / "oma.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (oma_root / "data").mkdir(parents=True, exist_ok=True)
        (oma_root / "data" / "catalog.json").write_text("{}", encoding="utf-8")

        clone_cmds: list[list[str]] = []

        def _fake_stream(cmd: list[str], **_kwargs: object) -> int:
            clone_cmds.append(list(cmd))
            if "clone" in cmd:
                dst = Path(cmd[-1])
                (dst / ".git").mkdir(parents=True, exist_ok=True)
            return 0

        def _fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            clone_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        sub_base = self.cfg.paths.workers_dir / "submitter-1"
        with (
            mock.patch.object(setup_init, "_needs_self_contained_bwrap_checkout", return_value=True),
            mock.patch.object(setup_init, "_run_maybe_streamed", side_effect=_fake_stream),
            mock.patch.object(setup_init, "_run", side_effect=_fake_run),
            mock.patch.object(setup_init, "_configure_sparse_oma", return_value=None),
            mock.patch.object(setup_init, "_sync_self_contained_oma_remotes", return_value=None),
            mock.patch.object(setup_init, "_copy_and_verify_submitter_state", return_value=None),
            mock.patch.object(setup_init, "daemon_status", return_value={"daemons": []}),
        ):
            setup_init._populate_worktree_dir(
                self.cfg,
                sub_base,
                "submitter-1",
                "git",
                None,
                is_submitter=True,
                log_cb=lambda _m: None,
            )
        local_clones = [c for c in clone_cmds if "clone" in c and "--local" in c]
        self.assertTrue(local_clones, f"Expected local clone in {clone_cmds!r}")
        self.assertIn("--no-checkout", local_clones[0])
        self.assertNotIn("--sparse", local_clones[0])

        # 2) provision_workspace _clone_fc must pass --no-checkout & Stage 4 lake cache must omit GIT_CONFIG_VALUE_*
        ws2 = Path(self._tmp.name) / "ws_prov"
        ws2.mkdir(parents=True, exist_ok=True)
        c2 = _make_config(ws2)
        fc_clone_args: list[list[str]] = []
        lake_envs: list[dict[str, str]] = []

        def _fake_atomic_clone(git_bin: str, args: list[str], dst: Path, **_kw: object) -> None:
            if dst == c2.paths.fc_root:
                fc_clone_args.append(list(args))
            (dst / ".git").mkdir(parents=True, exist_ok=True)
            if dst == c2.paths.oma_root:
                (dst / "tools").mkdir(parents=True, exist_ok=True)
                (dst / "tools" / "oma.sh").write_text("#!/bin/sh\n", encoding="utf-8")
                (dst / "data").mkdir(parents=True, exist_ok=True)
                (dst / "data" / "catalog.json").write_text('{"upstreamCommit":""}', encoding="utf-8")
            else:
                (dst / "lakefile.toml").write_text("", encoding="utf-8")
                (dst / "lean-toolchain").write_text("leanprover/lean4:v4.0.0\n", encoding="utf-8")

        def _fake_stream_lake(cmd: list[str], **kw: object) -> int:
            if cmd and "cache" in cmd and "get" in cmd:
                lake_envs.append(dict(kw.get("env") or {}))
            return 0

        with (
            mock.patch.object(FleetConfig, "tool_bin", side_effect=lambda k, _fb=(): "git" if k == "git_bin" else None),
            mock.patch.object(FleetConfig, "resolve_elan_env", return_value={"PATH": os.environ.get("PATH", "")}),
            mock.patch.object(FleetConfig, "resolve_lake", return_value="/usr/bin/lake"),
            mock.patch.object(
                setup_init,
                "resolve_github_git_env",
                return_value={
                    "PATH": os.environ.get("PATH", ""),
                    "GIT_CONFIG_COUNT": "1",
                    "GIT_CONFIG_KEY_0": "http.https://github.com/.extraHeader",
                    "GIT_CONFIG_VALUE_0": "Authorization: Basic c2VjcmV0",
                },
            ),
            mock.patch.object(setup_init, "_atomic_clone", side_effect=_fake_atomic_clone),
            mock.patch.object(setup_init, "_configure_sparse_oma", return_value=None),
            mock.patch.object(setup_init, "_ensure_oma_remotes_and_upstream", return_value=None),
            mock.patch.object(setup_init, "_sync_fc_to_pinned_commit", return_value=True),
            mock.patch.object(
                setup_init,
                "_prefetch_lake_manifest_packages",
                return_value={"ok": True, "total": 0, "ready": 0, "fetched": 0, "skipped": 0, "failed": []},
            ),
            mock.patch.object(setup_init, "_mathlib_cache_is_warm", return_value=False),
            mock.patch.object(setup_init, "_run_maybe_streamed", side_effect=_fake_stream_lake),
            mock.patch.object(setup_init, "_run", return_value=subprocess.CompletedProcess([], 0, stdout="", stderr="")),
            mock.patch.object(setup_init, "_provision_worktree", return_value=None),
        ):
            res = setup_init.provision_workspace(c2, skip_clone=False, skip_cache=False, log_cb=lambda _m: None)
        self.assertFalse(res["ok"], res)
        cache_stages = [s for s in res["stages"] if s["id"] == "cache"]
        self.assertEqual(cache_stages[0]["status"], "error")
        self.assertTrue(fc_clone_args)
        self.assertIn("--no-checkout", fc_clone_args[0])
        self.assertTrue(lake_envs)
        self.assertFalse(any(k.startswith("GIT_CONFIG_VALUE_") for k in lake_envs[0]))


# ---------- 3. service ----------


class TestServicePhase6A(_Phase6ABase):
    def test_provision_job_generation_isolation_after_cancel_timeout(self) -> None:
        svc = FleetService(self.cfg_path)
        job1_started = threading.Event()
        job1_release = threading.Event()
        job2_started = threading.Event()
        call_count = 0
        count_lock = threading.Lock()

        def _slow_provision(_cfg: FleetConfig, **kw: object) -> dict[str, object]:
            nonlocal call_count
            with count_lock:
                call_count += 1
                num = call_count
            log_cb = kw.get("log_cb")
            if num == 1:
                job1_started.set()
                job1_release.wait(timeout=7.0)
                if callable(log_cb):
                    log_cb("STALE_LOG_FROM_JOB_1")
                return {"ok": False, "error": "stale-job-1-error", "warnings": []}
            job2_started.set()
            time.sleep(0.15)
            return {"ok": True, "error": "", "warnings": []}

        with (
            mock.patch.object(service_mod, "provision_workspace", side_effect=_slow_provision),
            mock.patch.object(svc, "_run_passive_recovery", return_value=None),
        ):
            j1 = svc.start_provision_job({"handle": "testuser", "skip_clone": True, "skip_cache": True})
            self.assertTrue(job1_started.wait(timeout=2.0))
            cancel_res = svc.cancel_provision_job()

            second_rejected = False
            j2_id = None
            try:
                j2 = svc.start_provision_job({"handle": "testuser", "skip_clone": True, "skip_cache": True})
                j2_id = j2["id"]
                job2_started.wait(timeout=2.0)
                time.sleep(0.25)
            except ConflictError:
                second_rejected = True

            # Now let job #1 exit after job #2 started or while cancelling
            job1_release.set()
            time.sleep(0.4)

        after = svc.get_provision_job(since=0)
        if second_rejected:
            self.assertTrue(cancel_res.get("ok"))
            self.assertNotEqual(after["status"], "error")
        else:
            self.assertEqual(after["id"], j2_id)
            self.assertNotEqual(j2_id, j1["id"])
            self.assertEqual(after["status"], "done")
            self.assertNotEqual(after["error"], "stale-job-1-error")
            self.assertNotIn("STALE_LOG_FROM_JOB_1", "\n".join(after["logs"]))

    def test_get_doctor_ttl_cache_and_invalidation(self) -> None:
        svc = FleetService(self.cfg_path)
        calls = 0

        def _fake_doctor(*_args: object, **_kwargs: object) -> dict[str, object]:
            nonlocal calls
            calls += 1
            return {"ok": True, "checks": [], "summary": {"ok": 0, "warn": 0, "err": 0}}

        with mock.patch.object(service_mod, "collect_doctor_report", side_effect=_fake_doctor):
            r1 = svc.get_doctor()
            r2 = svc.get_doctor()
            self.assertTrue(r1["ok"] and r2["ok"])
            self.assertEqual(calls, 1, "Second get_doctor() within TTL should reuse cache")
            svc.save_settings({"aggressiveness": "quiet"})
            svc.get_doctor()
            self.assertEqual(calls, 2, "save_settings() must invalidate doctor TTL cache")

    def test_hygiene_snapshot_invalidated_on_config_halt_and_cooldown_change(self) -> None:
        svc = FleetService(self.cfg_path)
        now = time.time()
        snap = {
            "ts_epoch": now,
            "window_minutes": 20,
            "backend": {"provider": "local"},
            "fleet_flags": ["SUBMITTER_OFFLINE_WITH_PENDING"],
            "cooldowns": {},
            "workers": [
                {
                    "worker": "a",
                    "pool": "default",
                    "state": "WORKING",
                    "flags": [],
                    "active_claims": [],
                }
            ],
            "submitter": {"heartbeats": {}},
        }
        snap_path = self.cfg.paths.claims_dir / "hygiene_snapshot.json"
        snap_path.parent.mkdir(parents=True, exist_ok=True)
        snap_path.write_text(json.dumps(snap), encoding="utf-8")

        # Mutate fleet.config.json newer than snapshot -> backend must reflect ssh immediately
        data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        data["backend"] = {
            "provider": "ssh",
            "fallback_local": False,
            "nodes": [{"id": "s1", "transport": "ssh", "host": "127.0.0.1"}],
        }
        self.cfg_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        future_ts = now + 2.0
        os.utime(self.cfg_path, (future_ts, future_ts))

        # Also activate PAUSED.flag
        self.cfg.paths.paused_flag.write_text("manual_pause\n", encoding="utf-8")

        ov = svc.get_overview(window_minutes=20)
        self.assertTrue(ov["paused"])
        self.assertNotEqual(ov["audit"].get("workers", [{}])[0].get("state"), "WORKING")
        be_info = ov["audit"].get("backend") or {}
        if isinstance(be_info, dict) and be_info.get("provider"):
            self.assertEqual(be_info["provider"], "ssh")

    def test_hygiene_snapshot_valid_for_plugin_backend_provider(self) -> None:
        from lts_fleet.config import FleetConfig
        from lts_fleet.hygiene import _config_mtime_ns, _config_version_hash

        data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        data["backend"] = {
            "provider": "example_plugin:ExampleBackend",
            "fallback_local": False,
            "nodes": [],
            "options": {},
        }
        self.cfg_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        now = time.time()
        old_ts = now - 10.0
        os.utime(self.cfg_path, (old_ts, old_ts))
        cfg_reloaded = FleetConfig.load(self.cfg_path)
        cfg_ver = _config_version_hash(cfg_reloaded)
        cfg_mtime_ns = _config_mtime_ns(cfg_reloaded)

        snap_path = cfg_reloaded.paths.claims_dir / "hygiene_snapshot.json"
        snap_path.parent.mkdir(parents=True, exist_ok=True)
        fake_daemons = {
            "ts": "2027-01-01T00:00:00Z",
            "expected_count": 1,
            "running_count": 1,
            "running_total": 1,
            "all_running": True,
            "daemons": [{"name": "hygiene", "running": True, "external": False}],
        }

        svc = FleetService(self.cfg_path)
        self.addCleanup(svc.shutdown)

        def _base_snap() -> dict[str, object]:
            return {
                "ts_epoch": now,
                "window_minutes": 20,
                "backend": "example_backend",
                "config_version": cfg_ver,
                "config_mtime_ns": cfg_mtime_ns,
                "fleet_flags": [],
                "cooldowns": {"workers": {}, "pools": {}, "cooling_worker_ids": []},
                "workers": [],
                "submitter": {"heartbeats": {}},
                "hygiene": {
                    "tick_ts": "2027-01-01T00:00:00Z",
                    "ts_epoch": now,
                    "config_version": cfg_ver,
                    "config_mtime_ns": cfg_mtime_ns,
                },
            }

        with mock.patch.object(service_mod, "extended_daemon_status", return_value=fake_daemons):
            # Case 1: Legacy snapshot without backend_provider, runtime backend name "example_backend"
            snap_path.write_text(json.dumps(_base_snap()), encoding="utf-8")
            ov1 = svc.get_overview(window_minutes=20)
            self.assertTrue(ov1["hygiene"]["used_snapshot"])
            self.assertFalse(ov1["hygiene"]["stale"])
            self.assertEqual(ov1["hygiene"]["status"], "healthy")

            # Case 2: Snapshot with matching backend_provider
            s2 = _base_snap()
            s2["backend_provider"] = "example_plugin:examplebackend"
            s2["hygiene"]["backend_provider"] = "example_plugin:examplebackend"  # type: ignore[index]
            snap_path.write_text(json.dumps(s2), encoding="utf-8")
            ov2 = svc.get_overview(window_minutes=20)
            self.assertTrue(ov2["hygiene"]["used_snapshot"])
            self.assertFalse(ov2["hygiene"]["stale"])

            # Case 3: Snapshot with mismatched backend_provider must be rejected
            s3 = _base_snap()
            s3["backend_provider"] = "other_pkg:OtherBackend"
            s3["hygiene"]["backend_provider"] = "other_pkg:OtherBackend"  # type: ignore[index]
            snap_path.write_text(json.dumps(s3), encoding="utf-8")
            ov3 = svc.get_overview(window_minutes=20)
            self.assertFalse(ov3["hygiene"]["used_snapshot"])

    def test_validate_settings_rejects_ssh_and_http_nodes_missing_host_or_url(self) -> None:
        base = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        for bad_nodes in (
            [{"id": "r1", "transport": "http"}],
            [{"id": "r2", "transport": "http", "url": "ftp://example.com"}],
            [{"id": "s1", "transport": "ssh"}],
            [{"id": "s2", "transport": "ssh", "host": "   "}],
        ):
            _, errs = validate_settings_payload({"backend": {"provider": "hybrid", "nodes": bad_nodes}}, base)
            self.assertTrue(any(k.startswith("backend.nodes") for k in errs), f"Expected error for {bad_nodes!r}, got {errs!r}")

            cfg_bad = json.loads(json.dumps(base))
            cfg_bad["backend"] = {"provider": "hybrid", "nodes": bad_nodes}
            v = overseer.validate_config(FleetConfig(cfg_bad, self.cfg_path))
            self.assertFalse(v["ok"], f"overseer.validate_config should reject {bad_nodes!r}")

    def test_overview_reads_up_to_50000_events_matching_overseer(self) -> None:
        now = time.time()
        old_ts = _iso_hours_ago(2.0, now_epoch=now)
        log_event(self.cfg, "a", "submit_ok", problem="p_old_ev", ts=old_ts)
        ev_file = self.cfg.paths.events_file
        ev_file.parent.mkdir(parents=True, exist_ok=True)
        with ev_file.open("a", encoding="utf-8") as fh:
            for i in range(5200):
                fh.write(json.dumps({"kind": "compile", "worker": "a", "ts": _iso_hours_ago(0.2, now_epoch=now), "n": i}) + "\n")

        ov_mod = overseer.compute_verified_solves_per_hour(self.cfg, _now=now)
        svc = FleetService(self.cfg_path)
        read_caps: list[int] = []
        orig_read_events = service_mod._read_events_cached

        def _spy_read_events(c: FleetConfig, *args: object, **kwargs: object) -> list[dict[str, object]]:
            if "max_lines" in kwargs:
                read_caps.append(int(kwargs["max_lines"]))
            return orig_read_events(c, *args, **kwargs)

        with mock.patch.object(service_mod, "_read_events_cached", side_effect=_spy_read_events):
            ov = svc.get_overview(window_minutes=20)
        self.assertTrue(read_caps and max(read_caps) >= 50000, f"Expected >=50000 event read cap, got {read_caps!r}")
        self.assertEqual(
            ov["audit"]["verified_solves_per_hour"]["fleet"]["total_verified"],
            ov_mod["fleet"]["total_verified"],
        )

    def test_ensure_ssh_key_rejects_tmp_symlink_and_oma_dir(self) -> None:
        # Path inside open-math-agents/ must be refused
        oma_key = self.cfg.paths.oma_root / "id_ed25519"
        oma_key.parent.mkdir(parents=True, exist_ok=True)
        res_oma = setup_init.ensure_ssh_key(self.cfg, "testuser", oma_key, create=True)
        self.assertFalse(res_oma["ok"])

        # Path in world-writable temp root directly must be refused
        tmp_key = Path(tempfile.gettempdir()) / f"lts_unsafe_key_{os.getpid()}"
        res_tmp = setup_init.ensure_ssh_key(self.cfg, "testuser", tmp_key, create=True)
        self.assertFalse(res_tmp["ok"])
        self.assertFalse(tmp_key.exists())

        # Symlinked parent directory must be refused without creating key at target
        real_dir = Path(self._tmp.name) / "real_ssh_target"
        real_dir.mkdir(parents=True, exist_ok=True)
        sym_parent = Path(self._tmp.name) / "sym_ssh_parent"
        if _create_fake_symlink(sym_parent, real_dir, target_is_directory=True):
            res_sym = setup_init.ensure_ssh_key(self.cfg, "testuser", sym_parent / "id_ed25519", create=True)
            self.assertFalse(res_sym["ok"])
            self.assertFalse((real_dir / "id_ed25519").exists())


# ---------- 4. gui_server ----------


class TestGuiServerPhase6A(_Phase6ABase):
    def _start_server(self):
        srv = create_gui_server(self.cfg_path, host="127.0.0.1", port=0)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(lambda: t.join(timeout=3.0))
        self.addCleanup(srv.shutdown)
        client = _NoRedirectClient(srv.bound_host, srv.bound_port)
        return srv, client, srv.auth_token

    def test_run_gui_server_lifecycle_instance_reuse_and_corrupt_record(self) -> None:
        inst_path = _instance_record_path(self.ws)
        inst_path.parent.mkdir(parents=True, exist_ok=True)
        # Non-numeric PID record must not crash run_gui_server()
        inst_path.write_text(json.dumps({"pid": "abc"}), encoding="utf-8")

        created_srv: list[gui_server.FleetGuiServer] = []
        orig_create = gui_server.create_gui_server

        def _capture_create(*args: object, **kwargs: object) -> gui_server.FleetGuiServer:
            s = orig_create(*args, **kwargs)
            created_srv.append(s)
            return s

        out_buf = io.StringIO()
        with (
            mock.patch.object(gui_server, "create_gui_server", side_effect=_capture_create),
            contextlib.redirect_stdout(out_buf),
        ):
            t = threading.Thread(
                target=run_gui_server,
                kwargs={
                    "config_path": self.cfg_path,
                    "host": "127.0.0.1",
                    "port": 0,
                    "open_browser": False,
                    "reuse_existing": True,
                    "enable_tray": False,
                },
                daemon=True,
            )
            t.start()
            deadline = time.monotonic() + 5.0
            while not created_srv and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(created_srv, "run_gui_server did not start server")
            srv = created_srv[0]

            # Wait for instance record write
            deadline = time.monotonic() + 3.0
            while not inst_path.is_file() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(inst_path.is_file())
            reused_url = _try_reuse_existing_instance(self.ws)
            self.assertIsNotNone(reused_url)
            self.assertIn("#bootstrap=", reused_url or "")

            # Instance reuse path with mocked launch_ui_window cleans up redirect temp dir
            tmp_dir = Path(self._tmp.name) / "lts_ui_reuse_test"
            tmp_dir.mkdir(parents=True, exist_ok=True)
            (tmp_dir / "open.html").write_text("<html></html>", encoding="utf-8")
            with (
                mock.patch.object(gui_server, "launch_ui_window", return_value=(True, "mock", tmp_dir)),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc_reuse = run_gui_server(
                    config_path=self.cfg_path,
                    host="127.0.0.1",
                    port=0,
                    open_browser=True,
                    reuse_existing=True,
                    enable_tray=False,
                )
            self.assertEqual(rc_reuse, 0)
            deadline = time.monotonic() + 3.0
            while tmp_dir.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertFalse(tmp_dir.exists(), "Instance reuse path must clean up redirect temp dir")

            srv.stop_event.set()
            srv.request_shutdown()
            t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertFalse(inst_path.exists(), "Instance record must be removed on clean shutdown")

    def test_redirect_file_permissions_and_no_bootstrap_leak_in_argv(self) -> None:
        url = "http://127.0.0.1:8123/#bootstrap=secret_nonce_abc"
        tmp_dir, html_path = _create_redirect_file(url)
        self.addCleanup(lambda: shutil.rmtree(tmp_dir, ignore_errors=True))
        self.assertTrue(html_path.is_file())
        if sys.platform != "win32":
            self.assertEqual(stat.S_IMODE(html_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(tmp_dir.stat().st_mode), 0o700)

        # Expired redirect dir gets pruned
        old_dir = Path(tempfile.gettempdir()) / f"lts_ui_old_{os.getpid()}_{time.monotonic_ns()}"
        old_dir.mkdir(parents=True, exist_ok=True)
        old_ts = time.time() - 900.0
        os.utime(old_dir, (old_ts, old_ts))
        _prune_stale_redirect_dirs(max_age_sec=60.0)
        self.assertFalse(old_dir.exists())

        # OSError in _create_redirect_file must NOT fall back to passing #bootstrap= in argv
        spawned: list[list[str]] = []
        with (
            mock.patch.object(gui_server, "_is_wsl2", return_value=False),
            mock.patch.object(gui_server, "_create_redirect_file", side_effect=OSError("disk full")),
            mock.patch.object(gui_server, "_spawn_browser_proc", side_effect=lambda cmd: spawned.append(list(cmd)) or True),
        ):
            launched, method, td = launch_ui_window(url, prefer_app_window=True, use_redirect_file=True)
        self.assertFalse(launched)
        self.assertEqual(method, "manual-url")
        self.assertIsNone(td)
        self.assertFalse(spawned)

        # WSL2 launch must never place #bootstrap= in browser argv
        wsl_cmds: list[list[str]] = []
        with (
            mock.patch.object(gui_server, "_is_wsl2", return_value=True),
            mock.patch.object(gui_server, "_find_wsl_windows_browser", return_value="/mnt/c/msedge.exe"),
            mock.patch.object(gui_server, "_spawn_browser_proc", side_effect=lambda cmd: wsl_cmds.append(list(cmd)) or True),
            mock.patch.object(gui_server.shutil, "which", return_value=None),
        ):
            launch_ui_window(url, prefer_app_window=True, use_redirect_file=True)
        for cmd in wsl_cmds:
            self.assertNotIn("#bootstrap=", " ".join(cmd))

    def test_harnesses_register_returns_non_200_on_ok_false(self) -> None:
        srv, client, tok = self._start_server()
        hdrs = {
            "X-LTS-Token": tok,
            "Origin": srv.base_url,
            "Content-Type": "application/json",
        }
        with mock.patch.object(srv.service, "register_harness", return_value={"ok": False, "error": "cli missing"}):
            st, _, raw = client.request(
                "POST",
                "/api/harnesses/register",
                headers=hdrs,
                body=json.dumps({"harness": "claude-code"}).encode("utf-8"),
            )
        self.assertGreaterEqual(st, 400)
        self.assertFalse(json.loads(raw)["ok"])

    def test_api_route_methods_full_403_405_and_workspace_mismatch_sweep(self) -> None:
        srv, client, tok = self._start_server()
        other_ws = str((Path(self._tmp.name) / "other_ws").resolve())
        self.assertNotIn("/api/workspace/repair", _WORKSPACE_CHECK_EXEMPT_POSTS)
        self.assertIn("/api/wizard/provision/cancel", _WORKSPACE_CHECK_EXEMPT_POSTS)

        for route, allowed in sorted(_API_ROUTE_METHODS.items()):
            req_path = route
            if route == "/api/daemons/log":
                req_path = "/api/daemons/log?name=refresher"
            elif route == "/api/overseer/inbox":
                req_path = "/api/overseer/inbox?worker=a"

            disallowed = "POST" if "POST" not in allowed else ("GET" if "GET" not in allowed else "DELETE")
            st_405, _, _ = client.request(
                disallowed,
                req_path,
                headers={"X-LTS-Token": tok, "Origin": srv.base_url},
            )
            self.assertEqual(st_405, 405, f"Expected 405 for {disallowed} {route}")

            for method in allowed:
                body = b"{}" if method == "POST" else None
                base_h = {"X-LTS-Token": tok}
                if method == "POST":
                    base_h["Content-Type"] = "application/json"

                st_host, _, _ = client.request(
                    method,
                    req_path,
                    headers={**base_h, "Host": "evil.example:9999", "Origin": srv.base_url},
                    body=body,
                )
                self.assertEqual(st_host, 403, f"Expected 403 bad Host on {method} {route}")

                st_orig, _, _ = client.request(
                    method,
                    req_path,
                    headers={**base_h, "Origin": "https://evil.example"},
                    body=body,
                )
                self.assertEqual(st_orig, 403, f"Expected 403 bad Origin on {method} {route}")

                if method == "POST" and route not in _WORKSPACE_CHECK_EXEMPT_POSTS:
                    st_ws, _, _ = client.request(
                        "POST",
                        req_path,
                        headers={**base_h, "Origin": srv.base_url, "X-LTS-Workspace": other_ws},
                        body=body,
                    )
                    self.assertEqual(st_ws, 409, f"Expected 409 workspace mismatch on POST {route}")

    def test_sighup_sig_ign_preserved_and_gui_errors_sanitized(self) -> None:
        sig_hup = getattr(signal, "SIGHUP", None)
        if sig_hup is not None:
            installed: list[tuple[int, object]] = []
            orig_get = signal.getsignal
            orig_sig = signal.signal

            def _fake_get(s: int):
                return signal.SIG_IGN if s == sig_hup else orig_get(s)

            def _fake_sig(s: int, handler: object):
                installed.append((s, handler))
                return signal.SIG_IGN if s == sig_hup else orig_sig(s, handler)

            created: list[gui_server.FleetGuiServer] = []
            orig_create = gui_server.create_gui_server

            def _cap(*a: object, **kw: object):
                s = orig_create(*a, **kw)
                created.append(s)
                s.stop_event.set()
                return s

            with (
                mock.patch.object(gui_server, "create_gui_server", side_effect=_cap),
                mock.patch.object(signal, "getsignal", side_effect=_fake_get),
                mock.patch.object(signal, "signal", side_effect=_fake_sig),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                run_gui_server(config_path=self.cfg_path, open_browser=False, reuse_existing=False, enable_tray=False)
            self.assertFalse(any(s == sig_hup and h != signal.SIG_IGN for s, h in installed))

        # Unhandled exception must return sanitized 500 without leaking secret tokens
        srv, client, tok = self._start_server()
        with mock.patch.object(
            srv.service,
            "get_overview",
            side_effect=RuntimeError("Bearer super_secret_gui_tok crashed"),
        ):
            st, _, raw = client.request("GET", "/api/overview", headers={"X-LTS-Token": tok})
        self.assertEqual(st, 500)
        self.assertNotIn("super_secret_gui_tok", raw.decode("utf-8", errors="replace"))

        # Oversized unauthenticated auth exchange body returns 413
        big_body = json.dumps({"bootstrap_token": "x" * 10240}).encode("utf-8")
        st_413, _, _ = client.request(
            "POST",
            "/api/auth/exchange",
            headers={"Origin": srv.base_url, "Content-Type": "application/json"},
            body=big_body,
        )
        self.assertEqual(st_413, 413)

        # 401 on /api/auth/exchange must close connection
        st_401, h_401, _ = client.request(
            "POST",
            "/api/auth/exchange",
            headers={"Origin": srv.base_url, "Content-Type": "application/json"},
            body=b'{"bootstrap_token":"wrong"}',
        )
        self.assertEqual(st_401, 401)
        self.assertEqual(h_401.get("connection", "").lower(), "close")

    def test_try_reuse_rejects_empty_workspace_and_oversized_health(self) -> None:
        inst_path = _instance_record_path(self.ws)
        inst_path.parent.mkdir(parents=True, exist_ok=True)
        inst_path.write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "boot_id": host_boot_id(),
                    "proc_start": process_start_id(os.getpid()),
                    "workspace_root": "",
                    "host": "127.0.0.1",
                    "port": 12345,
                    "relaunch_secret": "sec",
                }
            ),
            encoding="utf-8",
        )
        self.assertIsNone(_try_reuse_existing_instance(self.ws))

        # Verify _instance_dir isolates per user on Windows even with shared TEMP
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.dict(os.environ, {"LOCALAPPDATA": str(Path(self._tmp.name) / "localapp"), "TEMP": str(Path(self._tmp.name) / "shared_tmp")}, clear=False),
        ):
            idir = _instance_dir()
            self.assertNotEqual(str(idir), str(Path(self._tmp.name) / "shared_tmp" / "lts_fleet_ui"))


# ---------- 5. profile_sync ----------


class TestProfileSyncPhase6A(_Phase6ABase):
    def test_parse_profile_html_nested_divs_statuses_and_missing_waiting_block(self) -> None:
        prof_html = (
            "<p>Board position #12 of 500</p>"
            "<dl class='pt-figs'>"
            "<div><dt>Points</dt><dd><b>1,250</b></dd></div>"
            "<div><dt>Lean proofs</dt><dd><b>40</b></dd></div>"
            "<div><dt>Open problems solved</dt><dd><b>10</b></dd></div>"
            "</dl>"
            "<h3><span>Working now</span> · <!-- -->2</h3>"
        )
        proofs_html = (
            "<nav><a><span>Points awarded</span> <b>30</b></a>"
            "<a><span>Points on hold</span> <b>10</b></a></nav>"
            '<div class="history-row">'
            '  <div class="badge"><div>Awarded</div></div>'
            '  <div class="title"><a href="/p/prob_nested_ok">Nested Awarded</a></div>'
            "</div>"
            '<div class="history-row">'
            '  <div class="badge">On hold</div>'
            '  <div class="title"><a href="/p/prob_held">Held Proof</a></div>'
            "</div>"
            '<div class="history-row">'
            '  <div class="badge">Rejected</div>'
            '  <div class="title"><a href="/p/prob_rej">Rejected Proof</a></div>'
            "</div>"
        )
        parsed = profile_sync.parse_profile_html(prof_html, proofs_html)
        self.assertTrue(parsed["parse_ok"])
        self.assertIsNone(parsed["waiting_count"], "Missing waiting block must yield None rather than 0")
        self.assertIn("prob_nested_ok", parsed["credited_problem_ids"])
        self.assertNotIn("prob_rej", parsed["credited_problem_ids"])
        self.assertNotIn("prob_held", parsed["credited_problem_ids"])

    def test_fetch_external_profile_surfaces_proofs_tab_failure_and_stale_guards(self) -> None:
        prof_ok = (
            "<p>Board position #5 of 100</p>"
            "<dl class='pt-figs'>"
            "<div><dt>Points</dt><dd><b>200</b></dd></div>"
            "<div><dt>Lean proofs</dt><dd><b>10</b></dd></div>"
            "</dl>"
        )

        def _fake_get(url: str, **_kw: object) -> tuple[int, str]:
            if "?tab=proofs" in url:
                return 500, "boom"
            return 200, prof_ok

        with mock.patch.object(profile_sync, "http_get_text", side_effect=_fake_get):
            res = profile_sync.fetch_external_profile(self.cfg)
        self.assertTrue(res.get("error") or res.get("proofs_error") or res.get("stale"))

        # Corrupt NaN and far-future fetched_epoch must report stale=True
        snap_p = self.cfg.paths.profile_snapshot_file
        snap_p.parent.mkdir(parents=True, exist_ok=True)
        snap_p.write_text('{"handle":"testuser","fetched_epoch":NaN,"status":"ok","known_credited_ids":[]}', encoding="utf-8")
        c_nan = profile_sync.load_cached_profile(self.cfg)
        self.assertTrue(c_nan is None or c_nan.get("stale") is True)

        snap_p.write_text(
            json.dumps({"handle": "testuser", "fetched_epoch": time.time() + 10000.0, "status": "ok", "known_credited_ids": []}),
            encoding="utf-8",
        )
        c_fut = profile_sync.load_cached_profile(self.cfg)
        self.assertTrue(c_fut is None or c_fut.get("stale") is True)

        # Handle switch invalidates previous handle cache
        snap_p.write_text(
            json.dumps({"handle": "otheruser", "fetched_epoch": time.time(), "status": "ok", "earned_points": 999}),
            encoding="utf-8",
        )
        self.assertIsNone(profile_sync.load_cached_profile(self.cfg))

        # MAX_KNOWN_CREDITED_IDS cap: 5,001st credited proof must not reappear as pending
        ids_5001 = [f"cred-{i}" for i in range(profile_sync.MAX_KNOWN_CREDITED_IDS + 1)]
        sent_tsv = self.cfg.paths.oma_root / ".oma" / "batch" / "sent.tsv"
        sent_tsv.parent.mkdir(parents=True, exist_ok=True)
        sent_tsv.write_text(f"2026-01-01T00:00:00Z\tproofs/{ids_5001[-1]}.lean\taccepted\n", encoding="utf-8")
        # Bare history rows without explicit accepted/verified status token are NOT credited (fail-closed)
        bare_html = "".join(f"<div class='history-row'><a href='/p/{pid}'>{pid}</a></div>" for pid in ids_5001[:2])
        profile_sync.clear_profile_backoff(self.cfg, "testuser")
        with mock.patch.object(
            profile_sync,
            "http_get_text",
            side_effect=lambda u, **_k: (200, bare_html) if "?tab=proofs" in u else (200, prof_ok),
        ):
            prof_bare = profile_sync.fetch_external_profile(self.cfg)
        self.assertEqual(prof_bare.get("known_credited_ids") or [], [])

        rows_html = "".join(
            f"<div class='history-row'><a href='/p/{pid}'>{pid}</a> <span>accepted</span></div>" for pid in ids_5001
        )
        profile_sync.clear_profile_backoff(self.cfg, "testuser")
        with mock.patch.object(
            profile_sync,
            "http_get_text",
            side_effect=lambda u, **_k: (200, rows_html) if "?tab=proofs" in u else (200, prof_ok),
        ):
            prof_cap = profile_sync.fetch_external_profile(self.cfg)
        rt_cap = profile_sync.compute_realtime_metrics(
            self.cfg,
            audit={"verified_solves_per_hour": {"fleet": {"total": 0, "1h": 0.0, "active_hours": {"1h": 1.0}}}},
            pools=[],
            external_profile=prof_cap,
            events=[],
        )
        self.assertEqual(rt_cap["pending_proofs_total"], 0)

    def test_scan_handoff_excludes_reductions_uses_handoff_utc_and_newer_pending_beats_failed(self) -> None:
        now = time.time()
        h_pend = self.cfg.paths.handoff_pending
        h_done = self.cfg.paths.handoff_done
        h_fail = self.cfg.paths.handoff_failed
        for d in (h_pend, h_done, h_fail):
            d.mkdir(parents=True, exist_ok=True)

        # atomic_multi bundle: 1 reduction scaffold + 2 proofs -> count must be 2
        bundle = {
            "worker": "a",
            "handoff_utc": _iso_hours_ago(0.2, now_epoch=now),
            "items": [
                {"problem": "root_1.R1", "kind": "reduction", "rel_path": "reductions/root_1.lean"},
                {"problem": "proof_1", "kind": "proof", "rel_path": "proofs/proof_1.lean"},
                {"problem": "proof_2", "kind": "proof", "rel_path": "proofs/proof_2.lean"},
            ],
        }
        (h_pend / "atomic1.json").write_text(json.dumps(bundle), encoding="utf-8")

        # Older failed/foo.json + newer pending/foo.json -> foo must remain queued
        (h_fail / "foo_old.json").write_text(
            json.dumps({"problem": "foo", "worker": "a", "handoff_utc": _iso_hours_ago(3.0, now_epoch=now)}),
            encoding="utf-8",
        )
        (h_pend / "foo_new.json").write_text(
            json.dumps({"problem": "foo", "worker": "a", "handoff_utc": _iso_hours_ago(0.1, now_epoch=now)}),
            encoding="utf-8",
        )

        # done/bar.json with site.tsv rejection row -> bar excluded
        (h_done / "bar.json").write_text(
            json.dumps({"problem": "bar", "worker": "a", "handoff_utc": _iso_hours_ago(0.5, now_epoch=now)}),
            encoding="utf-8",
        )
        site_tsv = self.cfg.paths.oma_root / ".oma" / "batch" / "site.tsv"
        site_tsv.parent.mkdir(parents=True, exist_ok=True)
        site_tsv.write_text("2026-01-01T00:00:00Z\tproofs/bar.lean\trejected\tinvalid proof\n", encoding="utf-8")

        # done/old_proof.json with handoff_utc 10h ago and fresh mtime -> excluded from 1h/4h, included in 24h
        old_p = h_done / "old_proof.json"
        old_p.write_text(
            json.dumps({"problem": "old_proof", "worker": "a", "handoff_utc": _iso_hours_ago(10.0, now_epoch=now)}),
            encoding="utf-8",
        )
        os.utime(old_p, (now, now))

        recs = {r["problem_id"]: r for r in profile_sync.collect_local_verified_proofs(self.cfg, events=[])}
        self.assertNotIn("root_1.R1", recs)
        self.assertIn("proof_1", recs)
        self.assertIn("proof_2", recs)
        self.assertEqual(recs["foo"]["stage"], "queued")
        self.assertNotIn("bar", recs)
        self.assertIn("old_proof", recs)
        self.assertGreater(now - recs["old_proof"]["ts_epoch"], 9.0 * 3600.0)

    def test_compute_realtime_metrics_per_worker_active_hours_and_bus_advisory(self) -> None:
        now = time.time()
        # Two pending handoff JSONs with zero verified solves must NOT inflate verified_solves_per_hour
        self.cfg.paths.handoff_pending.mkdir(parents=True, exist_ok=True)
        for i in range(2):
            (self.cfg.paths.handoff_pending / f"p{i}.json").write_text(
                json.dumps({"problem": f"p{i}", "worker": "a", "handoff_utc": _iso_hours_ago(0.1, now_epoch=now)}),
                encoding="utf-8",
            )
        audit = {
            "verified_solves_per_hour": {
                "fleet": {"total": 0, "1h": 0.0, "4h": 0.0, "24h": 0.0, "active_hours": {"1h": 1.0, "4h": 1.0, "24h": 1.0}},
                "by_worker": {
                    "a": {"total": 0, "1h": 0.0, "active_hours": {"1h": 0.25, "4h": 0.25, "24h": 0.25}},
                    "b": {"total": 0, "1h": 0.0, "active_hours": {"1h": 1.0, "4h": 1.0, "24h": 1.0}},
                },
            },
            "workers": [
                {"worker": "a", "pool": "default", "harness": "claude-code", "state": "WORKING", "flags": []},
                {"worker": "b", "pool": "default", "harness": "claude-code", "state": "WORKING", "flags": []},
            ],
        }
        (self.cfg.paths.handoff_pending / "pb.json").write_text(
            json.dumps({"problem": "pb", "worker": "b", "handoff_utc": _iso_hours_ago(0.1, now_epoch=now)}),
            encoding="utf-8",
        )
        rt = profile_sync.compute_realtime_metrics(
            self.cfg,
            audit=audit,
            pools=[{"name": "default", "harness": "claude-code", "mode": "mcp_attached"}],
            events=[],
            now_epoch=now,
        )
        self.assertEqual(overseer.compute_verified_solves_per_hour(self.cfg, _now=now)["fleet"]["total_verified"], 0)
        self.assertGreater(rt.get("pending_proofs_total", 0), 0)
        self.assertEqual(rt.get("by_worker", {}).get("a", {}).get("pts_1h", 0.0), 0.0)

        # Add 1 verified accepted proof each for worker a (0.25h active) and b (1.0h active)
        site_tsv = self.cfg.paths.oma_root / ".oma" / "batch" / "site.tsv"
        site_tsv.parent.mkdir(parents=True, exist_ok=True)
        ts_v = _iso_hours_ago(0.1, now_epoch=now)
        site_tsv.write_text(
            f"{ts_v}\t-\tproofs/p0.lean\treceipt rcpt-a\n"
            f"{ts_v}\t-\tproofs/pb.lean\treceipt rcpt-b\n",
            encoding="utf-8",
        )
        rt_v = profile_sync.compute_realtime_metrics(
            self.cfg,
            audit=audit,
            pools=[{"name": "default", "harness": "claude-code", "mode": "mcp_attached"}],
            events=[
                {"kind": "submit_ok", "worker": "a", "problem": "p0", "ts_epoch": now - 360.0},
                {"kind": "submit_ok", "worker": "b", "problem": "pb", "ts_epoch": now - 360.0},
            ],
            now_epoch=now,
        )
        self.assertGreater(rt_v.get("by_worker", {}).get("a", {}).get("pts_1h", 0.0), 0.0)
        # Worker a (0.25h active) vs worker b (1.0h active) with 1 verified proof each -> a's rate > b's rate
        self.assertGreater(rt_v["by_worker"]["a"]["pts_1h"], rt_v["by_worker"]["b"]["pts_1h"])

        # Bus advisory alignment + nudge dedup + pause reflection + failing CLI overseer
        post_inbox_message(self.cfg, "a", "Check tactic", sender="overseer", severity="warn")
        publish_bus_event(self.cfg, "claude-code", "HARVEST", summary="Shared lemma found")
        self.cfg.paths.paused_flag.write_text("manual\n", encoding="utf-8")
        ev_list = events_mod.read_events(self.cfg, max_lines=100)
        feeds = profile_sync.build_overview_feeds(
            self.cfg,
            audit={**audit, "paused": True},
            pools=[{"name": "default", "harness": "claude-code", "mode": "mcp_attached"}],
            realtime_metrics=rt,
            raw_events=ev_list,
            overseers_runtime=[{"harness": "claude-code", "mode": "cli_dispatch", "running": True, "last_rc": 1}],
        )
        ov_cc = next(o for o in feeds["overseers"] if o["harness"] == "claude-code")
        ev_summaries = "\n".join(str(e.get("summary") or "") for e in ov_cc.get("events") or [])
        self.assertIn("HARVEST", ev_summaries)
        nudge_hits = [e for e in (ov_cc.get("events") or []) if "Check tactic" in str(e.get("summary") or "")]
        self.assertEqual(len(nudge_hits), 1, "Single nudge must not appear duplicated")
        self.assertNotEqual(ov_cc.get("status"), "live", "Failing CLI overseer (rc=1) must not report live")

    def test_resolve_points_concurrent_locked_writes_and_negative_cache(self) -> None:
        self.cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        barrier = threading.Barrier(2)

        def _fake_fetch(url: str, **_kw: object) -> tuple[int, str]:
            for tok in ("id_a", "id_b"):
                if tok in url:
                    return 200, json.dumps({"points": 25})
            if "p_good" in url:
                return 200, json.dumps({"points": 30})
            return 404, ""

        def _worker(pid: str) -> None:
            barrier.wait(timeout=5.0)
            profile_sync.resolve_points_for_problems(self.cfg, [pid], allow_network=True, max_api_lookups=4)

        with mock.patch.object(profile_sync, "http_get_text", side_effect=_fake_fetch):
            t1 = threading.Thread(target=_worker, args=("id_a",))
            t2 = threading.Thread(target=_worker, args=("id_b",))
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            cached = json.loads(self.cfg.paths.points_cache_file.read_text(encoding="utf-8"))
            probs = cached.get("problems") if isinstance(cached.get("problems"), dict) else cached
            self.assertIn("id_a", probs)
            self.assertIn("id_b", probs)

            # 4 oldest 404s must negative-cache so the 5th proof resolves on pass 2
            ids5 = ["miss_1", "miss_2", "miss_3", "miss_4", "p_good"]
            profile_sync.resolve_points_for_problems(self.cfg, ids5, allow_network=True, max_api_lookups=4)
            res2 = profile_sync.resolve_points_for_problems(self.cfg, ids5, allow_network=True, max_api_lookups=4)
        self.assertEqual(res2["p_good"]["points"], 30)


# ---------- 6. transcript_feed ----------


class TestTranscriptFeedPhase6A(_Phase6ABase):
    def test_external_session_matchers_tolerate_stat_toctou_and_ttl(self) -> None:
        home = Path(self._tmp.name) / "home_tf"
        codex_dir = home / ".codex" / "sessions" / "2026" / "12" / "29"
        claude_dir = home / ".claude" / "projects" / "proj1"
        agy_dir = home / ".gemini" / "antigravity" / "brain" / "conv1" / ".system_generated" / "logs"
        gem_dir = home / ".gemini" / "tmp" / "proj1" / "chats"
        for d in (codex_dir, claude_dir, agy_dir, gem_dir):
            d.mkdir(parents=True, exist_ok=True)

        ws_norm = str(self.ws.resolve())
        vanishing = codex_dir / "rollout-vanish.jsonl"
        vanishing.write_text(json.dumps({"cwd": ws_norm}) + "\n", encoding="utf-8")
        good_codex = codex_dir / "rollout-good.jsonl"
        good_codex.write_text(json.dumps({"cwd": ws_norm, "type": "session_meta"}) + "\n", encoding="utf-8")

        good_claude = claude_dir / "sess.jsonl"
        good_claude.write_text(json.dumps({"cwd": ws_norm}) + "\n", encoding="utf-8")
        vanish_claude = claude_dir / "vanish.jsonl"
        vanish_claude.write_text(json.dumps({"cwd": ws_norm}) + "\n", encoding="utf-8")

        good_agy = agy_dir / "transcript.jsonl"
        good_agy.write_text(json.dumps({"content": ws_norm}) + "\n", encoding="utf-8")
        good_gem = gem_dir / "session-1.json"
        good_gem.write_text(json.dumps({"cwd": ws_norm, "messages": []}), encoding="utf-8")

        orig_stat = Path.stat

        def _flaky_stat(self_p: Path, *args: object, **kwargs: object):
            if "vanish" in self_p.name:
                raise FileNotFoundError(str(self_p))
            return orig_stat(self_p, *args, **kwargs)

        with (
            mock.patch.object(Path, "home", return_value=home),
            mock.patch.object(Path, "stat", _flaky_stat),
            mock.patch.dict(os.environ, {"CODEX_HOME": str(home / ".codex"), "CLAUDE_CONFIG_DIR": str(home / ".claude"), "GEMINI_CLI_HOME": str(home / ".gemini")}, clear=False),
        ):
            transcript_feed._match_codex_session(ws_norm.lower(), role="solver", worker="a")
            transcript_feed._match_claude_session(ws_norm.lower(), role="solver", worker="a")
            transcript_feed._match_antigravity_session(ws_norm.lower(), role="solver", worker="a")
            transcript_feed._match_gemini_cli_session(ws_norm.lower(), role="solver", worker="a")

        # Verify _MATCH_CACHE TTL expiry re-runs lookup
        transcript_feed._MATCH_CACHE.clear()
        calls = 0

        def _count_match(*_a: object, **_kw: object):
            nonlocal calls
            calls += 1
            return None, {}

        with mock.patch.object(transcript_feed, "_match_claude_session", side_effect=_count_match):
            transcript_feed._match_external_session_with_stats(self.cfg, harness="claude-code", role="solver", worker="a")
            transcript_feed._match_external_session_with_stats(self.cfg, harness="claude-code", role="solver", worker="a")
            self.assertEqual(calls, 1)
            for k, (_ts, val, st) in list(transcript_feed._MATCH_CACHE.items()):
                transcript_feed._MATCH_CACHE[k] = (time.monotonic() - 60.0, val, st)
            transcript_feed._match_external_session_with_stats(self.cfg, harness="claude-code", role="solver", worker="a")
            self.assertEqual(calls, 2)

    def test_parse_gemini_json_tail_and_oversized_single_line_jsonl(self) -> None:
        big_msgs = [{"type": "user", "content": f"msg-{i} " + ("x" * 2048)} for i in range(100)]
        gem_payload = json.dumps({"messages": big_msgs})
        self.assertGreater(len(gem_payload), 150 * 1024)
        entries, _meta = transcript_feed._parse_gemini_json_tail(gem_payload, max_entries=5)
        self.assertEqual(len(entries), 5)
        self.assertIn("msg-99", entries[-1]["body"])

        # >150 KiB CLI log with model header near top must retain model metadata
        cli_log = "model: test-frontier-model\neffort: high\n" + ("progress line\n" * 12000)
        self.assertGreater(len(cli_log), 150 * 1024)
        _entries_cli, meta_cli = transcript_feed.parse_cli_session_log(cli_log, harness="codex", is_running=True)
        self.assertEqual(meta_cli["model"], "test-frontier-model")

    def test_parse_antigravity_jsonl_tail_parallel_tool_calls(self) -> None:
        raw = "\n".join(
            [
                json.dumps(
                    {
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [
                            {"name": "read_file", "args": {"path": "a.lean"}},
                            {"name": "read_file", "args": {"path": "b.lean"}},
                        ],
                    }
                ),
                json.dumps({"type": "GENERIC", "content": "output_one", "exit_code": 0}),
                json.dumps({"type": "GENERIC", "content": "output_two", "exit_code": 0}),
            ]
        )
        entries, _ = transcript_feed.parse_antigravity_jsonl_tail(raw)
        tools = [e for e in entries if e["kind"] == "tool"]
        self.assertEqual(len(tools), 2)
        self.assertIn("output_one", tools[0]["output"])
        self.assertIn("output_two", tools[1]["output"])
        self.assertEqual(tools[0]["status"], "ok")
        self.assertEqual(tools[1]["status"], "ok")

    def test_parse_codex_jsonl_tail_error_count_zero_is_ok(self) -> None:
        raw = json.dumps({"type": "response_item", "payload": {"type": "function_call_output", "output": "summary: error_count = 0, warnings = 0"}})
        entries, _ = transcript_feed.parse_codex_jsonl_tail(raw)
        self.assertTrue(entries)
        self.assertEqual(entries[0]["status"], "ok")

    def test_parse_cli_session_log_plain_markdown_bold_does_not_swallow_output(self) -> None:
        lines = ["**Summary**", "exec", *[f"Trailing paragraph line {i}" for i in range(20)]]
        entries, _ = transcript_feed.parse_cli_session_log("\n".join(lines), harness="claude-code", is_running=True)
        joined_assistant = "\n".join(e.get("body") or "" for e in entries if e.get("kind") == "assistant")
        self.assertIn("Trailing paragraph line 19", joined_assistant)

    def test_parse_cli_session_log_bold_heading_inside_tool_out_stays_in_tool(self) -> None:
        lines = [
            "exec",
            'curl.exe -fsS "https://lefttosolve.com/p/mse-4806891/agent.txt"',
            "succeeded in 800ms:",
            "**Definitions**",
            "- Midsquare: quadrilateral with equal perpendicular diagonals.",
            "DEAD END: Gemini summary in non-ASCII: 问题 D19",
            "**Notes**",
            "- Sample upstream note line.",
            "hook: PostToolUse",
            "hook: PostToolUse Completed",
        ]
        entries, _ = transcript_feed.parse_cli_session_log("\n".join(lines), harness="codex", is_running=True)
        tools = [e for e in entries if e.get("kind") == "tool"]
        self.assertEqual(len(tools), 1)
        self.assertEqual([e for e in entries if e.get("kind") == "thinking"], [])
        self.assertEqual([e for e in entries if e.get("kind") == "assistant"], [])
        self.assertIn("**Definitions**", tools[0]["output"])
        self.assertIn("**Notes**", tools[0]["output"])
        self.assertIn("问题 D19", tools[0]["output"])

    def test_read_feed_transcript_status_error_does_not_mark_running_tool_interrupted(self) -> None:
        pool_log = self.cfg.paths.daemon_logs_dir / "pool_default_a.log"
        pool_log.parent.mkdir(parents=True, exist_ok=True)
        pool_log.write_text("codex\nexec\nlake build Foo\n", encoding="utf-8")

        with mock.patch("lts_fleet.harnesses.dispatch.pool_runtime_status", side_effect=ValueError("corrupt record")):
            res = transcript_feed.read_feed_transcript(self.cfg, "solver:a")
        for entry in res.get("entries") or []:
            self.assertNotEqual(entry.get("status"), "interrupted")


# ---------- 7. tray ----------


class TestTrayPhase6A(_Phase6ABase):
    def test_stopped_paused_workspace_not_labeled_running(self) -> None:
        snap = tray.TraySnapshot(
            initialized=True,
            workspace_name="ws",
            workspace_root=str(self.ws),
            running_count=0,
            total_count=3,
            paused=True,
            project_paused=False,
            halted=False,
            blocked_external=False,
            state="paused",
        )
        menu = tray.build_tray_menu_spec(snap)
        self.assertNotIn("Running", menu[0]["label"])

    def test_blocked_external_distinct_from_paused_and_no_dead_halted_key(self) -> None:
        self.cfg.paths.blocked_external_flag.parent.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.blocked_external_flag.write_text("gpu quota exhausted\n", encoding="utf-8")
        svc = FleetService(self.cfg_path)
        with (
            mock.patch.object(tray, "inspect_workspace_readiness", return_value={"initialized": True}),
            mock.patch.object(
                tray,
                "extended_daemon_status",
                return_value={
                    "expected_count": 3,
                    "running_count": 0,
                    "running_total": 0,
                    "daemons": [],
                    "pools": [],
                    "overseers": [],
                    "error_summary": "",
                },
            ),
        ):
            snap = tray.collect_tray_snapshot(svc)
        self.assertTrue(snap.blocked_external)
        self.assertFalse(snap.paused, "BLOCKED_EXTERNAL.flag alone must not set paused=True")
        menu = tray.build_tray_menu_spec(snap)
        self.assertFalse(any(i.get("id") == tray.IDM_RESUME for i in menu))
        self.assertFalse(hasattr(snap, "halted") and snap.halted)

    def test_partial_services_state_distinct_from_paused(self) -> None:
        svc = FleetService(self.cfg_path)
        with (
            mock.patch.object(tray, "inspect_workspace_readiness", return_value={"initialized": True}),
            mock.patch.object(
                tray,
                "extended_daemon_status",
                return_value={
                    "expected_count": 3,
                    "running_count": 1,
                    "running_total": 1,
                    "daemons": [],
                    "pools": [],
                    "overseers": [],
                    "error_summary": "",
                },
            ),
        ):
            snap = tray.collect_tray_snapshot(svc)
        self.assertNotEqual(snap.state, "paused")
        self.assertEqual(snap.running_count, 1)

    def test_non_windows_create_tray_controller_returns_none(self) -> None:
        with mock.patch.object(sys, "platform", "linux"):
            self.assertIsNone(tray.create_tray_controller(FleetService(self.cfg_path), on_open_ui=lambda: None, on_quit_gui=lambda: None))

    @unittest.skipUnless(sys.platform == "win32", "Win32TrayController is defined on Windows")
    def test_win32_tray_quit_stop_error_surface_and_poll_thread_cleanup(self) -> None:
        svc = mock.Mock()
        svc.load_config.return_value = self.cfg
        svc.stop_daemons.return_value = {"ok": False, "error": "refresher refused stop"}
        quit_called = threading.Event()
        balloons: list[tuple[str, str, bool]] = []

        ctrl = tray.Win32TrayController(svc, on_open_ui=lambda: None, on_quit_gui=quit_called.set)
        ctrl._queue_balloon = lambda title, msg, *, error=False: balloons.append((title, msg, error))  # type: ignore[method-assign]
        ctrl._hwnd = 0

        snap = tray.TraySnapshot(True, "ws", str(self.ws), 2, 2, False, False, False, False, "running")
        ctrl._dispatch_command(tray.IDM_QUIT_STOP, snap)
        deadline = time.monotonic() + 3.0
        while not balloons and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(
            any("refresher refused stop" in m for _t, m, _e in balloons),
            f"IDM_QUIT_STOP must surface normalized stop error via balloon, got {balloons!r}",
        )

        # Transient OSError in collect_tray_snapshot must keep last good snapshot instead of Setup incomplete
        with mock.patch.object(tray, "collect_tray_snapshot", side_effect=OSError("transient read")):
            ctrl._snapshot = snap
            refreshed = ctrl._safe_snapshot()
        self.assertTrue(refreshed.initialized)

        # _poll_loop must exit promptly when _active flips False (e.g. external WM_CLOSE)
        ctrl._stop_event.clear()
        ctrl._poll_interval_sec = 0.05
        ctrl._active = False
        pt = threading.Thread(target=ctrl._poll_loop, daemon=True)
        pt.start()
        pt.join(timeout=1.0)
        self.assertFalse(pt.is_alive(), "_poll_thread must exit when tray UI loop becomes inactive")


# ---------- 8. http_util / backends / mcp_server ----------


class TestHttpUtilAndBackendsPhase6A(_Phase6ABase):
    def test_resolve_github_git_env_strips_git_trace_and_curl_verbose(self) -> None:
        base = {
            "PATH": os.environ.get("PATH", ""),
            "GIT_CURL_VERBOSE": "1",
            "GIT_TRACE_CURL": "1",
            "GIT_TRACE_CURL_NO_DATA": "1",
            "GIT_TRACE_CONFIG": "1",
            "GIT_TRACE_PACKET": "1",
        }
        with mock.patch.object(http_util, "_get_gh_auth_token", return_value="gho_test_token_123"):
            env = resolve_github_git_env(self.cfg, base_env=base)
        for k in ("GIT_CURL_VERBOSE", "GIT_TRACE_CURL", "GIT_TRACE_CURL_NO_DATA", "GIT_TRACE_CONFIG", "GIT_TRACE_PACKET"):
            self.assertNotIn(k, env)
        self.assertEqual(env.get("GIT_CONFIG_COUNT"), "1")

    def test_record_api_backoff_never_shortens_active_backoff(self) -> None:
        _record_api_backoff(self.cfg, 300.0, reason="429")
        first_until = _read_api_backoff_until(self.cfg)
        _record_api_backoff(self.cfg, 30.0, reason="503")
        second_until = _read_api_backoff_until(self.cfg)
        self.assertGreaterEqual(second_until, first_until - 1.0)

    def test_http_and_ssh_backends_redact_credentials_and_clamp_health_timeout(self) -> None:
        be_http = http_worker.HTTPCompileBackend(
            self.cfg,
            options={
                "url": "https://user:s3cr3tPass@127.0.0.1:1",
                "token": "tok_node_secret_abc",
                "health_timeout_sec": 999.0,
            },
        )
        self.assertLessEqual(be_http.health_timeout_sec, 15.0)
        hc = be_http.health_check()
        self.assertFalse(hc.ok)
        self.assertNotIn("s3cr3tPass", hc.message)
        self.assertNotIn("tok_node_secret_abc", hc.message)

        be_ssh = ssh_offload.SSHCompileBackend(
            self.cfg,
            options={"host": "127.0.0.1", "user": "alice", "remote_fc_dir": "/r/fc", "remote_oma_dir": "/r/oma"},
        )
        fake_err = "Permission denied: https://u:ssh_secret_pw@h/x Authorization: Bearer ssh_tok_999"
        with mock.patch.object(
            ssh_offload.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 255, stdout="", stderr=fake_err),
        ):
            hc_ssh = be_ssh.health_check()
        self.assertFalse(hc_ssh.ok)
        self.assertNotIn("ssh_secret_pw", hc_ssh.message)
        self.assertNotIn("ssh_tok_999", hc_ssh.message)

    def test_mcp_server_render_prompt_in_memory_without_temp_dir(self) -> None:
        out_dir = Path(self._tmp.name) / "expected_prompts"
        setup_init.generate_ready_prompts(self.cfg, out_dir=out_dir)
        expected = (out_dir / "solver-a.md").read_text(encoding="utf-8")
        # Ensure workspace prompts/ready/ is absent so in-memory render runs
        if self.cfg.paths.ready_prompts_dir.exists():
            shutil.rmtree(self.cfg.paths.ready_prompts_dir)

        disp = FleetMcpDispatcher(self.cfg_path)
        with (
            mock.patch.object(tempfile, "TemporaryDirectory", side_effect=AssertionError("must not create temp dir")),
            mock.patch.object(os, "fsync", side_effect=AssertionError("must not fsync")),
        ):
            rendered = disp._render_prompt_in_memory("solver-a", self.cfg)
        self.assertEqual(rendered, expected)


# ---------- 9. Step 4b regressions ----------


class TestStep4bPhase6ARegressions(_Phase6ABase):
    def test_old_backup_restored_when_dst_missing_and_kept_for_empty_stub(self) -> None:
        bak = self.ws / ".open-math-agents.old.999999.deadbeef.tmp"
        bak.mkdir(parents=True, exist_ok=True)
        (bak / "marker.txt").write_text("saved-oma", encoding="utf-8")

        dry_rep = setup_init.recover_interrupted_workspace(self.cfg, dry_run=True)
        self.assertTrue(any("open-math-agents" in item for item in dry_rep["fixed"]), dry_rep)
        self.assertFalse(any(".open-math-agents.old." in item for item in dry_rep["cleaned"]), dry_rep)
        self.assertTrue(bak.is_dir())
        self.assertFalse(self.cfg.paths.oma_root.exists())

        rep = setup_init.recover_interrupted_workspace(self.cfg, dry_run=False)
        self.assertTrue(any("open-math-agents" in item for item in rep["fixed"]), rep)
        self.assertFalse(any(".open-math-agents.old." in item for item in rep["cleaned"]), rep)
        self.assertFalse(bak.exists())
        self.assertEqual((self.cfg.paths.oma_root / "marker.txt").read_text(encoding="utf-8"), "saved-oma")

        # _sweep_stale_tmp_dirs restores newest .old.* when dst is missing
        parent = Path(self._tmp.name) / "sweep_pkg_parent"
        parent.mkdir(parents=True, exist_ok=True)
        older_bak = parent / ".pkg.old.999998.0000aaaa.tmp"
        newer_bak = parent / ".pkg.old.999999.0000bbbb.tmp"
        older_bak.mkdir(parents=True, exist_ok=True)
        newer_bak.mkdir(parents=True, exist_ok=True)
        (older_bak / "v.txt").write_text("old", encoding="utf-8")
        (newer_bak / "v.txt").write_text("new", encoding="utf-8")
        now = time.time()
        os.utime(older_bak, (now - 100.0, now - 100.0))
        os.utime(newer_bak, (now - 10.0, now - 10.0))

        with mock.patch.object(setup_init, "pid_is_alive", return_value=False):
            setup_init._sweep_stale_tmp_dirs(parent, ".pkg.")
        dst_pkg = parent / "pkg"
        self.assertTrue(dst_pkg.is_dir())
        self.assertEqual((dst_pkg / "v.txt").read_text(encoding="utf-8"), "new")
        self.assertTrue(older_bak.is_dir(), "Older backup must be retained when recovering missing dst")

        # Keep backup when dst is an empty stub dir
        parent2 = Path(self._tmp.name) / "sweep_pkg_stub"
        parent2.mkdir(parents=True, exist_ok=True)
        stub_dst = parent2 / "pkg"
        stub_dst.mkdir(parents=True, exist_ok=True)
        stub_bak = parent2 / ".pkg.old.999999.deadbeef.tmp"
        stub_bak.mkdir(parents=True, exist_ok=True)
        (stub_bak / "v.txt").write_text("keep", encoding="utf-8")
        with mock.patch.object(setup_init, "pid_is_alive", return_value=False):
            setup_init._sweep_stale_tmp_dirs(parent2, ".pkg.")
        self.assertTrue(stub_bak.is_dir(), "Backup must be kept when dst is an empty stub directory")
        self.assertEqual((stub_bak / "v.txt").read_text(encoding="utf-8"), "keep")

    def test_cancel_provision_job_checks_workspace_under_lock_before_prov_lock(self) -> None:
        svc = FleetService(self.cfg_path)
        self.addCleanup(svc.shutdown)
        other_ws = str((Path(self._tmp.name) / "other_ws").resolve())
        order: list[str] = []

        class _OrderLock:
            def __init__(self, label: str, real_lock: threading.RLock | threading.Lock):
                self._label = label
                self._real = real_lock

            def __enter__(self):
                order.append(f"enter:{self._label}")
                self._real.__enter__()
                return self

            def __exit__(self, exc_type, exc, tb):
                order.append(f"exit:{self._label}")
                return self._real.__exit__(exc_type, exc, tb)

        orig_lock = svc._lock
        orig_prov_lock = svc._prov_lock
        svc._lock = _OrderLock("svc_lock", orig_lock)  # type: ignore[assignment]
        svc._prov_lock = _OrderLock("prov_lock", orig_prov_lock)  # type: ignore[assignment]
        svc._prov_job["id"] = "job-keep"
        svc._prov_job["status"] = "running"
        svc._prov_cancel.clear()

        with self.assertRaises(ConflictError):
            svc.cancel_provision_job(expected_workspace=other_ws)
        self.assertEqual(svc._prov_job["status"], "running")
        self.assertFalse(svc._prov_cancel.is_set())
        self.assertIn("enter:svc_lock", order)
        self.assertNotIn("enter:prov_lock", order)

    def test_git_rev_parse_and_dir_is_valid_refuse_escaping_gitdir_without_spawning_git(self) -> None:
        outside_git = Path(self._tmp.name) / "outside_repo" / ".git"
        outside_git.mkdir(parents=True, exist_ok=True)
        (outside_git / "HEAD").write_text("0" * 40 + "\n", encoding="utf-8")

        oma = self.cfg.paths.oma_root
        oma.mkdir(parents=True, exist_ok=True)
        (oma / ".git").write_text(f"gitdir: {outside_git}\n", encoding="utf-8")

        with (
            mock.patch.object(setup_init, "_run", side_effect=AssertionError("must not call _run")),
            mock.patch.object(setup_init, "_doctor_probe_run", side_effect=AssertionError("must not call _doctor_probe_run")),
        ):
            self.assertEqual(setup_init._git_rev_parse("git", oma, "HEAD", boundary_root=self.ws), "")
            self.assertFalse(setup_init._git_dir_is_valid("git", oma, boundary_root=self.ws))

    def test_resolve_git_dir_confined_rejects_intermediate_junction_or_symlink(self) -> None:
        real_w = self.ws / "workers" / "real_w"
        repo = real_w / "repo"
        (repo / ".git").mkdir(parents=True, exist_ok=True)
        link_w = self.ws / "workers" / "link_w"

        if sys.platform == "win32":
            setup_init._create_dir_link(link_w, real_w)
            self.addCleanup(lambda: setup_init._remove_path(link_w) if os.path.lexists(str(link_w)) else None)
        else:
            if not _create_fake_symlink(link_w, real_w, target_is_directory=True):
                self.skipTest("symlinks unavailable")
            self.addCleanup(lambda: link_w.unlink() if os.path.lexists(str(link_w)) else None)

        self.assertIsNone(resolve_git_dir_confined(link_w / "repo", boundary_root=self.ws))
        self.assertEqual(resolve_git_dir_confined(repo, boundary_root=self.ws), (repo / ".git").resolve())

    def test_clean_stale_batch_locks_preserves_nested_junction_target(self) -> None:
        outside = Path(self._tmp.name) / "outside_keep"
        outside.mkdir(parents=True, exist_ok=True)
        keep_file = outside / "keep.txt"
        keep_file.write_text("do-not-delete", encoding="utf-8")

        oma_dir = self.cfg.paths.oma_root
        lock_dir = oma_dir / ".oma" / "batch" / "lock"
        lock_dir.mkdir(parents=True, exist_ok=True)
        (lock_dir / "pid").write_text(
            json.dumps({"pid": 999999, "boot_id": "stale-boot-id-abc", "proc_start": "1"}),
            encoding="utf-8",
        )
        nested_link = lock_dir / "nested_link"
        if sys.platform == "win32":
            setup_init._create_dir_link(nested_link, outside)
            self.addCleanup(lambda: setup_init._remove_path(nested_link) if os.path.lexists(str(nested_link)) else None)
        else:
            if not _create_fake_symlink(nested_link, outside, target_is_directory=True):
                self.skipTest("symlinks unavailable")
            self.addCleanup(lambda: nested_link.unlink() if os.path.lexists(str(nested_link)) else None)

        removed = clean_stale_batch_locks(oma_dir, stale_sec=60.0)
        self.assertIn(".oma/batch/lock", removed)
        self.assertFalse(lock_dir.exists())
        self.assertEqual(keep_file.read_text(encoding="utf-8"), "do-not-delete")

    @unittest.skipUnless(sys.platform == "win32", "Win32TrayController is defined on Windows")
    def test_win32_tray_quit_stop_failure_keeps_tray_alive(self) -> None:
        svc = mock.Mock()
        svc.load_config.return_value = self.cfg
        svc.stop_daemons.return_value = {"ok": False, "error_summary": "refresher refused stop"}
        quit_called = threading.Event()
        balloon_seen = threading.Event()
        balloons: list[tuple[str, str, bool]] = []

        ctrl = tray.Win32TrayController(svc, on_open_ui=lambda: None, on_quit_gui=quit_called.set)
        ctrl._hwnd = 0

        def _capture_balloon(title: str, msg: str, *, error: bool = False) -> None:
            balloons.append((title, msg, error))
            balloon_seen.set()

        ctrl._queue_balloon = _capture_balloon  # type: ignore[method-assign]
        ctrl.refresh_now = lambda: None  # type: ignore[method-assign]

        snap = tray.TraySnapshot(True, "ws", str(self.ws), 2, 2, False, False, False, False, "running")
        with mock.patch.object(ctrl, "_stop_poll_thread") as stop_poll_mock:
            ctrl._dispatch_command(tray.IDM_QUIT_STOP, snap)
            self.assertTrue(balloon_seen.wait(timeout=3.0), "Expected error balloon from failed quit-stop")
            # Wait for the worker thread to release _action_lock before asserting negative side effects
            acquired = ctrl._action_lock.acquire(timeout=3.0)
            try:
                self.assertTrue(acquired)
            finally:
                if acquired:
                    ctrl._action_lock.release()
            self.assertTrue(any(error and "refresher refused stop" in msg for _t, msg, error in balloons), balloons)
            self.assertFalse(quit_called.is_set(), "on_quit_gui must not be called when stop_daemons fails")
            stop_poll_mock.assert_not_called()

    def test_transcript_feed_open_reg_file_nofollow_rejects_directory_and_inode_mismatch(self) -> None:
        reg_file = self.ws / "sample.txt"
        reg_file.write_bytes(b"hello-transcript")
        with transcript_feed._open_reg_file_nofollow(reg_file) as fh:
            self.assertIsNotNone(fh)
            self.assertEqual(fh.read(), b"hello-transcript")

        self.assertIsNone(transcript_feed._open_reg_file_nofollow(self.ws))

        st = os.stat(reg_file)
        if st.st_dev and st.st_ino:
            bad_stat = types.SimpleNamespace(st_dev=st.st_dev, st_ino=st.st_ino + 1)
            self.assertIsNone(transcript_feed._open_reg_file_nofollow(reg_file, expected_stat=bad_stat))  # type: ignore[arg-type]

        sym_file = self.ws / "sample_sym.txt"
        if _create_fake_symlink(sym_file, reg_file):
            self.assertIsNone(transcript_feed._open_reg_file_nofollow(sym_file))

    def test_get_doctor_singleflight_skips_caching_after_invalidation(self) -> None:
        svc = FleetService(self.cfg_path)
        self.addCleanup(svc.shutdown)
        calls = 0
        count_lock = threading.Lock()
        first_started = threading.Event()
        release_first = threading.Event()

        def _fake_doctor(*_args: object, **_kwargs: object) -> dict[str, object]:
            nonlocal calls
            with count_lock:
                calls += 1
                num = calls
            if num == 1:
                first_started.set()
                release_first.wait(timeout=5.0)
            return {"ok": True, "call": num, "checks": [], "summary": {"ok": 0, "warn": 0, "err": 0}}

        out1: list[dict[str, object]] = []
        with mock.patch.object(service_mod, "collect_doctor_report", side_effect=_fake_doctor):
            t1 = threading.Thread(target=lambda: out1.append(svc.get_doctor()), daemon=True)
            t1.start()
            self.assertTrue(first_started.wait(timeout=3.0))
            svc._invalidate_doctor_cache()
            release_first.set()
            t1.join(timeout=3.0)
            self.assertFalse(t1.is_alive())
            self.assertEqual(out1[0]["call"], 1)

            r2 = svc.get_doctor()
        self.assertEqual(r2["call"], 2)
        self.assertEqual(calls, 2)

    def test_extended_daemon_status_surfaces_corrupt_core_record(self) -> None:
        ddir = self.cfg.paths.daemons_dir
        ddir.mkdir(parents=True, exist_ok=True)
        (ddir / "refresher.json").write_text("{invalid json", encoding="utf-8")

        ext = extended_daemon_status(self.cfg)
        self.assertIn("refresher", ext["error_summary"])

    def test_profile_refresh_singleflight_does_not_join_pricing_only_flight(self) -> None:
        svc = FleetService(self.cfg_path)
        self.addCleanup(svc.shutdown)
        pricing_started = threading.Event()
        release_pricing = threading.Event()
        fetch_calls = 0

        def _slow_pricing(*_args: object, **_kwargs: object) -> dict[str, object]:
            pricing_started.set()
            release_pricing.wait(timeout=5.0)
            return {}

        def _fake_fetch(*_args: object, **_kwargs: object) -> dict[str, object]:
            nonlocal fetch_calls
            fetch_calls += 1
            return {"status": "ok", "handle": "testuser", "earned_points": 42}

        waiter_res: list[dict[str, object]] = []
        with (
            mock.patch.object(service_mod, "resolve_points_for_problems", side_effect=_slow_pricing),
            mock.patch.object(service_mod, "fetch_external_profile", side_effect=_fake_fetch),
        ):
            first = svc._run_profile_refresh_singleflight(
                self.cfg,
                ["prob_1"],
                fetch_profile=False,
                wait=False,
            )
            self.assertTrue(first["in_flight"])
            self.assertTrue(pricing_started.wait(timeout=3.0))

            t_wait = threading.Thread(
                target=lambda: waiter_res.append(
                    svc._run_profile_refresh_singleflight(
                        self.cfg,
                        [],
                        fetch_profile=True,
                        wait=True,
                        timeout_sec=5.0,
                    )
                ),
                daemon=True,
            )
            t_wait.start()
            time.sleep(0.05)
            self.assertTrue(t_wait.is_alive(), "wait=True fetch_profile=True must wait for pricing-only flight")
            release_pricing.set()
            t_wait.join(timeout=5.0)
            self.assertFalse(t_wait.is_alive())

        self.assertEqual(fetch_calls, 1)
        self.assertIsInstance(waiter_res[0].get("profile"), dict)
        self.assertEqual(waiter_res[0]["profile"]["earned_points"], 42)

    def test_sanitize_error_fields_nested_and_profile_archive_monotonic_and_acl_fail_closed(self) -> None:
        raw_payload = {
            "ok": True,
            "warnings": ["Authorization: Bearer supersecret123"],
            "errors": [{"message": "https://tok:pass@example.com/x"}],
        }
        snapshot_before = json.loads(json.dumps(raw_payload))
        cleaned = gui_server._sanitize_error_fields(raw_payload)
        self.assertEqual(raw_payload, snapshot_before, "_sanitize_error_fields must not mutate input dict")
        self.assertNotIn("supersecret123", cleaned["warnings"][0])
        self.assertNotIn("pass@", cleaned["errors"][0]["message"])

        win_tmp = Path(self._tmp.name) / "shared_win_tmp"
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.dict(os.environ, {"LOCALAPPDATA": "", "TEMP": str(win_tmp), "TMP": str(win_tmp)}, clear=False),
            mock.patch.object(gui_server, "_apply_win_private_acl", return_value=False),
        ):
            self.assertIsNone(gui_server._ensure_private_instance_dir())

        self.cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        snap_p = self.cfg.paths.profile_snapshot_file
        snap_p.write_text(
            json.dumps(
                {
                    "handle": "testuser",
                    "fetched_epoch": time.time() - 5.0,
                    "status": "ok",
                    "earned_points": 200,
                    "known_credited_ids": ["p_old"],
                    "archived_credited_count": 7,
                }
            ),
            encoding="utf-8",
        )
        prof_ok = (
            "<p>Board position #5 of 100</p>"
            "<dl class='pt-figs'>"
            "<div><dt>Points</dt><dd><b>210</b></dd></div>"
            "<div><dt>Lean proofs</dt><dd><b>10</b></dd></div>"
            "</dl>"
        )
        proofs_ok = "<div class='history-row'><a href='/p/p_new'>p_new</a></div>"
        profile_sync.clear_profile_backoff(self.cfg, "testuser")
        with mock.patch.object(
            profile_sync,
            "http_get_text",
            side_effect=lambda u, **_k: (200, proofs_ok) if "?tab=proofs" in u else (200, prof_ok),
        ):
            res = profile_sync.fetch_external_profile(self.cfg)
        self.assertEqual(res["archived_credited_count"], 7)
        on_disk = json.loads(snap_p.read_text(encoding="utf-8"))
        self.assertEqual(on_disk["archived_credited_count"], 7)

    @unittest.skipUnless(sys.platform == "win32", "Win32TrayController is defined on Windows")
    def test_win32_tray_quit_stop_daemons_exception_runs_fallbacks_and_surfaces_worker_errors(self) -> None:
        svc = mock.Mock()
        svc.load_config.return_value = self.cfg
        svc.stop_daemons.side_effect = RuntimeError("daemon rpc exploded")
        svc.stop_pool.return_value = {
            "ok": False,
            "workers": [{"worker": "a", "status": "error", "error": "worker-a refused"}],
        }
        svc.stop_overseers.return_value = {"ok": True}
        quit_called = threading.Event()
        balloon_seen = threading.Event()
        balloons: list[tuple[str, str, bool]] = []

        ctrl = tray.Win32TrayController(svc, on_open_ui=lambda: None, on_quit_gui=quit_called.set)
        ctrl._hwnd = 0

        def _capture_balloon(title: str, msg: str, *, error: bool = False) -> None:
            balloons.append((title, msg, error))
            balloon_seen.set()

        ctrl._queue_balloon = _capture_balloon  # type: ignore[method-assign]
        ctrl.refresh_now = lambda: None  # type: ignore[method-assign]

        snap = tray.TraySnapshot(
            True, "ws", str(self.ws), 2, 2, False, False, False, False, "running",
            pool_running_count=1, overseer_running_count=1,
        )
        ctrl._safe_snapshot = lambda: snap  # type: ignore[method-assign]
        with mock.patch.object(ctrl, "_stop_poll_thread") as stop_poll_mock:
            ctrl._dispatch_command(tray.IDM_QUIT_STOP, snap)
            self.assertTrue(balloon_seen.wait(timeout=3.0), "Expected error balloon after stop_daemons failure")
            acquired = ctrl._action_lock.acquire(timeout=3.0)
            self.assertTrue(acquired)
            ctrl._action_lock.release()
        svc.stop_pool.assert_called_once()
        svc.stop_overseers.assert_called_once()
        self.assertFalse(quit_called.is_set())
        stop_poll_mock.assert_not_called()
        combined = " | ".join(msg for _t, msg, err in balloons if err)
        self.assertIn("daemon rpc exploded", combined)

    def test_claude_session_model_detection_skips_synthetic(self) -> None:
        from lts_fleet.harnesses import dispatch as dispatch_mod
        from lts_fleet import transcript_feed

        sess_file = Path(self._tmp.name) / "claude_sess.jsonl"
        sess_file.write_text(
            "\n".join(
                [
                    json.dumps({"message": {"model": "claude-opus-5-6"}, "effort": "xhigh"}),
                    json.dumps({"message": {"model": "<synthetic>"}}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        dispatch_mod._CLAUDE_SESSION_META_CACHE.clear()
        with mock.patch.dict(os.environ, {"LTS_FLEET_NO_EXTERNAL_SESSION_PROBE": "0"}, clear=False):
            with mock.patch.object(
                transcript_feed,
                "_match_claude_session",
                return_value=(("claude_jsonl", sess_file), {}),
            ):
                cm, ce = dispatch_mod._detect_claude_session_model_effort(self.cfg, role="solver", worker="m")
        self.assertEqual(cm, "claude-opus-5-6")
        self.assertEqual(ce, "xhigh")

    def test_resolve_claude_desktop_binary_picks_highest_semver(self) -> None:
        from lts_fleet.harnesses import registry as reg_mod

        fake_local = Path(self._tmp.name) / "LocalAppData"
        bins = []
        for ver in ("2.1.99", "2.1.321", "2.1.358"):
            b = fake_local / "Claude-Data" / "pkg" / "claude-code" / ver / "hash" / "claude.exe"
            b.parent.mkdir(parents=True, exist_ok=True)
            b.write_bytes(b"stub")
            bins.append(b)
        with mock.patch.object(reg_mod.sys, "platform", "win32"):
            with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(fake_local)}, clear=False):
                picked = reg_mod._resolve_claude_desktop_binary(refresh=True)
        self.assertEqual(picked, str(bins[2]))

    def test_gui_server_keep_alive_outlasts_poll_interval(self) -> None:
        from lts_fleet.gui_server import create_gui_server

        srv = create_gui_server(config_path=self.cfg_path, port=0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("GET", "/api/health")
            r1 = conn.getresponse()
            r1.read()
            self.assertEqual(r1.status, 200)
            self.assertEqual(r1.getheader("Keep-Alive"), "timeout=25, max=100")
            # Exceed old 5.0s cliff matching POLL_BACKOFF_MS[0]
            time.sleep(5.15)
            conn.request("GET", "/api/health")
            r2 = conn.getresponse()
            r2.read()
            self.assertEqual(r2.status, 200)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
