from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

if sys.version_info >= (3, 11):
    import tomllib
else:
    tomllib = None

from lts_fleet import hygiene
from lts_fleet.config import FleetConfig, open_atomic_append_log
from lts_fleet.harnesses import codex_home as ch
from lts_fleet.harnesses import dispatch


def _make_cfg(ws: Path) -> FleetConfig:
    ws.mkdir(parents=True, exist_ok=True)
    cfg_data = {
        "schema_version": 2,
        "workspace_root": str(ws),
        "github_handle": "tester",
        "pools": [
            {
                "name": "default",
                "harness": "codex",
                "model": "default",
                "effort": "high",
                "workers": 2,
                "worker_names": ["a", "b"],
                "tier": "any",
            }
        ],
    }
    cfg_path = ws / "fleet.config.json"
    cfg_path.write_text(json.dumps(cfg_data, indent=2), encoding="utf-8")
    return FleetConfig.load(explicit_path=cfg_path, allow_corrupt=True)


class TestCodexHomeAndLogRotation(unittest.TestCase):
    def test_prepare_fleet_codex_home_strips_bloat_and_syncs_auth_safely(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "ws"
            src = root / "global_codex"
            src.mkdir(parents=True)
            cfg = _make_cfg(ws)

            # Seed global CODEX_HOME with auth, small cache, giant sqlite, and bloated config
            (src / "auth.json").write_text('{"account":"acct1","token":"t1"}', encoding="utf-8")
            (src / "models_cache.json").write_text('{"models":[]}', encoding="utf-8")
            (src / "logs_2.sqlite").write_bytes(b"SQLITE" * 100)
            (src / "sessions").mkdir()
            (src / "sessions" / "old.jsonl").write_text("{}\n", encoding="utf-8")
            (src / "config.toml").write_text(
                "\n".join(
                    [
                        'model = "test-model"',
                        'model_reasoning_effort = "high"',
                        'personality = "pragmatic"',
                        'notify = ["some-notifier"]',
                        "",
                        "[features]",
                        "prefer_mxc = true",
                        "js_repl = true",
                        "browser_use = true",
                        "",
                        "[model_providers.custom_proxy]",
                        'base_url = "http://127.0.0.1:9999/v1"',
                        "",
                        "[mcp_servers.node_repl]",
                        'command = "node_repl.exe"',
                        "",
                        "[mcp_servers.extra_global]",
                        'command = "node.exe"',
                        "",
                        "[plugins.demo_plugin]",
                        "enabled = true",
                        "",
                        "[desktop]",
                        'mode = "full"',
                        "",
                        "[otel]",
                        'environment = "local"',
                        "",
                        "[[hooks.PreToolUse]]",
                        'matcher = "^Bash$"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            target = ch.prepare_fleet_codex_home(cfg, source_home=src)
            self.assertEqual(target, ws.resolve() / ".codex_fleet")
            self.assertTrue((target / "auth.json").is_file())
            self.assertTrue((target / "models_cache.json").is_file())
            self.assertFalse((target / "logs_2.sqlite").exists())
            self.assertFalse((target / "sessions").exists())

            toml_txt = (target / "config.toml").read_text(encoding="utf-8")
            if tomllib is not None:
                parsed = tomllib.loads(toml_txt)
                self.assertEqual(parsed["model"], "test-model")
                self.assertEqual(parsed["features"]["prefer_mxc"], True)
                self.assertEqual(parsed["features"]["js_repl"], False)
                self.assertNotIn("browser_use", parsed["features"])
                self.assertIn("custom_proxy", parsed["model_providers"])
                self.assertEqual(list(parsed["mcp_servers"].keys()), ["lefttosolve-fleet"])
                self.assertNotIn("hooks", parsed)
                self.assertNotIn("plugins", parsed)
                self.assertNotIn("desktop", parsed)
                self.assertNotIn("otel", parsed)
                self.assertNotIn("notify", parsed)
                mcp_cmd = str(parsed["mcp_servers"]["lefttosolve-fleet"]["command"])
                self.assertFalse(mcp_cmd.lower().endswith((".cmd", ".bat")))
                self.assertIn(str(ws.resolve()), parsed["projects"])
                self.assertIn(str(cfg.paths.worker_base("a")), parsed["projects"])

            # In-place OAuth refresh inside .codex_fleet is preserved while global auth.json is unchanged
            (target / "auth.json").write_text('{"account":"acct1","token":"refreshed"}', encoding="utf-8")
            ch.sync_codex_auth_files(cfg, source_home=src, target_home=target)
            self.assertIn("refreshed", (target / "auth.json").read_text(encoding="utf-8"))

            # Switching account in global auth.json propagates cleanly into .codex_fleet
            (src / "auth.json").write_text('{"account":"acct2","token":"t2"}', encoding="utf-8")
            self.assertTrue(ch.codex_global_auth_changed(cfg, source_home=src, target_home=target)[0])
            ch.sync_codex_auth_files(cfg, source_home=src, target_home=target)
            self.assertIn("acct2", (target / "auth.json").read_text(encoding="utf-8"))
            self.assertFalse(ch.codex_global_auth_changed(cfg, source_home=src, target_home=target)[0])

    def test_codex_global_auth_changed_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            src = Path(td) / "global_codex"
            target = Path(td) / "fleet_codex"
            src.mkdir()
            target.mkdir()
            cfg = _make_cfg(ws)
            self.assertEqual(ch.codex_global_auth_changed(cfg, source_home=src, target_home=target), (False, ""))
            (src / "auth.json").write_text('{"account":"acct1","token":"t1"}', encoding="utf-8")
            changed, sha = ch.codex_global_auth_changed(cfg, source_home=src, target_home=target)
            self.assertTrue(changed)
            self.assertEqual(len(sha), 64)
            ch.sync_codex_auth_files(cfg, source_home=src, target_home=target)
            self.assertEqual(ch.codex_global_auth_changed(cfg, source_home=src, target_home=target), (False, sha))
            (src / "auth.json").write_text('{"account":"acct2","token":"t2"}', encoding="utf-8")
            changed2, sha2 = ch.codex_global_auth_changed(cfg, source_home=src, target_home=target)
            self.assertTrue(changed2)
            self.assertNotEqual(sha, sha2)

    def test_bundles_set_lean_codex_home_and_ephemeral_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            cfg = _make_cfg(ws)
            with (
                mock.patch.object(dispatch, "_resolve_cli_binary", return_value="codex"),
                mock.patch.object(dispatch, "_resolve_win_cmd_wrapper", side_effect=lambda b: [b]),
                mock.patch.object(
                    dispatch,
                    "_codex_supported_exec_flags",
                    return_value=frozenset({"--trust", "--ephemeral", "--no-read-memories"}),
                ),
            ):
                wb = dispatch.build_worker_launch_bundle(cfg, "a")
                ob = dispatch.build_overseer_launch_bundle(cfg, "codex")
            self.assertEqual(wb["env"]["CODEX_HOME"], str(ws.resolve() / ".codex_fleet"))
            self.assertEqual(ob["env"]["CODEX_HOME"], str(ws.resolve() / ".codex_fleet"))
            self.assertIn("--ephemeral", wb["command"])
            self.assertIn("--no-read-memories", wb["command"])
            self.assertIn("--ephemeral", ob["command"])
            self.assertIn("--no-read-memories", ob["command"])

    def test_atomic_append_log_and_live_rotation_preserve_header_without_null_holes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "pool_default_a.log"
            seed = (
                "=== lts-fleet pool start @ 2026-12-30T18:00:00Z ===\n"
                "model: gpt-5.4\n"
                "reasoning effort: high\n"
                + ("A" * 120 + "\n") * 200
            )
            lp.write_text(seed, encoding="utf-8")

            ready_flag = Path(td) / "ready"
            go_flag = Path(td) / "go"
            with open_atomic_append_log(lp) as fh:
                proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-c",
                        (
                            "import pathlib, sys, time\n"
                            "ready, go = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])\n"
                            "for i in range(3):\n"
                            "    print(f'STREAM_{i} ' + ('B'*200), flush=True)\n"
                            "ready.write_text('ok', encoding='utf-8')\n"
                            "dl = time.monotonic() + 5.0\n"
                            "while not go.exists() and time.monotonic() < dl:\n"
                            "    time.sleep(0.01)\n"
                            "for i in range(3, 6):\n"
                            "    print(f'STREAM_{i} ' + ('B'*200), flush=True)\n"
                        ),
                        str(ready_flag),
                        str(go_flag),
                    ],
                    stdout=fh,
                    stderr=subprocess.STDOUT,
                )
            ready_dl = time.monotonic() + 5.0
            while not ready_flag.exists() and time.monotonic() < ready_dl:
                time.sleep(0.01)
            self.assertTrue(ready_flag.exists())
            rotated = hygiene._rotate_live_log_file(
                lp,
                max_bytes=4096,
                backups=2,
                preserve_session_tail=True,
            )
            go_flag.write_text("go", encoding="utf-8")
            proc.wait(timeout=5)
            self.assertTrue(rotated)
            backup = lp.with_name(lp.name + ".1")
            self.assertTrue(backup.is_file())
            self.assertLessEqual(backup.stat().st_size, 4096 + 4096)

            raw = lp.read_bytes()
            self.assertNotIn(b"\x00", raw)
            text = raw.decode("utf-8", errors="replace")
            self.assertIn("model: gpt-5.4", text)
            self.assertIn("reasoning effort: high", text)
            self.assertIn("lts-fleet live log rotated", text)
            self.assertIn("STREAM_5", text)

    def test_rotate_daemon_logs_skips_legacy_windows_live_owner_and_rotates_safe_owner(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            cfg = _make_cfg(ws)
            cfg.paths.daemon_logs_dir.mkdir(parents=True, exist_ok=True)
            cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
            lp = cfg.paths.daemon_logs_dir / "pool_default_a.log"
            lp.write_bytes(b"line\n" * 4000)

            rec = {
                "pid": os.getpid(),
                "boot_id": "boot-test-1",
                "proc_start": "start-test-1",
                "log_path": str(lp),
            }
            rec_path = cfg.paths.daemons_dir / "pool_default_a.json"
            rec_path.write_text(json.dumps(rec), encoding="utf-8")

            with (
                mock.patch.object(sys, "platform", "win32"),
                mock.patch.object(hygiene, "host_boot_id", return_value="boot-test-1"),
                mock.patch.object(hygiene, "pid_is_alive", return_value=True),
                mock.patch.object(hygiene, "process_start_id", return_value="start-test-1"),
                mock.patch.object(hygiene, "file_lock", side_effect=lambda *a, **kw: contextlib.nullcontext(True)),
            ):
                self.assertEqual(hygiene._rotate_daemon_logs_if_needed(cfg, max_bytes=2048), [])

            rec["log_append_safe"] = True
            rec_path.write_text(json.dumps(rec), encoding="utf-8")
            with (
                mock.patch.object(sys, "platform", "win32"),
                mock.patch.object(hygiene, "host_boot_id", return_value="boot-test-1"),
                mock.patch.object(hygiene, "pid_is_alive", return_value=True),
                mock.patch.object(hygiene, "process_start_id", return_value="start-test-1"),
                mock.patch.object(hygiene, "file_lock", side_effect=lambda *a, **kw: contextlib.nullcontext(True)),
            ):
                self.assertEqual(
                    hygiene._rotate_daemon_logs_if_needed(cfg, max_bytes=2048),
                    ["pool_default_a.log"],
                )


if __name__ == "__main__":
    unittest.main()
