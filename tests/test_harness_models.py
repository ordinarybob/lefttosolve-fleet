"""Unit tests for local harness model discovery, effort flags, and automatic pool turnover."""
from __future__ import annotations

import http.client
import json
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from lts_fleet.config import VALID_POOL_EFFORTS, FleetConfig
from lts_fleet.gui_server import create_gui_server
from lts_fleet.harnesses import dispatch
from lts_fleet.harnesses.models import (
    clear_harness_models_cache,
    discover_claude_models,
    discover_codex_models,
    discover_harness_models,
    resolve_model_efforts,
)
from lts_fleet.service import FleetService

REPO_ROOT = Path(__file__).resolve().parent.parent


class HarnessModelsAndTurnoverTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        clear_harness_models_cache()

    def tearDown(self) -> None:
        clear_harness_models_cache()
        self._tmp.cleanup()

    def _make_cfg(self, pools: list[dict] | None = None) -> FleetConfig:
        ws = self.root / "ws"
        ws.mkdir(parents=True, exist_ok=True)
        cfg_path = ws / "fleet.config.json"
        cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "demo-user",
                "aggressiveness": "balanced",
                "pools": pools
                or [
                    {
                        "name": "codex",
                        "harness": "codex",
                        "model": "default",
                        "effort": "default",
                        "workers": 2,
                        "worker_names": ["a", "b"],
                    },
                    {
                        "name": "claude-code",
                        "harness": "claude-code",
                        "model": "default",
                        "effort": "default",
                        "workers": 2,
                        "worker_names": ["c", "d"],
                    },
                ],
            },
            cfg_path,
        )
        cfg.save()
        return cfg

    def test_discover_claude_models_catalog_published_and_fallback(self) -> None:
        home = self.root / "home_claude"
        cat_dir = home / ".claude" / "cache" / "model-catalog"
        cat_dir.mkdir(parents=True)
        (home / ".claude" / "settings.json").write_text(json.dumps({"effortLevel": "high"}), encoding="utf-8")
        (cat_dir / "acct-cc.badges.json").write_text(
            json.dumps({"catalog": {"config": {"models": []}}}), encoding="utf-8"
        )
        (cat_dir / "acct-cc.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "catalog": {
                        "config": {
                            "models": [
                                {
                                    "id": "claude-opus-5-6",
                                    "name": "Opus 5.6",
                                    "section": "main",
                                    "thinking": {
                                        "effort_options": [
                                            {"id": "low"},
                                            {"id": "medium"},
                                            {"id": "high"},
                                            {"id": "xhigh"},
                                            {"id": "max"},
                                        ]
                                    },
                                },
                                {
                                    "id": "claude-haiku-4-5-20251001",
                                    "name": "Haiku 4.5",
                                    "section": "overflow",
                                    "thinking": {"effort_options": []},
                                },
                                {
                                    "id": "claude-old-deprecated",
                                    "name": "Old",
                                    "section": "deprecated",
                                    "thinking": {"effort_options": [{"id": "low"}]},
                                },
                            ]
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        (cat_dir / "published-123.json").write_text(
            json.dumps(
                {
                    "document": {
                        "surfaces": {
                            "cc": {
                                "model_selector_state": [
                                    {
                                        "model": "claude-opus-5-6",
                                        "thinking": {"effort": "medium"},
                                        "thinking_by_model": [
                                            {"id": "claude-opus-5-6", "thinking": {"effort": "xhigh"}},
                                        ],
                                    }
                                ]
                            }
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        (cat_dir / "published-floor.json").write_text("not json", encoding="utf-8")

        res = discover_claude_models(home=home)
        self.assertEqual(res["harness"], "claude-code")
        self.assertTrue(res["source"].startswith("model-catalog:acct-cc.json"))
        self.assertEqual(res["default_model"], "claude-opus-5-6")
        self.assertEqual(res["default_effort"], "high")
        ids = [m["id"] for m in res["models"]]
        self.assertEqual(ids, ["claude-opus-5-6", "claude-haiku-4-5-20251001"])
        self.assertTrue(res["models"][0]["is_default"])
        self.assertEqual(res["models"][0]["efforts"], ["low", "medium", "high", "xhigh", "max"])
        self.assertEqual(res["models"][0]["default_effort"], "xhigh")
        self.assertEqual(res["models"][1]["efforts"], [])
        self.assertEqual(res["models"][1]["section"], "overflow")

        # Fallback to ~/.claude.json when model-catalog is absent
        home2 = self.root / "home_claude_fb"
        home2.mkdir(parents=True)
        (home2 / ".claude.json").write_text(
            json.dumps({"additionalModelCostsCache": {"claude-opus-5-5": {}, "claude-sonnet-5-6": {}}}),
            encoding="utf-8",
        )
        fb = discover_claude_models(home=home2)
        self.assertEqual(fb["source"], "claude.json:additionalModelCostsCache")
        self.assertEqual({m["id"] for m in fb["models"]}, {"claude-opus-5-5", "claude-sonnet-5-6"})

        # Corrupt JSON safely yields empty catalog
        home3 = self.root / "home_claude_bad"
        bad_dir = home3 / ".claude" / "cache" / "model-catalog"
        bad_dir.mkdir(parents=True)
        (bad_dir / "broken-cc.json").write_text("{corrupt", encoding="utf-8")
        bad = discover_claude_models(home=home3)
        self.assertEqual(bad["models"], [])
        self.assertEqual(bad["source"], "none")

    def test_discover_claude_models_ignores_symlink_cache(self) -> None:
        home = self.root / "home_sym"
        cat_dir = home / ".claude" / "cache" / "model-catalog"
        cat_dir.mkdir(parents=True)
        target = self.root / "secret_cc.json"
        target.write_text(
            json.dumps({"catalog": {"config": {"models": [{"id": "claude-opus-5-6", "name": "Opus"}]}}}),
            encoding="utf-8",
        )
        link = cat_dir / "linked-cc.json"
        try:
            os.symlink(target, link)
        except OSError:
            self.skipTest("symlinks unavailable on this host")
        res = discover_claude_models(home=home)
        self.assertEqual(res["models"], [])

    def test_discover_codex_models_filters_sorts_and_reads_toml(self) -> None:
        home = self.root / "home_codex"
        codex_dir = home / ".codex"
        codex_dir.mkdir(parents=True)
        (codex_dir / "config.toml").write_text(
            'model = "gpt-6.3-astra"\nmodel_reasoning_effort = "ultra"\n\n[projects]\nmodel = "ignored"\n',
            encoding="utf-8",
        )
        (codex_dir / "models_cache.json").write_text(
            json.dumps(
                {
                    "models": [
                        {
                            "slug": "gpt-6.2-sol",
                            "display_name": "GPT-6.2-Sol",
                            "visibility": "list",
                            "priority": 2,
                            "default_reasoning_level": "medium",
                            "supported_reasoning_levels": [{"effort": "low"}, {"effort": "high"}],
                        },
                        {
                            "slug": "hidden-model",
                            "display_name": "Hidden",
                            "visibility": "hide",
                            "priority": 0,
                            "supported_reasoning_levels": [{"effort": "low"}],
                        },
                        {
                            "slug": "gpt-6.3-astra",
                            "display_name": "GPT-6.3-Astra",
                            "visibility": "list",
                            "priority": 1,
                            "default_reasoning_level": "medium",
                            "supported_reasoning_levels": [
                                {"effort": "low"},
                                {"effort": "medium"},
                                {"effort": "high"},
                                {"effort": "xhigh"},
                                {"effort": "max"},
                                {"effort": "ultra"},
                                {"effort": "persistent"},
                            ],
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        res = discover_codex_models(home=home)
        self.assertEqual(res["default_model"], "gpt-6.3-astra")
        self.assertEqual(res["default_effort"], "ultra")
        self.assertEqual([m["id"] for m in res["models"]], ["gpt-6.3-astra", "gpt-6.2-sol"])
        self.assertTrue(res["models"][0]["is_default"])
        self.assertIn("ultra", res["models"][0]["efforts"])
        self.assertIn("persistent", res["models"][0]["efforts"])
        self.assertEqual(
            res["supported_efforts"],
            ["low", "medium", "high", "xhigh", "max", "ultra", "persistent"],
        )

        # resolve_model_efforts returns exact [] when model has no efforts
        cat = discover_harness_models(home=home)
        self.assertEqual(resolve_model_efforts("codex", "gpt-6.2-sol", cat), ["low", "high"])
        self.assertEqual(resolve_model_efforts("antigravity", "default", cat), [])

    def test_valid_pool_efforts_and_cli_flags_verbatim(self) -> None:
        self.assertIn("ultra", VALID_POOL_EFFORTS)
        self.assertIn("persistent", VALID_POOL_EFFORTS)
        cfg = self._make_cfg()

        # Claude passes xhigh and max verbatim when supported; clamps ultra/persistent -> max
        with (
            mock.patch.object(dispatch, "_claude_supported_flags", return_value=frozenset()),
            mock.patch.object(
                dispatch,
                "_claude_supported_efforts",
                return_value=frozenset({"low", "medium", "high", "xhigh", "max"}),
            ),
        ):
            for eff, expected in [
                ("xhigh", "xhigh"),
                ("max", "max"),
                ("ultra", "max"),
                ("persistent", "max"),
            ]:
                cmd = dispatch._build_cli_command(
                    cfg,
                    harness="claude-code",
                    model="claude-opus-5-6",
                    effort=eff,
                    workdir=cfg.paths.worker_base("c"),
                    bootstrap_instruction="go",
                    resolved_bin="claude",
                )
                self.assertEqual(cmd[cmd.index("--effort") + 1], expected, eff)

        # Claude clamps xhigh -> max only when help explicitly omits xhigh
        with (
            mock.patch.object(dispatch, "_claude_supported_flags", return_value=frozenset()),
            mock.patch.object(
                dispatch,
                "_claude_supported_efforts",
                return_value=frozenset({"low", "medium", "high", "max"}),
            ),
        ):
            cmd = dispatch._build_cli_command(
                cfg,
                harness="claude-code",
                model="claude-opus-5-6",
                effort="xhigh",
                workdir=cfg.paths.worker_base("c"),
                bootstrap_instruction="go",
                resolved_bin="claude",
            )
            self.assertEqual(cmd[cmd.index("--effort") + 1], "max")

        # Codex passes max, ultra, persistent verbatim
        with mock.patch.object(dispatch, "_codex_supported_exec_flags", return_value=frozenset()):
            for eff in ("max", "ultra", "persistent"):
                cmd = dispatch._build_cli_command(
                    cfg,
                    harness="codex",
                    model="gpt-6.3-astra",
                    effort=eff,
                    workdir=cfg.paths.worker_base("a"),
                    bootstrap_instruction="go",
                    resolved_bin="codex",
                )
                self.assertIn(f"model_reasoning_effort={eff}", cmd)

    def test_configure_pool_turns_over_only_target_running_pool_and_overseer(self) -> None:
        cfg = self._make_cfg()
        svc = FleetService(cfg.config_path)

        fake_rt = {
            "running_workers": 2,
            "pools": [
                {"name": "codex", "harness": "codex", "running_count": 0},
                {"name": "claude-code", "harness": "claude-code", "running_count": 2},
            ],
        }
        fake_ov = {
            "running_overseers": 1,
            "overseers": [{"harness": "claude-code", "running": True}],
            "stray_records": [],
        }
        fake_catalog = {
            "claude-code": {
                "harness": "claude-code",
                "effort_supported": True,
                "supported_efforts": ["low", "medium", "high", "xhigh", "max"],
                "models": [
                    {"id": "claude-opus-5-6", "label": "Opus 5.6", "efforts": ["low", "medium", "high", "xhigh", "max"]},
                    {"id": "claude-haiku-4-5-20251001", "label": "Haiku 4.5", "efforts": []},
                ],
            },
            "codex": {
                "harness": "codex",
                "effort_supported": True,
                "supported_efforts": ["low", "medium", "high", "xhigh", "max", "ultra", "persistent"],
                "models": [],
            },
        }
        with (
            mock.patch("lts_fleet.service.pool_runtime_status", return_value=fake_rt),
            mock.patch("lts_fleet.service.overseer_runtime_status", return_value=fake_ov),
            mock.patch("lts_fleet.service.discover_harness_models", return_value=fake_catalog),
            mock.patch("lts_fleet.service.stop_pool_workers", return_value={"ok": True}) as m_stop,
            mock.patch("lts_fleet.service.start_pool_workers", return_value={"ok": True}) as m_start,
            mock.patch("lts_fleet.service.stop_harness_overseer", return_value={"ok": True}) as m_ov_stop,
            mock.patch("lts_fleet.service.start_harness_overseer", return_value={"ok": True}) as m_ov_start,
        ):
            res = svc.configure_pool("claude-code", model="claude-opus-5-6", effort="xhigh", apply=True)
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["changed"])
            self.assertTrue(res["restarted"])
            self.assertEqual(res["overseers_restarted"], ["claude-code"])
            m_stop.assert_called_once()
            self.assertEqual(m_stop.call_args.args[1], "claude-code")
            m_start.assert_called_once()
            self.assertEqual(m_start.call_args.args[1], "claude-code")
            m_ov_stop.assert_called_once()
            m_ov_start.assert_called_once()

            # Sibling pool untouched
            reloaded = FleetConfig.load(cfg.config_path)
            by_name = {p["name"]: p for p in reloaded.pools}
            self.assertEqual(by_name["codex"]["model"], "default")
            self.assertEqual(by_name["codex"]["effort"], "default")
            self.assertEqual(by_name["claude-code"]["model"], "claude-opus-5-6")
            self.assertEqual(by_name["claude-code"]["effort"], "xhigh")

            # Switching to a model without effort support resets effort -> default
            res_h = svc.configure_pool("claude-code", model="claude-haiku-4-5-20251001", apply=True)
            self.assertTrue(res_h["ok"])
            self.assertEqual(res_h["effort"], "default")

            # Stopped pool is saved without starting workers
            m_stop.reset_mock()
            m_start.reset_mock()
            res_stopped = svc.configure_pool("codex", model="gpt-6.3-astra", effort="ultra", apply=True)
            self.assertTrue(res_stopped["ok"])
            self.assertFalse(res_stopped["restarted"])
            self.assertEqual(res_stopped["restart_skipped_reason"], "pool_stopped")
            m_stop.assert_not_called()
            m_start.assert_not_called()

            # Paused fleet skips restart even for running pool
            cfg.paths.paused_flag.parent.mkdir(parents=True, exist_ok=True)
            cfg.paths.paused_flag.write_text("paused\n", encoding="utf-8")
            m_stop.reset_mock()
            m_start.reset_mock()
            res_paused = svc.configure_pool("claude-code", model="claude-opus-5-6", effort="high", apply=True)
            self.assertTrue(res_paused["ok"])
            self.assertFalse(res_paused["restarted"])
            self.assertEqual(res_paused["restart_skipped_reason"], "paused")
            m_stop.assert_not_called()
            m_start.assert_not_called()

    def test_http_endpoints_and_ui_contracts(self) -> None:
        cfg = self._make_cfg()
        srv = create_gui_server(cfg.config_path, host="127.0.0.1", port=0)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(t.join, 5.0)
        self.addCleanup(srv.shutdown)

        tok = srv.auth_token
        headers = {
            "X-LTS-Token": tok,
            "Origin": srv.base_url,
            "Content-Type": "application/json",
            "X-LTS-Workspace": str(cfg.paths.root),
        }

        def req(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
            try:
                raw = json.dumps(body).encode("utf-8") if body is not None else None
                conn.request(method, path, body=raw, headers=headers)
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                return resp.status, data
            finally:
                conn.close()

        st_m, data_m = req("GET", "/api/harnesses/models")
        self.assertEqual(st_m, 200)
        self.assertTrue(data_m["ok"])
        self.assertIn("claude-code", data_m["harnesses"])
        self.assertIn("codex", data_m["harnesses"])

        st_s, data_s = req("GET", "/api/settings")
        self.assertEqual(st_s, 200)
        self.assertIn("harness_models", data_s)

        st_o, data_o = req("GET", "/api/overview")
        self.assertEqual(st_o, 200)
        self.assertIn("harness_models", data_o)

        with (
            mock.patch("lts_fleet.service.stop_pool_workers", return_value={"ok": True}),
            mock.patch("lts_fleet.service.start_pool_workers", return_value={"ok": True}),
        ):
            st_c, data_c = req(
                "POST",
                "/api/pools/configure",
                {"pool": "codex", "model": "gpt-6.3-astra", "effort": "ultra", "apply": True},
            )
            self.assertEqual(st_c, 200, data_c)
            self.assertTrue(data_c["ok"])
            self.assertEqual(data_c["model"], "gpt-6.3-astra")
            self.assertEqual(data_c["effort"], "ultra")

        # JS syntax and contract check
        app_js = REPO_ROOT / "lts_fleet" / "web" / "app.js"
        js_txt = app_js.read_text(encoding="utf-8")
        self.assertIn("js-pool-quick-model", js_txt)
        self.assertIn("js-pool-quick-effort", js_txt)
        self.assertIn("/api/pools/configure", js_txt)
        try:
            chk = subprocess.run(["node", "--check", str(app_js)], capture_output=True, text=True, timeout=15)
            self.assertEqual(chk.returncode, 0, chk.stderr)
        except FileNotFoundError:
            pass

    def test_discover_antigravity_models_parses_cli_output_and_groups_efforts(self) -> None:
        from lts_fleet.harnesses.models import discover_antigravity_models

        home = self.root / "agy_home"
        cli_dir = home / ".gemini" / "antigravity-cli"
        cli_dir.mkdir(parents=True)
        (cli_dir / "settings.json").write_text(
            json.dumps({"model": "gemini-4-neon-xhigh"}),
            encoding="utf-8",
        )
        fake_bin = home / "AppData" / "Local" / "agy" / "bin" / "agy.exe"
        fake_bin.parent.mkdir(parents=True)
        fake_bin.write_bytes(b"stub")

        sample_stdout = "\n".join(
            [
                "gemini-4-neon-high\tGemini Neon (High)",
                "gemini-4-neon-xhigh\tGemini Neon (XHigh)",
                "gemini-4-neon-medium\tGemini Neon (Medium)",
                "gemini-4-neon-low\tGemini Neon (Low)",
                "gemini-4-carbon-low\tGemini Carbon (Low)",
                "gemini-4-carbon-medium\tGemini Carbon (Medium)",
                "gemini-4-carbon-high\tGemini Carbon (High)",
                "gemini-pro-orchestrator-neon\tOrchestrator (Neon)",
                "claude-opus-5-5-low\tClaude Opus 5.5 (Low)",
                "claude-opus-5-5-medium\tClaude Opus 5.5 (Medium)",
                "claude-opus-5-5-high\tClaude Opus 5.5 (High)",
            ]
        )
        fake_ok = mock.Mock(returncode=0, stdout=sample_stdout, stderr="")
        with mock.patch("lts_fleet.harnesses.models.subprocess.run", return_value=fake_ok) as m_run:
            res = discover_antigravity_models(home=home, agy_bin=fake_bin, refresh=True)
            cat = {"antigravity": res}
            self.assertEqual(res["source"], "agy-cli:models")
            self.assertTrue(res["effort_supported"])
            self.assertEqual(res["default_model"], "gemini-4-neon")
            self.assertEqual(res["default_effort"], "xhigh")
            self.assertEqual(
                [m["id"] for m in res["models"]],
                ["gemini-4-neon", "gemini-4-carbon", "gemini-pro-orchestrator-neon", "claude-opus-5-5"],
            )
            self.assertTrue(res["models"][0]["is_default"])
            self.assertEqual(resolve_model_efforts("antigravity", "gemini-4-neon", cat), ["low", "medium", "high", "xhigh"])
            self.assertEqual(resolve_model_efforts("antigravity", "gemini-4-carbon", cat), ["low", "medium", "high"])
            self.assertEqual(resolve_model_efforts("antigravity", "gemini-pro-orchestrator-neon", cat), [])
            self.assertEqual(resolve_model_efforts("antigravity", "claude-opus-5-5", cat), ["low", "medium", "high"])
            self.assertEqual(m_run.call_count, 1)

            # Cached call skips subprocess invocation
            res2 = discover_antigravity_models(home=home, agy_bin=fake_bin, refresh=False)
            self.assertEqual(res2["models"], res["models"])
            self.assertEqual(m_run.call_count, 1)

        # Non-zero exit and missing binary return safe empty catalogs without raising
        fake_fail = mock.Mock(returncode=1, stdout="", stderr="boom")
        with mock.patch("lts_fleet.harnesses.models.subprocess.run", return_value=fake_fail):
            err_res = discover_antigravity_models(home=home, agy_bin=fake_bin, refresh=True)
            self.assertEqual(err_res["models"], [])
            self.assertFalse(err_res["effort_supported"])
        missing_res = discover_antigravity_models(home=home, agy_bin=home / "nope.exe", refresh=True)
        self.assertEqual(missing_res["models"], [])
        self.assertFalse(missing_res["effort_supported"])


if __name__ == "__main__":
    unittest.main()
